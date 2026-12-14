"""The committed demo data is regenerable, and the pipeline tells the documented story."""
from concurrent.futures import ProcessPoolExecutor
from functools import partial
import json
from multiprocessing import get_context
import os
import sqlite3
from pathlib import Path
from stat import S_IMODE
from unittest.mock import patch

import pytest

import generate_synthetic as gen
import pipeline
import report_storage
import stealthmole_client
from adapters import PartnerDataError

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SYN = os.path.join(ROOT, "data", "synthetic")


def load(name):
    with open(os.path.join(SYN, name), encoding="utf-8") as f:
        return json.load(f)


def test_committed_synthetic_data_matches_the_generator():
    vendors, leaked, stealer = gen.build_world(seed=42)
    raw, truth = gen.split_truth(stealer)
    assert vendors == load("vendors.json")
    assert leaked == load("leaked_credentials.json")
    assert raw == load("stealer_logs.json")
    assert truth == load("ground_truth.json")


def test_offline_dashboard_snapshot_matches_api_report():
    with open(os.path.join(ROOT, "data", "report.json"), encoding="utf-8") as f:
        api_report = json.load(f)
    with open(os.path.join(ROOT, "web", "report_data.js"), encoding="utf-8") as f:
        snapshot = f.read().strip()
    prefix = "window.__REPORT__ = "
    assert snapshot.startswith(prefix) and snapshot.endswith(";")
    assert json.loads(snapshot[len(prefix):-1]) == api_report
    assert api_report["meta"]["source"] == "mock"
    assert "합성" in api_report["meta"]["data_scope"]


def test_partner_report_identifies_observation_source(monkeypatch):
    monkeypatch.setattr(stealthmole_client, "search_domain", lambda *args, **kw: ({"data": []}, None))
    report = pipeline.run("partner", write=False, domains=["source-test.example"])
    assert report["meta"]["source"] == "partner"
    assert report["meta"]["data_scope"] == "파트너 관측 데이터"
    assert report["evaluation"] is None


def test_partial_partner_run_preserves_report_pair_until_successful_empty_run(monkeypatch, tmp_path):
    monkeypatch.setattr(pipeline, "__file__", str(tmp_path / "pipeline.py"))
    domain = "observation.example"
    empty = ({"data": []}, None)
    observation = {"leaked_date": "2026-06-01", "domain": domain}
    responses = {"cl": ({"data": [observation]}, None), "cds": empty}
    monkeypatch.setattr(stealthmole_client, "search_domain",
                        lambda service, *args, **kw: responses[service])
    saved = pipeline.run("partner", domains=[domain])
    assert saved["kpis"]["total_observed_credentials"] == 1
    report_path = tmp_path / "data" / "report.json"
    snapshot_path = tmp_path / "web" / "report_data.js"
    old_report, old_snapshot = report_path.read_bytes(), snapshot_path.read_bytes()

    second = {"leaked_date": "2026-06-02", "domain": domain}
    responses["cl"] = ({"data": [observation, second]}, None)
    responses["cds"] = (None, "unavailable")
    with pytest.raises(PartnerDataError):
        pipeline.run("partner", domains=[domain])
    assert report_path.read_bytes() == old_report
    assert snapshot_path.read_bytes() == old_snapshot

    responses.update(cl=empty, cds=empty)
    refreshed = pipeline.run("partner", domains=[domain])
    assert refreshed["kpis"]["total_observed_credentials"] == 0
    assert refreshed["meta"]["source"] == "partner"
    assert json.loads(report_path.read_bytes()) == refreshed
    script = snapshot_path.read_text(encoding="utf-8")
    assert json.loads(script.removeprefix("window.__REPORT__ = ").removesuffix(";")) == refreshed


def _read_report_pair(report, snapshot):
    script = snapshot.read_text(encoding="utf-8")
    prefix = "window.__REPORT__ = "
    assert script.startswith(prefix) and script.endswith(";")
    return json.loads(report.read_bytes()), json.loads(script[len(prefix):-1])


@pytest.mark.parametrize("failure", ["stage-snapshot", "switch-generation"])
def test_publication_failure_preserves_both_files_and_allows_retry(tmp_path, failure):
    data, web = tmp_path / "data", tmp_path / "web"
    report, snapshot = data / "report.json", web / "report_data.js"
    pipeline._write_report_files({"source": "이전"}, data, web)
    saved = report.read_bytes(), snapshot.read_bytes()
    new = {"source": "신규"}

    write_staged, replace = report_storage._write_staged, Path.replace

    def fail_snapshot(path, *args, **kwargs):
        if path.name == snapshot.name:
            raise OSError("snapshot write failed")
        return write_staged(path, *args, **kwargs)

    def fail_switch(path, target):
        if target == data / ".report-store" / "current":
            raise OSError("generation switch failed")
        return replace(path, target)

    fault = (patch.object(report_storage, "_write_staged", fail_snapshot) if failure == "stage-snapshot"
             else patch.object(Path, "replace", fail_switch))
    with fault, pytest.raises(OSError, match="snapshot write failed|generation switch failed"):
        pipeline._write_report_files(new, data, web)

    assert (report.read_bytes(), snapshot.read_bytes()) == saved
    pipeline._write_report_files(new, data, web)
    assert _read_report_pair(report, snapshot) == (new, new)


def test_identical_legacy_files_stay_regular_until_a_changed_publication(tmp_path):
    data, web = tmp_path / "data", tmp_path / "web"
    data.mkdir()
    web.mkdir()
    report, snapshot = data / "report.json", web / "report_data.js"
    for path, source, mode in [(report, Path(ROOT) / "data/report.json", 0o400),
                               (snapshot, Path(ROOT) / "web/report_data.js", 0o640)]:
        path.write_bytes(source.read_bytes())
        path.chmod(mode)
    original = json.loads(report.read_bytes())
    inodes = report.stat().st_ino, snapshot.stat().st_ino
    pipeline._write_report_files(original, data, web)
    assert not report.is_symlink() and not snapshot.is_symlink()
    assert (report.stat().st_ino, snapshot.stat().st_ino) == inodes

    for version in range(4):
        changed = {"revision": version}
        pipeline._write_report_files(changed, data, web)
        assert _read_report_pair(report, snapshot) == (changed, changed)
        assert (S_IMODE(report.stat().st_mode), S_IMODE(snapshot.stat().st_mode)) == (0o400, 0o640)


def test_publication_through_linked_data_and_web_directories(tmp_path):
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    data, web = checkout / "data", checkout / "web"
    for alias, directory in [(data, "storage"), (web, "dashboard")]:
        target = tmp_path / directory / alias.name
        target.mkdir(parents=True)
        alias.symlink_to(target, target_is_directory=True)
    report, snapshot = data / "report.json", web / "report_data.js"
    report.write_text("{}", encoding="utf-8")
    snapshot.write_text("window.__REPORT__ = {};", encoding="utf-8")

    for version in (1, 2):
        expected = {"revision": version}
        pipeline._write_report_files(expected, data, web)
        assert _read_report_pair(report, snapshot) == (expected, expected)
        assert report_storage.managed_snapshot_bytes(data, web) == snapshot.read_bytes()


def test_open_files_keep_their_generation_while_writer_reuses_slots(tmp_path):
    data, web = tmp_path / "data", tmp_path / "web"
    report, snapshot = data / "report.json", web / "report_data.js"
    first = {"revision": 0}
    pipeline._write_report_files(first, data, web)
    old_bytes = report.read_bytes(), snapshot.read_bytes()
    with report.open("rb") as reader, snapshot.open("rb") as offline_reader:
        for version in range(1, 4):
            pipeline._write_report_files({"revision": version}, data, web)
        assert (reader.read(), offline_reader.read()) == old_bytes
    assert _read_report_pair(report, snapshot) == ({"revision": 3}, {"revision": 3})


def test_delayed_snapshot_read_cannot_serve_uncommitted_slot(tmp_path):
    data, web = tmp_path / "data", tmp_path / "web"
    store = data / ".report-store"
    pipeline._write_report_files({"revision": "A"}, data, web)
    selected_before_pause = report_storage._selected_slot(store)
    pipeline._write_report_files({"revision": "B"}, data, web)
    committed = (web / "report_data.js").read_bytes()
    with patch.object(report_storage, "_replace_link", side_effect=OSError("commit interrupted")):
        with pytest.raises(OSError, match="commit interrupted"):
            pipeline._write_report_files({"revision": "C"}, data, web)
    assert b'"revision": "C"' in (selected_before_pause / "report_data.js").read_bytes()

    # Resume the reader that selected A just before B and the interrupted C write.
    selections = [selected_before_pause, report_storage._selected_slot(store)]
    with patch.object(report_storage, "_selected_slot", side_effect=selections):
        assert report_storage.managed_snapshot_bytes(data, web) == committed


def _try_partner_publication(data_dir, web_dir):
    with patch.object(sqlite3, "connect", partial(sqlite3.connect, timeout=0)):
        try:
            pipeline._write_report_files({"meta": {"source": "partner"}}, data_dir, web_dir)
        except sqlite3.OperationalError as error:
            if error.sqlite_errorcode != sqlite3.SQLITE_BUSY:
                raise
            return False
    return True


def test_demo_initialization_rechecks_after_partner_publishes(monkeypatch, tmp_path):
    data_dir, web_dir = tmp_path / "data", tmp_path / "web"
    acquire_lock = pipeline._report_write_lock
    with ProcessPoolExecutor(max_workers=1, mp_context=get_context("spawn")) as writers:
        def publish_partner_before_lock(directory):
            assert writers.submit(_try_partner_publication, data_dir, web_dir).result(timeout=15)
            return acquire_lock(directory)

        monkeypatch.setattr(pipeline, "_report_write_lock", publish_partner_before_lock)
        assert pipeline.initialize_demo(data_dir, web_dir) is False

    report = json.loads((data_dir / "report.json").read_text(encoding="utf-8"))
    snapshot = (web_dir / "report_data.js").read_text(encoding="utf-8")
    assert report == {"meta": {"source": "partner"}}
    assert json.loads(snapshot.removeprefix("window.__REPORT__ = ").removesuffix(";")) == report


def test_demo_initialization_with_a_lone_snapshot_needs_no_write_lock(tmp_path):
    data_dir, web_dir = tmp_path / "data", tmp_path / "web"
    web_dir.mkdir()
    snapshot = web_dir / "report_data.js"
    saved = b'window.__REPORT__ = {"meta":{"source":"partner"}};'
    snapshot.write_bytes(saved)

    with patch.object(pipeline, "_report_write_lock", side_effect=PermissionError) as lock:
        assert pipeline.initialize_demo(data_dir, web_dir) is False
        lock.assert_not_called()
    assert snapshot.read_bytes() == saved
    assert not data_dir.exists()


def test_demo_refresh_serializes_with_independent_partner_writer(tmp_path):
    data_dir, web_dir = tmp_path / "data", tmp_path / "web"
    report_path = data_dir / "report.json"
    pipeline._write_report_files({"meta": {"source": "mock"}}, data_dir, web_dir)

    with ProcessPoolExecutor(max_workers=1, mp_context=get_context("spawn")) as writers:
        def publish_partner():
            return writers.submit(_try_partner_publication, data_dir, web_dir).result(timeout=15)

        def build_demo(*args, **kwargs):
            assert not publish_partner()
            return {"meta": {"source": "mock"}, "refreshed": True}

        with patch.object(pipeline, "run", build_demo):
            pipeline.refresh_demo(data_dir, web_dir)
        assert json.loads(report_path.read_text(encoding="utf-8"))["refreshed"]
        assert publish_partner()

    report = json.loads(report_path.read_text(encoding="utf-8"))
    snapshot = (web_dir / "report_data.js").read_text(encoding="utf-8")
    assert report == {"meta": {"source": "partner"}}
    assert json.loads(snapshot.removeprefix("window.__REPORT__ = ").removesuffix(";")) == report


@pytest.fixture(scope="module")
def report():
    return pipeline.run("mock", write=False)


def test_demo_kpis(report):
    k = report["kpis"]
    assert k["early_warning_lead_days"] == 8
    assert (k["matched_exposed_credentials"], k["total_observed_credentials"]) == (171, 248)
    assert report["ranked_vendors"][0]["name"] == "태성회로"


def test_campaign_warning_agrees_across_the_report(report):
    replay = report["replay"]
    cid = replay["primary_campaign"]["campaign_id"]
    campaign = next(c for c in report["campaigns"] if c["campaign_id"] == cid)
    warning, = [e for e in report["siem"]["events"] if e["rule"] == "EARLY-WARNING" and cid in e["message"]]
    assert campaign["detected_on"] == warning["ts"][:10] == replay["early_warning_day"] == "2026-06-25"
    assert replay["hero_peak_day"] == "2026-07-03"
    assert report["evaluation"]["lead_time"]["primary_lead_days"] == replay["lead_days"] == 8


def test_demo_evaluation_is_reported_honestly(report):
    camp = report["evaluation"]["campaign_detection"]
    assert (camp["ground_truth"], camp["detected"], camp["true_positive"]) == (1, 2, 1)
    assert camp["precision"] == 0.5 and camp["recall"] == 1.0
    assert report["kpis"]["campaign_precision_pct"] == 50


def test_no_signal_vendor_is_not_reported_safe(report):
    row = next(r for r in report["ranked_vendors"] if r["name"] == gen.NO_SIGNAL_VENDOR)
    assert "NO SIGNAL" in row["status"]
