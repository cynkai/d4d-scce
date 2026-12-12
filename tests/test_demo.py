"""The committed demo data is regenerable, and the pipeline tells the documented story."""
from concurrent.futures import ProcessPoolExecutor
from functools import partial
import json
from multiprocessing import get_context
import os
import sqlite3
from unittest.mock import patch

import pytest

import generate_synthetic as gen
import pipeline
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


def test_failed_snapshot_staging_preserves_previous_report(monkeypatch, tmp_path):
    data_dir = tmp_path / "data"
    web_dir = tmp_path / "web"
    old_report = {"source": "이전"}
    pipeline._write_report_files(old_report, data_dir, web_dir)
    snapshot_path = web_dir / "report_data.js"
    old_snapshot = snapshot_path.read_text(encoding="utf-8")
    write_text = type(snapshot_path).write_text

    def fail_snapshot(path, *args, **kwargs):
        if path.name == snapshot_path.name:
            raise OSError("snapshot write failed")
        return write_text(path, *args, **kwargs)

    monkeypatch.setattr(type(snapshot_path), "write_text", fail_snapshot)
    with pytest.raises(OSError, match="snapshot write failed"):
        pipeline._write_report_files({"source": "신규"}, data_dir, web_dir)

    assert json.loads((data_dir / "report.json").read_text(encoding="utf-8")) == old_report
    assert snapshot_path.read_text(encoding="utf-8") == old_snapshot
    assert sorted(path.name for path in data_dir.iterdir()) == [".report.lock", "report.json"]
    assert sorted(path.name for path in web_dir.iterdir()) == ["report_data.js"]


def test_failed_report_replace_restores_previous_snapshot(monkeypatch, tmp_path):
    data_dir = tmp_path / "data"
    web_dir = tmp_path / "web"
    old_report = {"source": "이전"}
    pipeline._write_report_files(old_report, data_dir, web_dir)
    report_path = data_dir / "report.json"
    snapshot_path = web_dir / "report_data.js"
    old_snapshot = snapshot_path.read_bytes()
    replace = type(report_path).replace

    def fail_report_replace(path, target):
        if target == report_path:
            raise OSError("report replace failed")
        return replace(path, target)

    monkeypatch.setattr(type(report_path), "replace", fail_report_replace)
    with pytest.raises(OSError, match="report replace failed"):
        pipeline._write_report_files({"source": "신규"}, data_dir, web_dir)

    assert json.loads(report_path.read_text(encoding="utf-8")) == old_report
    assert snapshot_path.read_bytes() == old_snapshot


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
