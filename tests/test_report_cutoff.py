import json
import shutil
from datetime import timedelta
from pathlib import Path

import pytest

import pipeline
import stealthmole_client
from scoring import TODAY


@pytest.fixture
def synthetic_data(tmp_path: Path) -> Path:
    source = Path(pipeline.__file__).parent / "data" / "synthetic"
    for name in ("vendors.json", "leaked_credentials.json", "stealer_logs.json", "ground_truth.json"):
        shutil.copyfile(source / name, tmp_path / name)
    return tmp_path


def append_observations(base_dir: Path, day: str) -> None:
    """Add unique matched and unmatched observations through the real adapter."""
    leaks_path = base_dir / "leaked_credentials.json"
    logs_path = base_dir / "stealer_logs.json"
    leaks = json.loads(leaks_path.read_text())
    logs = json.loads(logs_path.read_text())
    for label, domain, vendor_id in (
        ("matched", "hanbit-aero.example", "V001"),
        ("unmatched", "unrelated-cutoff.example", None),
    ):
        leaks.append({
            "record_id": f"cutoff-leak-{label}", "email": f"cutoff@{domain}",
            "domain": domain, "vendor_id": vendor_id,
            "is_corporate": vendor_id is not None, "password_type": "plaintext",
            "source": f"cutoff-source-{label}", "first_seen": day,
        })
        logs.append({
            "log_id": f"cutoff-log-{label}", "machine_id": f"cutoff-host-{label}",
            "vendor_id": vendor_id, "is_corporate": vendor_id is not None,
            "infection_date": day, "stealer_family": "CutoffStealer", "country": "KR",
            "c2_host": f"cutoff-c2-{label}.example",
            "credentials": [{"url": f"https://vpn.{domain}/", "category": "vpn",
                             "username": f"cutoff@{domain}", "password_type": "plaintext"}],
        })
    leaks_path.write_text(json.dumps(leaks))
    logs_path.write_text(json.dumps(logs))


def test_entire_report_ignores_tomorrow_observations(synthetic_data: Path) -> None:
    # Given: the full benchmark report, whose observations are already eligible.
    baseline = pipeline.run("mock", write=False, base_dir=synthetic_data)
    append_observations(synthetic_data, (TODAY + timedelta(days=1)).isoformat())

    # When: matched and unmatched future leaks and infections enter the feed.
    report = pipeline.run("mock", write=False, base_dir=synthetic_data)

    # Then: every report surface, including evaluation, stays identical.
    assert report == baseline


def test_report_includes_observations_on_the_cutoff(synthetic_data: Path) -> None:
    # Given: the same additional records, dated exactly on the report cutoff.
    baseline = pipeline.run("mock", write=False, base_dir=synthetic_data)
    append_observations(synthetic_data, TODAY.isoformat())

    # When: the real mock adapter supplies those records to the whole pipeline.
    report = pipeline.run("mock", write=False, base_dir=synthetic_data)

    # Then: matched records affect vendor counts; unmatched leaks still count globally.
    assert report["kpis"]["total_observed_credentials"] == baseline["kpis"]["total_observed_credentials"] + 2
    assert report["kpis"]["matched_exposed_credentials"] == baseline["kpis"]["matched_exposed_credentials"] + 1
    assert report["kpis"]["active_compromises"] == baseline["kpis"]["active_compromises"] + 1
    before = next(row for row in baseline["ranked_vendors"] if row["vendor_id"] == "V001")
    after = next(row for row in report["ranked_vendors"] if row["vendor_id"] == "V001")
    assert after["counts"]["infected_machines"] == before["counts"]["infected_machines"] + 1
    assert {"cutoff-c2-matched.example", "cutoff-c2-unmatched.example"} <= {
        item["value"] for item in report["iocs"]
    }
    before_eval = baseline["evaluation"]["active_compromise_detection"]
    after_eval = report["evaluation"]["active_compromise_detection"]
    assert after_eval["evaluated_logs"] == before_eval["evaluated_logs"] + 2


def test_campaign_evaluation_uses_only_qualifying_observed_truth(synthetic_data: Path) -> None:
    # Given: a partial two-vendor campaign, a future campaign, and a one-vendor seed.
    vendors = json.loads((synthetic_data / "vendors.json").read_text())
    current = TODAY.isoformat()
    tomorrow = (TODAY + timedelta(days=1)).isoformat()
    members = [
        ("partial-a", 0, current, "partial"),
        ("partial-b", 1, current, "partial"),
        ("partial-c", 2, tomorrow, "partial"),
        ("future-a", 0, tomorrow, "future"),
        ("future-b", 1, tomorrow, "future"),
        ("seed-a", 0, current, "seed"),
        ("seed-b", 1, tomorrow, "seed"),
    ]
    logs = [{
        "log_id": log_id, "machine_id": log_id, "infection_date": day,
        "vendor_id": vendors[index]["vendor_id"], "is_corporate": True,
        "stealer_family": "CutoffStealer", "c2_host": f"{group}.example", "country": "KR",
        "credentials": [{"url": f"https://vpn.{vendors[index]['domains'][0]}/",
                         "category": "vpn", "username": "cutoff", "password_type": "plaintext"}],
    } for log_id, index, day, group in members]
    (synthetic_data / "stealer_logs.json").write_text(json.dumps(logs))
    (synthetic_data / "leaked_credentials.json").write_text("[]")
    truth_path = synthetic_data / "ground_truth.json"
    truth_path.write_text(json.dumps({
        "campaigns": [{"campaign_id": group,
                       "log_ids": [log_id for log_id, _, _, kind in members if kind == group]}
                      for group in ("partial", "future", "seed")],
        "active_log_ids": [log_id for log_id, _, _, _ in members],
    }))

    # When: evaluation runs as part of the normal report generation.
    report = pipeline.run("mock", write=False, base_dir=synthetic_data)

    # Then: future members cannot dilute overlap or count as missed campaigns.
    result = report["evaluation"]["campaign_detection"]
    assert result["ground_truth"] == 1
    assert (result["detected"], result["true_positive"], result["false_positive"]) == (1, 1, 0)
    assert (result["precision"], result["recall"]) == (1.0, 1.0)
    assert result["matches"] == [{
        "detected": report["campaigns"][0]["campaign_id"], "truth": "partial", "jaccard": 1.0,
    }]


def test_custom_mock_without_labels_has_no_evaluation(synthetic_data: Path) -> None:
    (synthetic_data / "ground_truth.json").unlink()
    report = pipeline.run("mock", write=False, base_dir=synthetic_data)
    assert report["evaluation"] is None
    assert report["kpis"]["active_precision_pct"] is None


def partner_report(monkeypatch, observations):
    domain = "hanbit-aero.example"
    rows = [{"computername": "example-host", "host": f"{kind}.{domain}",
             "regdate": (TODAY - timedelta(days=age)).isoformat()} for age, kind in observations]

    def response(service, *args, **kwargs):
        return {"data": rows if service == "cds" else []}, None

    monkeypatch.setattr(stealthmole_client, "search_domain", response)
    return pipeline.run("partner", write=False, domains=[domain])


def test_partner_report_applies_cutoff_before_shared_machine_is_grouped(monkeypatch):
    observed, future = (0, "mail"), (-1, "vpn")
    baseline = partner_report(monkeypatch, [observed])
    for batch in ([observed, future], [future, observed]):
        assert partner_report(monkeypatch, batch) == baseline


@pytest.mark.parametrize("old,current,active", [("mail", "vpn", 1), ("vpn", "mail", 0)])
def test_partner_report_keeps_high_exposure_on_its_observation_day(monkeypatch, old, current, active):
    rows = [(31, old), (0, current)]
    report = partner_report(monkeypatch, rows)
    assert partner_report(monkeypatch, reversed(rows)) == report

    vendor = next(v for v in report["ranked_vendors"] if v["vendor_id"] == "V001")
    assert report["kpis"]["active_compromises"] == len(report["advisories"]) == active
    assert [(i["infection_date"], i["high_categories"]) for i in vendor["active_incidents"]] == (
        [(TODAY.isoformat(), ["vpn"])] if active else []
    )
    old_day = (TODAY - timedelta(days=31)).isoformat()
    replay = {s["date"]: s for s in report["replay"]["snapshots"]}
    assert replay[old_day]["active_compromises"] == int(old == "vpn")
    assert replay[TODAY.isoformat()]["active_compromises"] == active
    assert [e["ts"][:10] for e in report["siem"]["events"]] == [old_day, TODAY.isoformat()]


def test_partner_report_counts_two_active_days_but_only_one_machine(monkeypatch):
    rows = [(30, "sso"), (0, "vpn"), (30, "git")]
    report = partner_report(monkeypatch, rows)
    assert partner_report(monkeypatch, reversed(rows)) == report

    vendor = next(v for v in report["ranked_vendors"] if v["vendor_id"] == "V001")
    assert vendor["counts"]["infected_machines"] == 1
    assert vendor["iocs"]["machines"] == ["example-host"]
    assert vendor["breakdown"]["stealer_infections"] == 8
    assert vendor["counts"]["active_incidents"] == report["kpis"]["active_compromises"] == 2
    earlier = (TODAY - timedelta(days=30)).isoformat()
    assert {i["infection_date"]: i["high_categories"] for i in vendor["active_incidents"]} == {
        earlier: ["code_repo", "sso"], TODAY.isoformat(): ["vpn"],
    }
    ledger = next(row for row in vendor["evidence_ledger"] if row["kind"] == "active_compromise")
    assert f"{TODAY} example-host에서 Unknown 감염 및 VPN 원격접속 노출" in ledger["why"]
    assert f"{earlier} example-host에서 Unknown 감염 및 코드저장소, SSO 통합인증 노출" in ledger["why"]
    notice = report["advisories"][0]["notice_draft"]
    assert "최근 감염(0일 전)" in notice
    assert f"감염일 {earlier}, 30일 전)\n  - 유출 자격증명 유형: 소스코드 저장소, SSO 통합인증" in notice
    assert f"감염일 {TODAY}, 0일 전)\n  - 유출 자격증명 유형: VPN 원격접속\n" in notice
    yesterday, today = report["replay"]["snapshots"][-2:]
    assert yesterday["infected_machines"] == today["infected_machines"] == 1
    assert (yesterday["active_compromises"], today["active_compromises"]) == (1, 2)
