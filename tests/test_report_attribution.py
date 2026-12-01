import json
import shutil
from pathlib import Path

import pytest

import pipeline
import stealthmole_client
from report_dates import REPORT_DATE


DEMO_DATA = Path(pipeline.__file__).parent / "data" / "synthetic"
DAY = REPORT_DATE.isoformat()


@pytest.mark.parametrize("metadata", ["missing", "incorrect"])
def test_report_uses_domains_even_if_source_attribution_changes(tmp_path, metadata):
    baseline = pipeline.run("mock", write=False)
    shutil.copytree(DEMO_DATA, tmp_path, dirs_exist_ok=True)
    for name in ("leaked_credentials.json", "stealer_logs.json"):
        path = tmp_path / name
        rows = json.loads(path.read_text())
        for row in rows:
            if metadata == "missing":
                row.pop("vendor_id", None)
                row.pop("is_corporate", None)
            else:
                row.update(vendor_id="V013", is_corporate=not row.get("is_corporate"))
        path.write_text(json.dumps(rows))

    assert pipeline.run("mock", write=False, base_dir=tmp_path) == baseline


def test_unlabelled_partner_observations_reach_queue_replay_and_siem(monkeypatch):
    company = "hanbit-aero.example"
    unrelated = "unrelated.example"
    responses = {
        "cds": [{"computername": domain, "host": f"vpn.{domain}", "regdate": DAY}
                for domain in (company, unrelated)],
        "cl": [{"email": f"sample@{domain}", "domain": unrelated, "leaked_date": DAY}
               for domain in (company, unrelated)],
    }
    monkeypatch.setattr(stealthmole_client, "search_domain",
                        lambda service, domain, limit: ({"data": responses[service]}, None))

    report = pipeline.run("partner", write=False, domains=[company])

    kpis = report["kpis"]
    assert (kpis["matched_exposed_credentials"], kpis["total_observed_credentials"]) == (1, 2)
    assert [a["vendor_id"] for a in report["advisories"]] == ["V001"]
    day = report["replay"]["snapshots"][-1]
    assert day["active_compromises"] == kpis["active_compromises"] == 1
    assert (day["infected_machines"], day["exposed_credentials"]) == (2, 2)
    assert [e["label"] for e in day["events"] if e["kind"] == "leak"] == ["협력사 자격증명 유출 1건"]
    assert len([e for e in day["events"] if e["kind"] == "stealer"]) == 1
    assert sorted((e["rule"], e["vendor_id"]) for e in report["siem"]["events"]) == [
        ("ACTIVE-COMPROMISE", "V001"), ("CRED-LEAK", "V001"),
    ]
    leak = next(e for e in report["siem"]["events"] if e["rule"] == "CRED-LEAK")
    assert company in leak["message"] and unrelated not in leak["message"]


@pytest.mark.parametrize("second_category", ["generic", "sso"])
def test_shared_log_respects_each_vendor_and_counts_source_observations_once(tmp_path, second_category):
    shutil.copyfile(DEMO_DATA / "vendors.json", tmp_path / "vendors.json")
    shared = {
        "log_id": "shared", "machine_id": "shared", "infection_date": DAY,
        "stealer_family": "Synthetic", "c2_host": "shared.example",
        "vendor_id": "V013", "is_corporate": False,
        "credentials": [
            {"url": "https://hanbit-aero.example/", "category": "vpn"},
            {"url": "https://daeyang-guidance.example/", "category": second_category},
            {"url": "https://unrelated.example/", "category": "admin_panel"},
        ],
    }
    outside = {**shared, "log_id": "outside", "machine_id": "outside", "c2_host": "outside.example",
               "credentials": [shared["credentials"][-1]]}
    logs_path = tmp_path / "stealer_logs.json"
    logs_path.write_text(json.dumps([shared, outside]))
    (tmp_path / "leaked_credentials.json").write_text("[]")
    (tmp_path / "ground_truth.json").write_text(json.dumps({"campaigns": [], "active_log_ids": ["shared"]}))

    report = pipeline.run("mock", write=False, base_dir=tmp_path)

    assert report["campaigns"] == []
    second_active = second_category == "sso"
    active_count = 2 if second_active else 1
    day = report["replay"]["snapshots"][-1]
    assert day["infected_machines"] == 2
    assert day["active_compromises"] == report["kpis"]["active_compromises"] == active_count
    ticker = [e["label"] for e in day["events"] if e["kind"] == "stealer"]
    assert len(ticker) == 2
    assert all("admin_panel" not in label for label in ticker)
    incidents = {r["vendor_id"]: r["active_incidents"][0]["high_categories"]
                 for r in report["ranked_vendors"] if r["active_incidents"]}
    assert incidents == ({"V001": ["vpn"], "V002": ["sso"]} if second_active else {"V001": ["vpn"]})
    events = report["siem"]["events"]
    stealer_events = [e for e in events if e["source"] == "stealer"]
    assert sorted((e["vendor_id"], e["rule"]) for e in stealer_events) == [
        ("V001", "ACTIVE-COMPROMISE"), ("V002", "ACTIVE-COMPROMISE" if second_active else "STEALER-INFECTION"),
    ]
    assert len({e["ts"] for e in stealer_events}) == 1
    assert [e["vendor_id"] for e in events if e["source"] == "c2"] == [None, None]
    assert {item["value"]: item["count"] for item in report["iocs"] if item["type"] == "domain"} == {
        "shared.example": 1, "outside.example": 1,
    }
    metric = report["evaluation"]["active_compromise_detection"]
    assert (metric["evaluated_logs"], metric["true_positive"], metric["true_negative"]) == (2, 1, 1)

    # Independent observations can confirm two vendors on this C2.
    independent = [{**shared, "log_id": log_id, "machine_id": log_id, "credentials": [credential]}
                   for log_id, credential in zip(("solo-A", "solo-B"), shared["credentials"][:2])]
    logs_path.write_text(json.dumps([shared, outside, *independent]))
    campaign, = pipeline.run("mock", write=False, base_dir=tmp_path)["campaigns"]
    assert set(campaign["log_ids"]) == {"solo-A", "solo-B"}
