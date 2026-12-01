from datetime import date
from pathlib import Path
import subprocess
import sys

import pytest

import robustness_eval as benchmark
from correlation import detect_campaigns
from evaluation import match_campaigns
from matcher import attribute_stealers, build_domain_index


class ObservedLog(benchmark.CampaignLog):
    machine_id: str
    c2_host: str
    stealer_family: str
    credentials: list[dict[str, str]]


def inventory(*numbers: int) -> list[dict]:
    return [{"vendor_id": f"V{i}", "name": f"vendor{i}", "domains": [f"v{i}.example"]} for i in numbers]


def log(lid: str, vendor: str, day: str) -> ObservedLog:
    return {"log_id": lid, "machine_id": lid, "vendor_id": vendor,
            "infection_date": day, "c2_host": "192.0.2.1", "stealer_family": "RedLine",
            "credentials": [{"url": f"https://{vendor.lower()}.example/"}]}


def test_lead_time_starts_in_matched_episode_when_earliest_vendor_is_isolated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    vendors = inventory(0, 1, 2)
    logs = [log(str(i), f"V{i}", f"2026-06-{day}") for i, day in enumerate(["01", "20", "25"])]
    truth = [{"campaign_id": "T1", "log_ids": [entry["log_id"] for entry in logs]}]
    monkeypatch.setattr(benchmark, "build_world", lambda seed, noise: (vendors, logs, truth))

    result = benchmark.run(1, 0)
    replay = [detect_campaigns(logs[:count], vendors) for count in (1, 2, 3)]

    assert replay[:2] == [[], []]
    assert len(replay[2]) == 1
    assert set(replay[2][0]["log_ids"]) == {"1", "2"}
    assert result["true_positive"] == 1
    assert result["micro_precision"] == result["micro_recall"] == 1.0
    assert result["lead_days_median"] == 0
    assert result["lead_days_samples"] == 1


def test_background_alert_waits_for_two_truth_vendors() -> None:
    vendors = inventory(1, 2, 3)
    background = [log("x", "V1", "2026-06-01"), log("y", "V2", "2026-06-02")]
    truth = [log("a", "V1", "2026-06-05"), log("b", "V2", "2026-06-10"),
             log("c", "V3", "2026-06-15")]
    episode = detect_campaigns(background + truth, vendors)[0]

    assert episode["detected_on"] == "2026-06-02"
    assert benchmark.lead_days(truth, episode["log_ids"]) == 5


@pytest.mark.parametrize(("matched_ids", "expected"), [
    (["a", "a2", "b", "b2", "c"], 10),
    (["a2", "b2", "c"], -5),
    (["a", "a2"], None),
])
def test_vendor_first_dates_handle_duplicates_and_late_episodes(
    matched_ids: list[str], expected: int | None,
) -> None:
    truth = [log("b2", "V2", "2026-06-25"), log("a", "V1", "2026-06-01"),
             log("c", "V3", "2026-06-20"), log("a2", "V1", "2026-06-26"),
             log("b", "V2", "2026-06-10")]

    assert benchmark.lead_days(truth, matched_ids) == expected


def test_matched_campaign_with_one_truth_vendor_is_excluded_from_timing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    vendors = inventory(1, 2)
    logs = [log("a", "V1", "2026-06-01"), log("a2", "V1", "2026-06-02"),
            log("x", "V2", "2026-06-03")]
    truth = [{"campaign_id": "T1", "log_ids": ["a", "a2"]}]
    monkeypatch.setattr(benchmark, "build_world", lambda seed, noise: (vendors, logs, truth))

    result = benchmark.run(1, 0)

    assert result["true_positive"] == 1
    assert result["lead_days_samples"] == 0
    assert result["lead_days_median"] is None
    assert result["lead_days_p10"] is None
    assert result["lead_days_p90"] is None
    assert result["lead_days_zero_share"] is None
    by_noise = dict.fromkeys(benchmark.NOISE, result)
    report = benchmark.render({"current": by_noise, "without_time_split": by_noise}, 1)
    assert "| low | 0/1 | — | — | — | — |" in report


def test_detection_requires_host_evidence_but_lead_uses_all_truth_vendors(monkeypatch: pytest.MonkeyPatch) -> None:
    vendors = inventory(1, 2, 3)
    logs = [log("a", "V1", "2026-06-01"), log("b", "V2", "2026-06-02"),
            log("c", "V3", "2026-06-08"), log("x", "V1", "2026-04-01"), log("y", "V2", "2026-04-02")]
    for entry in logs[2:]:
        entry["credentials"] = [{"url": "https://external.example/"}]
    truth = [{"campaign_id": "T1", "log_ids": ["a", "b", "c"]}]
    monkeypatch.setattr(benchmark, "build_world", lambda seed, noise: (vendors, logs, truth))

    result = benchmark.run(1, 0)

    assert result["detected"] == result["true_positive"] == 1
    assert result["lead_days_median"] == 6


@pytest.mark.parametrize("split_by_time", [True, False])
@pytest.mark.parametrize("background", [40, 120])
def test_episode_timing_agrees_with_actual_as_of_detection(
    split_by_time: bool, background: int,
) -> None:
    for seed in range(1, 11):
        vendors, raw, truths = benchmark.build_world(seed, background)
        observed = attribute_stealers(raw, build_domain_index(vendors))
        final = detect_campaigns(observed, vendors, split_by_time=split_by_time)
        matches = match_campaigns(final, truths)["matches"]
        by_id = {entry["log_id"]: entry for entry in raw}
        days = sorted({entry["infection_date"] for entry in raw})

        # Use the detector itself as an oracle for which days qualify.
        replay = [(day, detect_campaigns([entry for entry in observed if entry["infection_date"] <= day],
                                        vendors, split_by_time=split_by_time)) for day in days]

        for matched in matches:
            truth = next(t for t in truths if t["campaign_id"] == matched["truth"])
            episode = next(d for d in final if d["campaign_id"] == matched["detected"])
            truth_ids, episode_ids = set(truth["log_ids"]), set(episode["log_ids"])
            eligible_days = [
                day for day, detected in replay
                if any(set(d["log_ids"]) <= episode_ids and
                       len({by_id[lid]["vendor_id"] for lid in set(d["log_ids"]) & truth_ids}) >= 2
                       for d in detected)
            ]
            truth_logs = [by_id[lid] for lid in truth_ids]
            first_dates = {}
            for entry in sorted(truth_logs, key=lambda item: item["infection_date"]):
                first_dates.setdefault(entry["vendor_id"], entry["infection_date"])
            expected = ((date.fromisoformat(max(first_dates.values())) -
                         date.fromisoformat(eligible_days[0])).days if eligible_days else None)
            assert benchmark.lead_days(truth_logs, episode["log_ids"]) == expected


@pytest.mark.parametrize(("has_detection", "has_truth"), [
    (False, False), (False, True), (True, False), (True, True),
])
def test_world_means_preserve_undefined_metrics_and_true_zeros(
    monkeypatch: pytest.MonkeyPatch, has_detection: bool, has_truth: bool,
) -> None:
    vendors = inventory(1, 2)
    logs = [log("a", "V1", "2026-06-01"), log("b", "V2", "2026-06-02")] if has_detection else []
    truth = []
    if has_truth:
        logs += [log("c", "V1", "2026-04-01"), log("d", "V2", "2026-05-01")]
        truth = [{"campaign_id": "T1", "log_ids": ["c", "d"]}]
    monkeypatch.setattr(benchmark, "build_world", lambda seed, noise: (vendors, logs, truth))

    result = benchmark.run(1, 0)

    assert result["worlds"] == 1
    for metric, present in (("precision", has_detection), ("recall", has_truth)):
        assert result[f"{metric}_worlds"] == int(present)
        for field in (f"{metric}_mean", f"{metric}_p10", f"micro_{metric}"):
            assert result[field] == (0.0 if present else None)


def test_world_means_count_only_computable_worlds(monkeypatch: pytest.MonkeyPatch) -> None:
    vendors = inventory(1, 2)
    logs = [log("a", "V1", "2026-06-01"), log("b", "V2", "2026-06-02")]
    truth = [{"campaign_id": "T1", "log_ids": ["a", "b"]}]
    isolated = [log("a", "V1", "2026-04-01"), log("b", "V2", "2026-05-01")]
    worlds = [(vendors, logs, []), (vendors, isolated, truth), (vendors, logs, truth), (vendors, [], [])]
    monkeypatch.setattr(benchmark, "build_world", lambda seed, noise: worlds[seed - 1])

    result = benchmark.run(4, 0)

    assert result["worlds"] == 4
    for metric in ("precision", "recall"):
        assert result[f"{metric}_worlds"] == 2
        assert result[f"{metric}_mean"] == 0.5
        assert result[f"{metric}_p10"] == 0.0


@pytest.mark.parametrize("worlds", [0, -1])
@pytest.mark.parametrize("existing_outputs", [False, True])
def test_cli_rejects_nonpositive_world_count_before_writing(
    tmp_path: Path, worlds: int, existing_outputs: bool,
) -> None:
    report, data = tmp_path / "report.md", tmp_path / "report.json"
    if existing_outputs:
        for path in (report, data):
            path.write_text("preserve me", encoding="utf-8")

    completed = subprocess.run(
        [sys.executable, benchmark.__file__, "--worlds", str(worlds),
         "--out", str(report), "--json", str(data)],
        capture_output=True, text=True, check=False,
    )

    assert completed.returncode == 2
    assert "--worlds" in completed.stderr
    assert "Traceback" not in completed.stderr
    for path in (report, data):
        if existing_outputs:
            assert path.read_text(encoding="utf-8") == "preserve me"
        else:
            assert not path.exists()
