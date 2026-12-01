import pytest

import pipeline
from evaluation import confusion, match_campaigns
from scoring import TODAY


def det(cid, ids):
    return {"campaign_id": cid, "log_ids": ids}


def test_campaigns_match_on_member_overlap_not_names():
    truth = [{"campaign_id": "T1", "log_ids": ["a", "b", "c"]}]
    m = match_campaigns([det("ANY-NAME", ["a", "b", "c", "x"])], truth)  # Jaccard 0.75
    assert (m["true_positive"], m["precision"], m["recall"]) == (1, 1.0, 1.0)


def test_low_overlap_is_not_a_match():
    truth = [{"campaign_id": "T1", "log_ids": ["a", "b", "c", "d"]}]
    m = match_campaigns([det("D", ["a", "x", "y", "z"])], truth)  # Jaccard 1/7
    assert (m["true_positive"], m["false_positive"], m["recall"]) == (0, 1, 0.0)


def test_one_truth_matches_at_most_one_detection():
    truth = [{"campaign_id": "T1", "log_ids": ["a", "b"]}]
    m = match_campaigns([det("D1", ["a", "b"]), det("D2", ["a", "b"])], truth)
    assert (m["true_positive"], m["precision"]) == (1, 0.5)


def test_empty_cases_report_none_not_perfect_scores():
    m = match_campaigns([], [])
    assert m["precision"] is None and m["recall"] is None
    c = confusion([(False, False)])
    assert c["precision"] is None and c["recall"] is None


@pytest.mark.parametrize(("pairs", "expected"), [
    ([], (None, None, None)),
    ([(False, False)], (None, None, None)),
    ([(False, True)], (None, 0, 0)),
    ([(True, False)], (0, None, 0)),
    ([(True, True)] * 2 + [(True, False)] + [(False, True)] * 3, (0.667, 0.4, 0.5)),
])
def test_confusion_metrics_use_their_own_denominators(pairs, expected):
    result = confusion(pairs)
    assert (result["precision"], result["recall"], result["f1"]) == expected


def active_log(log_id, *, corporate, active):
    credentials = [{"category": "vpn", "url": "https://vpn.example"}] if active else []
    return {"log_id": log_id, "vendor_id": "V1", "infection_date": TODAY.isoformat(),
            "is_corporate": corporate, "credentials": credentials}


def active_report(logs, truth_ids):
    truth = {"campaigns": [], "active_log_ids": truth_ids}
    return pipeline._build_evaluation([], {}, logs, truth)["active_compromise_detection"]


@pytest.mark.parametrize(("baseline_fp", "scce_fp", "expected_pct"), [
    (0, 0, None), (0, 1, None), (2, 0, 100), (1, 1, 0), (1, 2, -100),
    (250, 251, -0.4),
])
def test_false_positive_reduction_uses_the_baseline(baseline_fp, scce_fp, expected_pct):
    logs = [active_log(str(i), corporate=i < baseline_fp, active=i < scce_fp)
            for i in range(max(baseline_fp, scce_fp))]
    result = active_report(logs, [])
    assert result["naive_baseline"]["false_positive"] == baseline_fp
    assert result["false_positive"] == scce_fp
    assert result["false_positive_reduction"] == baseline_fp - scce_fp
    assert result["false_positive_reduction_pct"] == expected_pct


@pytest.mark.parametrize(("logs", "truth_ids", "expected"), [
    ([], [], (0, 0, 0, 0)),
    ([active_log("n", corporate=False, active=False)], [], (0, 0, 0, 1)),
    ([active_log(label, corporate=True, active=label in ("tp", "fp"))
      for label in ("tp", "fp", "fn", "tn")], ["tp", "fn"], (1, 1, 1, 1)),
])
def test_evaluated_logs_account_for_all_four_outcomes(logs, truth_ids, expected):
    result = active_report(logs, truth_ids)
    assert result["evaluated_logs"] == sum(expected)
    counts = ("true_positive", "false_positive", "false_negative", "true_negative")
    assert tuple(result[key] for key in counts) == expected
