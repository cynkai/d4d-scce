import pytest

from pipeline import _build_response_impact


@pytest.mark.parametrize(("pre", "residual", "reduction", "pct"), [
    (0, 0, 0, None),
    (6.5, 6.5, 0, 0),
    (12, 12, 0, 0),
    (12.1, 12, 0.1, 1),
    (40, 34, 6, 15),
])
def test_response_impact_respects_starting_risk_and_action_limit(pre, residual, reduction, pct):
    impact = _build_response_impact({"risk_score": pre})
    assert impact["residual_risk"] == residual
    assert impact["risk_reduction"] == reduction
    assert impact["risk_reduction_pct"] == pct


def test_combined_actions_share_one_reduction_limit():
    impact = _build_response_impact({"risk_score": 20, "counts": {"leaked_records": 1}})
    assert [action["risk_reduction"] for action in impact["actions"]] == [8, 6]
    assert impact["residual_risk"] == 12
    assert impact["risk_reduction"] == 8
    assert impact["risk_reduction_pct"] == 40
