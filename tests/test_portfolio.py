import pytest

import pipeline


def summarize(scores):
    rows = [{"risk_score": score, "counts": {"leaked_records": 0, "infected_machines": 0}}
            for score in scores]
    portfolio = pipeline._build_rank_analytics(rows)
    return portfolio, [row["rank_analytics"] for row in rows]


@pytest.mark.parametrize(("scores", "expected_median", "expected_deltas"), [
    ([10.0, 0.0], 5.0, [5.0, -5.0]),
    ([0.2, 0.1], 0.15, [0.05, -0.05]),
    ([9.0, 4.0, 1.0], 4.0, [5.0, 0.0, -3.0]),
    ([4.0], 4.0, [0.0]),
])
def test_median_and_distance_use_the_same_midpoint(scores, expected_median, expected_deltas):
    portfolio, vendors = summarize(scores)
    assert portfolio["median_score"] == expected_median
    assert [v["vs_median"] for v in vendors] == expected_deltas


def test_empty_portfolio_has_no_median():
    portfolio, vendors = summarize([])
    assert portfolio == {"median_score": None, "total_portfolio_risk": 0}
    assert vendors == []


def test_zero_total_has_no_defined_shares():
    portfolio, vendors = summarize([0.0, 0.0])
    assert portfolio == {"median_score": 0, "total_portfolio_risk": 0}
    assert [v["portfolio_share_pct"] for v in vendors] == [None, None]


def test_tied_scores_keep_their_positions_and_contribute_equal_shares():
    portfolio, vendors = summarize([20.0, 20.0, 0.0])
    assert portfolio["total_portfolio_risk"] == 40
    assert [(v["rank"], v["of"], v["percentile"], v["portfolio_share_pct"]) for v in vendors] == [
        (1, 3, 100, 50.0), (2, 3, 67, 50.0), (3, 3, 33, 0.0),
    ]
