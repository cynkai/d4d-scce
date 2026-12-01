from datetime import timedelta

import pytest

from forecast import predict_next_targets
from scoring import TODAY, classify, detect_active_compromise, freshness, score_vendor


VENDOR = {"vendor_id": "V1", "name": "Synthetic vendor", "tier": 1, "criticality": ""}


def stealer(day):
    return {
        "log_id": day, "machine_id": day, "infection_date": day,
        "vendor_id": "V1", "stealer_family": "Synthetic",
        "credentials": [{"category": "vpn", "url": "https://vpn.example.test"}],
    }


@pytest.mark.parametrize(("age", "active", "weight"), [
    (-1, False, 0), (0, True, 1), (30, True, 0.5), (31, False, 0.5 ** (31 / 30)),
])
def test_infection_window_and_freshness(age, active, weight):
    day = (TODAY - timedelta(days=age)).isoformat()
    result = detect_active_compromise(stealer(day))
    assert result["is_active"] is active
    assert result["age_days"] == age
    assert freshness(day) == result["freshness"] == pytest.approx(weight)


def test_future_rows_add_no_risk_or_signal():
    future = (TODAY + timedelta(days=1)).isoformat()
    future_leak = {"first_seen": future}
    empty = score_vendor(VENDOR, [], [])
    assert score_vendor(VENDOR, [future_leak], [stealer(future)]) == empty
    assert classify(empty).startswith("NO SIGNAL")

    day = TODAY.isoformat()
    current = score_vendor(VENDOR, [{"first_seen": day}], [stealer(day)])
    assert score_vendor(VENDOR, [future_leak, {"first_seen": day}], [stealer(day), stealer(future)]) == current


def test_forecast_does_not_count_future_signals_as_recent_or_historical():
    campaign = {"campaign_id": "example", "affected_vendors": [{"vendor_id": "V2"}]}
    candidate = {**VENDOR, "tier": 2}

    def forecast(leaks, logs):
        return predict_next_targets([candidate], [], [campaign], {"V1": leaks}, {"V1": logs}, [], [])

    future = (TODAY + timedelta(days=1)).isoformat()
    assert forecast([{"first_seen": future}], [stealer(future)]) == forecast([], [])
    old = {"first_seen": (TODAY - timedelta(days=61)).isoformat()}
    assert forecast([{"first_seen": future}, old], []) == forecast([old], [])
    assert forecast([old], []) != forecast([], [])
