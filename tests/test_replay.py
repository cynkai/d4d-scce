import pytest

from replay import CROWN_JEWEL, build_replay


VENDORS = [{"vendor_id": vid, "name": name}
           for vid, name in (("A", "A"), ("B", "B"), ("H", CROWN_JEWEL))]


def log(vid, day):
    key = f"{vid}-{day}"
    return {"vendor_id": vid, "log_id": key, "machine_id": key, "infection_date": day,
            "stealer_family": "Demo", "c2_host": "192.0.2.1"}


def test_unrelated_cluster_on_shared_c2_has_no_crown_jewel_warning():
    logs = [log("A", "2026-05-01"), log("B", "2026-05-02"), log("H", "2026-07-03")]
    replay = build_replay(VENDORS, [], logs)
    assert replay["primary_campaign"] is None
    assert (replay["early_warning_day"], replay["hero_peak_day"], replay["lead_days"]) == (None, None, None)
    assert all(s["campaign_spread"] == 0 for s in replay["snapshots"])


def test_short_replay_preserves_historical_dates_and_excludes_unrelated_members():
    logs = [log("H", "2026-06-02"), log("A", "2026-06-22"), log("A", "2026-06-24"),
            log("B", "2026-06-25"), log("H", "2026-07-03")]
    full = build_replay(VENDORS, [], logs)
    short = build_replay(VENDORS, [], list(reversed(logs)), days=5)
    for replay in (full, short):
        assert replay["early_warning_day"] == "2026-06-25"
        assert replay["hero_peak_day"] == "2026-07-03"
        assert replay["lead_days"] == 8
    assert short["snapshots"] == full["snapshots"][-6:]
    assert short["snapshots"][0]["campaign_detected"]
    assert full["snapshots"][0]["campaign_spread"] == 0
    assert full["snapshots"][0]["events"][0]["campaign"] is False


@pytest.mark.parametrize(("second_day", "expected_lead"), [("2026-06-20", 0), ("2026-06-24", -4)])
def test_same_day_and_late_detections_keep_their_sign(second_day, expected_lead):
    replay = build_replay(VENDORS, [], [log("H", "2026-06-20"), log("B", second_day)], days=3)
    assert replay["early_warning_day"] == second_day
    assert replay["hero_peak_day"] == "2026-06-20"
    assert replay["lead_days"] == expected_lead


def test_future_crown_jewel_observation_cannot_select_the_replay_campaign():
    logs = [log("A", "2026-06-28"), log("B", "2026-06-30"), log("H", "2026-07-05")]
    replay = build_replay(VENDORS, [], logs)
    assert replay["primary_campaign"] is None
    assert replay["early_warning_day"] is None
