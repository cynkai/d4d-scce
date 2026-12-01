import pytest

from siem import build_siem


def test_campaign_alerts_use_qualification_day_after_its_evidence() -> None:
    # Given: a campaign qualifies before its last infection and final vendor count.
    vendors = [{"vendor_id": f"V{i}", "name": f"vendor{i}"} for i in range(1, 4)]
    stealers = [
        {"log_id": lid, "vendor_id": vid, "infection_date": day,
         "c2_host": "192.0.2.1", "stealer_family": "RedLine", "machine_id": lid}
        for lid, vid, day in [("a", "V1", "2026-06-20"),
                              ("b", "V2", "2026-06-22"),
                              ("c", "V3", "2026-06-25")]
    ]
    campaign = {"campaign_id": "CAMP-1", "log_ids": ["a", "b", "c"],
                "detected_on": "2026-06-22", "last_seen": "2026-06-25",
                "affected_count": 3, "c2_host": "192.0.2.1", "stealer_family": "RedLine"}

    # When: the full retrospective dataset is rendered as a synthetic event stream.
    events = build_siem(vendors, [], stealers, [campaign])["events"]

    # Then: both alerts occur at qualification day-end, in causal order.
    alerts = [event for event in events
              if event["rule"] in {"CAMPAIGN-CORRELATION", "EARLY-WARNING"}]
    assert [(event["rule"], event["ts"]) for event in alerts] == [
        ("CAMPAIGN-CORRELATION", "2026-06-22 23:59:59"),
        ("EARLY-WARNING", "2026-06-22 23:59:59"),
    ]
    assert all(event["ts"] <= alerts[0]["ts"] for event in events
               if event["source"] in {"stealer", "c2"}
               and event["ts"].startswith(campaign["detected_on"]))
    assert "3개 협력사" not in alerts[0]["message"]


def test_campaign_beacons_require_membership_and_qualification() -> None:
    # Given: unrelated and pre-qualification infections share the campaign C2.
    stealers = [
        {"log_id": lid, "vendor_id": lid, "infection_date": day,
         "c2_host": "192.0.2.1", "stealer_family": family, "machine_id": lid}
        for lid, day, family in [
            ("old", "2025-09-01", "RedLine"),
            ("early", "2026-06-20", "RedLine"),
            ("qualifying", "2026-06-22", "RedLine"),
            ("later", "2026-06-25", "RedLine"),
            ("other-family", "2026-06-25", "Raccoon"),
            ("non-member", "2026-06-25", "RedLine"),
        ]
    ]
    campaign = {"campaign_id": "CAMP-1", "log_ids": ["early", "qualifying", "later"],
                "detected_on": "2026-06-22", "last_seen": "2026-06-25",
                "affected_count": 3, "c2_host": "192.0.2.1", "stealer_family": "RedLine"}

    # When: the stream classifies C2 observations.
    events = build_siem([], [], stealers, [campaign])["events"]

    # Then: only campaign members observed on or after qualification are escalated.
    assert {event["vendor_id"]: (event["rule"], event["severity"])
            for event in events if event["source"] == "c2"} == {
        "old": ("C2-BEACON", "medium"),
        "early": ("C2-BEACON", "medium"),
        "qualifying": ("CAMPAIGN-C2", "critical"),
        "later": ("CAMPAIGN-C2", "critical"),
        "other-family": ("C2-BEACON", "medium"),
        "non-member": ("C2-BEACON", "medium"),
    }


@pytest.mark.parametrize("days, expected", [
    ([], None),
    (["2025-03-12"], "2025-03-12"),
    (["2025-03-12", "2025-03-12"], "2025-03-12"),
    (["2026-08-19", "2024-02-03", "2025-03-12"], "2024-02-03 ~ 2026-08-19"),
])
def test_window_covers_emitted_dates(days: list[str], expected: str | None) -> None:
    # Given: synthetic C2 observations arrive in input order, not date order.
    stealers = [{"infection_date": day, "c2_host": "192.0.2.1"} for day in days]

    # When: the event stream is built.
    result = build_siem([], [], stealers, [])

    # Then: the window describes the observed calendar days, including no events.
    assert result["stats"]["window"] == expected


def test_window_uses_emitted_sources_and_excludes_unemitted_inputs() -> None:
    # Given: leak and campaign events bracket a stealer; older inputs emit nothing.
    leaks = [{"vendor_id": "V1", "first_seen": "2024-01-02",
              "domain": "vendor.example", "source": "synthetic"}]
    stealers = [{"infection_date": "2020-01-01"},
                {"infection_date": "2025-06-01", "c2_host": "192.0.2.1"}]
    campaigns = [{"campaign_id": "CAMP-1", "log_ids": [],
                  "detected_on": "2027-02-03", "c2_host": "192.0.2.1",
                  "stealer_family": "RedLine"}]

    # When: the mixed stream is built.
    result = build_siem([], leaks, stealers, campaigns)

    # Then: only emitted events determine the date bounds.
    assert result["stats"]["window"] == "2024-01-02 ~ 2027-02-03"
