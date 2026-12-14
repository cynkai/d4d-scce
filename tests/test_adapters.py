"""Adapter contract (was scripts/test_adapters.py): mock data keeps the schema fields."""
from datetime import date
from json import JSONDecodeError

import pytest

import stealthmole_client
from adapters import BaseAdapter, MockAdapter, PartnerAdapter, PartnerDataError, get_adapter


def test_mock_adapter_follows_the_schema():
    a = MockAdapter()
    vendors, leaks, stealers = a.load_vendors(), a.load_leaks(), a.load_stealers()
    assert vendors and leaks and stealers
    assert all({"vendor_id", "name", "domains"} <= v.keys() for v in vendors)
    assert all({"record_id", "email", "domain", "first_seen"} <= r.keys() for r in leaks)
    assert all({"log_id", "stealer_family", "infection_date", "credentials"} <= s.keys() for s in stealers)


def test_partner_adapter_interface_without_network():
    assert issubclass(PartnerAdapter, BaseAdapter)
    assert hasattr(PartnerAdapter, "check_connection")
    assert isinstance(get_adapter("partner"), PartnerAdapter)


@pytest.mark.parametrize("load", [PartnerAdapter.load_leaks, PartnerAdapter.load_stealers])
@pytest.mark.parametrize(("payload", "error"), [
    ({"data": []}, "private-upstream-detail"),
    (None, None),
    ([], None),
    ({"message": "private-upstream-detail"}, None),
    ({"data": {}}, None),
    ({"data": ["private-upstream-detail"]}, None),
])
def test_partner_rejects_failed_or_malformed_feed(monkeypatch, load, payload, error):
    monkeypatch.setattr(stealthmole_client, "search_domain", lambda *a, **kw: (payload, error))
    domain = "private-scope.example"
    with pytest.raises(PartnerDataError) as exc:
        load(PartnerAdapter(domains=[domain]))
    assert "private-upstream-detail" not in str(exc.value)
    assert domain not in str(exc.value)


def test_partner_rejects_undecodable_response(monkeypatch):
    def bad_response(*args, **kwargs):
        raise JSONDecodeError("private-upstream-detail", "", 0)

    monkeypatch.setattr(stealthmole_client, "search_domain", bad_response)
    with pytest.raises(PartnerDataError) as exc:
        PartnerAdapter(domains=["example.test"]).load_leaks()
    assert "private-upstream-detail" not in str(exc.value)


@pytest.mark.parametrize("retained_day", ["2026-12-01", "2026-12-02"])
@pytest.mark.parametrize("future_first", [False, True])
def test_partner_cutoff_filters_before_machine_grouping(
    monkeypatch: pytest.MonkeyPatch, retained_day: str, future_first: bool,
) -> None:
    retained = {"computername": "SYNTHETIC", "leakeddate": retained_day,
                "host": "vpn.example.test", "username": "retained"}
    future = {"computername": "SYNTHETIC", "leakeddate": "2026-12-03",
              "host": "admin.example.test", "username": "future"}
    rows = [future, retained] if future_first else [retained, future]
    monkeypatch.setattr(stealthmole_client, "search_domain",
                        lambda *args, **kwargs: ({"data": rows}, None))
    adapter = get_adapter("partner", domains=["example.test"], as_of=date(2026, 12, 2))

    logs = adapter.load_stealers()

    assert len(logs) == 1
    assert logs[0]["infection_date"] == retained_day
    assert [row["username"] for row in logs[0]["credentials"]] == ["retained"]


def test_partner_cutoff_excludes_future_only_machine(monkeypatch: pytest.MonkeyPatch) -> None:
    rows = [{"computername": "SYNTHETIC", "regdate": "2026-12-03"}]
    monkeypatch.setattr(stealthmole_client, "search_domain",
                        lambda *args, **kwargs: ({"data": rows}, None))
    adapter = PartnerAdapter(domains=["example.test"], as_of=date(2026, 12, 2))

    logs = adapter.load_stealers()

    assert logs == []


def test_partner_groups_same_calendar_day_across_domains(monkeypatch: pytest.MonkeyPatch) -> None:
    feeds = {
        "a.example": [
            {"computername": "desk", "leakeddate": "2026-7-3", "username": "a"},
            {"computername": "desk", "regdate": "2026-07-02", "username": "earlier"},
        ],
        "b.example": [
            {"computername": "desk", "regdate": "2026-07-03", "username": "b"},
            {"computername": "other", "regdate": "2026-07-03", "username": "c"},
        ],
    }
    monkeypatch.setattr(stealthmole_client, "search_domain",
                        lambda service, domain, limit: ({"data": feeds[domain]}, None))

    def load(domains):
        return PartnerAdapter(domains=domains, as_of=date(2026, 7, 3)).load_stealers()

    logs = load(list(feeds))
    assert load(list(reversed(feeds))) == logs
    assert len(logs) == 3
    assert {(log["machine_id"], log["infection_date"]): [c["username"] for c in log["credentials"]]
            for log in logs} == {
        ("desk", "2026-07-02"): ["earlier"],
        ("desk", "2026-07-03"): ["a", "b"],
        ("other", "2026-07-03"): ["c"],
    }


@pytest.mark.parametrize("raw_day", [None, "unparseable", "2026-02-30"])
def test_partner_cutoff_rejects_invalid_observation_date(
    monkeypatch: pytest.MonkeyPatch, raw_day: str | None,
) -> None:
    rows = [{"computername": "SYNTHETIC", "leakeddate": raw_day}]
    monkeypatch.setattr(stealthmole_client, "search_domain",
                        lambda *args, **kwargs: ({"data": rows}, None))
    adapter = PartnerAdapter(domains=["example.test"], as_of=date(2026, 12, 2))

    with pytest.raises(ValueError):
        adapter.load_stealers()


def test_partner_without_cutoff_preserves_raw_grouping(monkeypatch: pytest.MonkeyPatch) -> None:
    rows = [{"computername": "SYNTHETIC", "username": "undated"},
            {"computername": "SYNTHETIC", "leakeddate": "2099-01-01", "username": "future"}]
    monkeypatch.setattr(stealthmole_client, "search_domain",
                        lambda *args, **kwargs: ({"data": rows}, None))
    adapter = PartnerAdapter(domains=["example.test"])

    logs = adapter.load_stealers()

    assert len(logs) == 1
    assert logs[0]["infection_date"] is None
    assert [row["username"] for row in logs[0]["credentials"]] == ["undated", "future"]


@pytest.mark.parametrize("future_first", [False, True])
def test_partner_leak_cutoff_preserves_retained_record_id(
    monkeypatch: pytest.MonkeyPatch, future_first: bool,
) -> None:
    retained = {"leaked_date": "2026-12-02", "email": "retained@example.test"}
    future = {"leaked_date": "2026-12-03", "email": "future@example.test"}
    rows = [future, retained] if future_first else [retained, future]
    monkeypatch.setattr(stealthmole_client, "search_domain",
                        lambda *args, **kwargs: ({"data": rows}, None))
    adapter = PartnerAdapter(domains=["example.test"], as_of=date(2026, 12, 2))

    leaks = adapter.load_leaks()

    assert [(row["record_id"], row["email"], row["first_seen"]) for row in leaks] == [
        ("CL-00001", "retained@example.test", "2026-12-02")]
