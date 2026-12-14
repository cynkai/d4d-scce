"""Validate the incident identities and totals shared by reports and the triage queue."""

from datetime import date


class InvalidIncidents(ValueError):
    """An incident cannot be displayed or assigned a distinct saved state."""


def _text(value) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _machine_id(value) -> bool:
    # A partner record may supply a numeric ID instead of a computer name.
    return _text(value) or (
        type(value) in (int, float) and abs(value) < 2**53 and int(value) == value
    )


def _valid_day(value) -> bool:
    try:
        return isinstance(value, str) and date.fromisoformat(value).isoformat() == value
    except ValueError:
        return False


def _check_count(fields: dict, name: str, actual: int) -> None:
    count = fields.get(name, actual)
    if type(count) not in (int, float) or count != actual:
        raise InvalidIncidents("활성 침해 건수가 사건 목록과 일치하지 않습니다.")


def validate_incidents(report: dict) -> None:
    """Check a single source before publishing it or serving any of its records."""
    keys = set()
    for vendor in report["ranked_vendors"]:
        incidents = vendor.get("active_incidents", [])
        if not isinstance(incidents, list):
            raise InvalidIncidents("활성 침해 목록 형식이 잘못되었습니다.")
        for incident in incidents:
            if not isinstance(incident, dict):
                raise InvalidIncidents("활성 침해 항목 형식이 잘못되었습니다.")
            log = incident.get("log_id")
            machine = incident.get("machine_id")
            day = incident.get("infection_date")
            if not _text(log) or not _machine_id(machine) or not _valid_day(day):
                raise InvalidIncidents("활성 침해의 로그 ID, 단말 ID 또는 감염일이 잘못되었습니다.")
            key = (vendor["vendor_id"], log, machine, day)
            if key in keys:
                raise InvalidIncidents("같은 협력사에 로그 ID, 단말 ID, 감염일이 중복된 사건이 있습니다.")
            keys.add(key)
            categories = incident.get("high_categories")
            urls = incident.get("exposed_urls", [])
            if not isinstance(categories, list) or not categories or not all(map(_text, categories)):
                raise InvalidIncidents("활성 침해의 노출 유형 목록이 잘못되었습니다.")
            if not isinstance(urls, list) or not all(map(_text, urls)):
                raise InvalidIncidents("활성 침해의 URL 목록이 잘못되었습니다.")
        _check_count(vendor["counts"], "active_incidents", len(incidents))
    _check_count(report["kpis"], "active_compromises", len(keys))
