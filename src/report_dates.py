"""보고서와 재생에 사용하는 자료 기준일."""

from datetime import date

REPORT_DATE = date(2026, 7, 4)


def parse_day(value: str) -> date:
    try:
        year, month, day = value.split("-")
        return date(int(year), int(month), int(day))
    except (AttributeError, ValueError) as error:
        raise ValueError("관측일은 유효한 연-월-일 날짜여야 합니다.") from error


def observed_by(value: str, cutoff: date = REPORT_DATE) -> bool:
    return parse_day(value) <= cutoff
