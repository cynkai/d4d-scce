#!/usr/bin/env python3
"""Check incident state across API outages and recurring observations in Chromium."""

from copy import deepcopy
import json
import os
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import Locator, Page, Route, expect, sync_playwright


def open_triage(page: Page, source: str, delivery: str) -> None:
    expect(page.locator("#tag-source")).to_have_text(f"SOURCE: {source} · {delivery}")
    page.locator('[data-view="triage"]').click()


def expect_fresh(card: Locator) -> None:
    expect(card.locator(".st-pill")).to_have_text("신규")
    expect(card.locator(".assignee")).to_contain_text("미지정")
    expect(card.get_by_role("checkbox", name="수동 발송 기록")).not_to_be_checked()
    expect(card.locator(".clock")).to_have_text("15:00")


def expect_partner_state(shared: Locator, partner_only: Locator) -> None:
    expect(shared.locator(".st-pill")).to_have_text("조사중")
    expect(shared.locator(".assignee")).to_contain_text("김분석")
    expect(shared.get_by_role("checkbox", name="수동 발송 기록")).to_be_checked()
    expect(shared.locator(".clock")).to_have_text("13:00")
    expect(partner_only.locator(".st-pill")).to_have_text("조치완료")


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    demo = json.loads((root / "data/report.json").read_text(encoding="utf-8"))
    partner = deepcopy(demo)
    partner["meta"]["source"] = "partner"
    vendors = {v["vendor_id"]: v for v in partner["ranked_vendors"]}
    shared_incident = vendors["V007"]["active_incidents"][0]
    vendors["V003"]["active_incidents"][0]["log_id"] = "PARTNER-ONLY"
    api = partner
    snapshot = demo

    def serve(route: Route) -> None:
        path = urlsplit(route.request.url).path
        if path == "/api/report":
            if api is None:
                route.fulfill(status=503, json={"detail": "temporarily unavailable"})
            else:
                route.fulfill(json=api)
        elif path == "/report_data.js":
            route.fulfill(content_type="text/javascript", body=f"window.__REPORT__ = {json.dumps(snapshot)};")
        elif path in {"/login.html", "/index.html", "/app.js", "/styles.css"}:
            route.fulfill(path=root / "web" / path[1:])
        else:
            route.fulfill(status=404)

    with (
        sync_playwright() as playwright,
        playwright.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH")) as browser,
    ):
        page = browser.new_page()
        page.route("**/*", serve)
        page.clock.set_fixed_time("2026-07-04T00:00:00Z")
        page.goto("http://scce.example/login.html")
        page.get_by_role("button", name="콘솔 접속").click()
        open_triage(page, "PARTNER", "API")
        cards = page.locator("#triage-list .inc")
        shared = cards.filter(has_text=shared_incident["log_id"])
        partner_only = cards.filter(has_text="PARTNER-ONLY")
        for action in ("ack", "assign"):
            shared.locator(f'[data-a="{action}"]').click()
        shared.get_by_role("checkbox", name="수동 발송 기록").check()
        partner_only.locator('[data-a="contain"]').click()

        page.clock.set_fixed_time("2026-07-04T00:02:00Z")
        api = None
        page.reload()
        open_triage(page, "MOCK", "OFFLINE")
        expect_fresh(shared)
        shared.locator('[data-a="contain"]').click()
        expect(partner_only).to_have_count(0)

        api = partner
        page.reload()
        open_triage(page, "PARTNER", "API")
        expect_partner_state(shared, partner_only)

        api, snapshot = None, partner
        page.reload()
        open_triage(page, "PARTNER", "OFFLINE")
        expect_partner_state(shared, partner_only)

        api = partner
        for field, replacement in (("infection_date", "2026-07-04"), ("machine_id", "OTHER-MACHINE")):
            original = shared_incident[field]
            shared_incident[field] = replacement
            page.reload()
            open_triage(page, "PARTNER", "API")
            expect_fresh(shared)
            shared.locator('[data-a="escalate"]').click()
            shared_incident[field] = original
            page.reload()
            open_triage(page, "PARTNER", "API")
            expect_partner_state(shared, partner_only)

        api = {**partner, "advisories": []}
        page.reload()
        open_triage(page, "PARTNER", "API")
        expect(shared.get_by_role("button", name="통보문 보기")).to_be_disabled()
        expect(partner_only.get_by_role("checkbox", name="수동 발송 기록")).to_be_disabled()
        recorded = shared.get_by_role("checkbox", name="수동 발송 기록")
        expect(recorded).to_be_checked()
        recorded.uncheck()
        expect(recorded).to_be_disabled()
        page.reload()
        open_triage(page, "PARTNER", "API")
        expect(recorded).not_to_be_checked()

        api, snapshot = None, demo
        page.reload()
        open_triage(page, "MOCK", "OFFLINE")
        expect(shared.locator(".st-pill")).to_have_text("조치완료")
        print(f"Triage source isolation, fallback, and recurring observations passed in Chromium {browser.version}")


if __name__ == "__main__":
    main()
