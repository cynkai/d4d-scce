#!/usr/bin/env python3
"""Check incident state across API outages and recurring observations in Chromium."""

from copy import deepcopy
import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import Locator, Page, Route, expect, sync_playwright


BLOCK_WRITES = """() => {
    const set = Storage.prototype.setItem;
    window.restoreWrites = () => { Storage.prototype.setItem = set; };
    Storage.prototype.setItem = function(key, value) {
        if (key === 'scce_triage') throw new DOMException('Full', 'QuotaExceededError');
        return set.call(this, key, value);
    };
}"""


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


def check_first_save(page: Page) -> None:
    page.add_init_script(f"({BLOCK_WRITES})()")
    page.clock.set_fixed_time("2026-07-04T00:00:00Z")
    page.goto("http://scce.example/login.html")
    page.get_by_role("button", name="콘솔 접속").click()
    open_triage(page, "PARTNER", "API")
    warning = page.locator("#triage-storage-warning")
    expect(warning).to_contain_text("SLA")
    card = page.locator("#triage-list .inc").first
    card.locator('[data-a="contain"]').click()
    expect(card.locator(".st-pill")).to_have_text("신규")
    assert page.evaluate("sessionStorage.getItem('scce_triage')") is None
    page.clock.set_fixed_time("2026-07-04T00:02:00Z")
    page.evaluate("window.restoreWrites()")
    warning.get_by_role("button", name="저장 재시도").click()
    expect(warning).to_be_hidden()
    expect(page.locator(".inc .clock").first).to_have_text("13:00")
    page.reload()
    open_triage(page, "PARTNER", "API")
    expect(warning).to_be_hidden()
    expect(card.locator(".st-pill")).to_have_text("신규")
    expect(page.locator(".inc .clock").first).to_have_text("13:00")


def check_storage_failures(page: Page, card: Locator) -> None:
    warning = page.locator("#triage-storage-warning")
    badge = page.locator("#nav-triage-badge")
    initial_count = badge.inner_text()
    initial = page.evaluate("sessionStorage.getItem('scce_triage')")
    assert initial
    page.evaluate(BLOCK_WRITES)
    success = re.compile("인시던트 접수|담당 배정|조치완료 처리|상위기관 에스컬레이션")
    for action in ("ack", "assign", "contain", "escalate", "dispatch"):
        card.locator(f'[data-a="{action}"]').click()
        expect(warning).to_be_visible()
        expect(warning).to_contain_text("저장")
        expect(page.get_by_text(success)).to_have_count(0)
        expect_fresh(card)
        expect(badge).to_have_text(initial_count)
        assert page.evaluate("sessionStorage.getItem('scce_triage')") == initial
    page.locator('[data-view="overview"]').click()
    open_triage(page, "PARTNER", "API")
    expect(warning).to_be_visible()
    page.evaluate("window.restoreWrites()")
    card.locator('[data-a="ack"]').click()
    expect(warning).to_be_hidden()
    saved = page.evaluate("sessionStorage.getItem('scce_triage')")
    assert saved != initial

    def expect_unavailable() -> None:
        expect(warning).to_be_visible()
        expect(page.locator("#triage-list .inc")).to_have_count(0)
        expect(page.locator("#triage-stats .ts")).to_have_count(0)
        expect(badge).to_have_text("")

    # Block only the first reload's triage reads, leaving authentication usable.
    page.add_init_script("""if (sessionStorage.getItem('blockTriageRead')) {
        sessionStorage.removeItem('blockTriageRead');
        const get = Storage.prototype.getItem;
        window.savedTriage = () => get.call(sessionStorage, 'scce_triage');
        window.restoreReads = () => { Storage.prototype.getItem = get; };
        Storage.prototype.getItem = function(key) {
            if (key === 'scce_triage') throw new DOMException('Unavailable', 'SecurityError');
            return get.call(this, key);
        };
    }""")
    page.evaluate("sessionStorage.setItem('blockTriageRead', '1')")
    page.reload()
    open_triage(page, "PARTNER", "API")
    expect_unavailable()
    assert page.evaluate("window.savedTriage()") == saved
    page.evaluate("window.restoreReads()")
    warning.locator("#triage-retry").click()
    expect(warning).to_be_hidden()
    expect(card.locator(".st-pill")).to_have_text("조사중")
    expect(card.locator(".assignee")).to_contain_text("미지정")
    expect(card.locator('[data-a="dispatch"]')).not_to_be_checked()
    expect(badge).to_have_text(initial_count)

    for damaged in ('{"version":', '{"version":99,"entries":{}}', '{"version":3,"entries":{"log":null}}'):
        page.evaluate("value => sessionStorage.setItem('scce_triage', value)", damaged)
        page.reload()
        open_triage(page, "PARTNER", "API")
        expect_unavailable()
        assert page.evaluate("sessionStorage.getItem('scce_triage')") == damaged
    page.evaluate("value => sessionStorage.setItem('scce_triage', value)", saved)
    page.reload()
    open_triage(page, "PARTNER", "API")
    expect(card.locator(".st-pill")).to_have_text("조사중")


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
        first = browser.new_page()
        first.route("**/*", serve)
        check_first_save(first)
        first.close()
        page = browser.new_page(timezone_id="America/Los_Angeles")
        page.route("**/*", serve)
        page.clock.set_fixed_time("2026-07-04T00:00:00Z")
        page.goto("http://scce.example/login.html")
        page.get_by_role("button", name="콘솔 접속").click()
        open_triage(page, "PARTNER", "API")
        expect(page.locator("#ops-clock")).to_have_text("09:00:00 KST")
        cards = page.locator("#triage-list .inc")
        shared = cards.filter(has_text=shared_incident["log_id"])
        partner_only = cards.filter(has_text="PARTNER-ONLY")
        check_storage_failures(page, shared)
        shared.locator('[data-a="assign"]').click()
        shared.get_by_role("checkbox", name="수동 발송 기록").check()
        partner_only.locator('[data-a="contain"]').click()

        page.clock.set_fixed_time("2026-07-04T00:02:00Z")
        api = None
        page.reload()
        open_triage(page, "MOCK", "OFFLINE")
        expect(page.locator("#ops-clock")).to_have_text("09:02:00 KST")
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
        print(f"Triage storage recovery, source isolation and recurring observations passed in Chromium {browser.version}")


if __name__ == "__main__":
    main()
