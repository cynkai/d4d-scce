#!/usr/bin/env python3
"""Check source disclosure, evidence-based brief actions, and snapshot recovery in Chromium."""

import json
import os
import re
import sys
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import urlsplit

from playwright.sync_api import Page, Route, expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import pipeline


def synthetic_partner_report(day: str, *, active: bool) -> dict:
    domain = "hanbit-aero.example"
    logs = [{"computername": "demo-endpoint", "host": f"vpn.{domain}", "regdate": day}] if active else []
    with patch("stealthmole_client.search_domain", side_effect=[
        ({"data": []}, None), ({"data": logs}, None),
    ]):
        report = pipeline.run("partner", domains=[domain], write=False)
    assert report["kpis"]["active_compromises"] == int(active) and not report["campaigns"]
    return report


def check_brief(page: Page, source: str, label: str, active: bool, c2: str | None) -> None:
    expected = re.compile(re.escape(label), re.IGNORECASE)
    expect(page.locator("#tag-source")).to_have_text(f"SOURCE: {source.upper()} · OFFLINE")
    expect(page.locator("#mission-scope")).to_contain_text(expected)
    if source != "mock":
        expect(page.locator("#mission-scope")).not_to_contain_text("합성/가공 데이터")
        expect(page.locator(".rail")).not_to_contain_text("합성/공개 데이터")
        expect(page.locator("#foot")).to_contain_text(expected)
        expect(page.locator("#foot")).not_to_contain_text("전부 가공")
    page.locator('[data-view="brief"]').click()
    meta = page.locator("#brief-body .b-meta")
    expect(meta).to_contain_text(expected)
    brief = page.locator("#brief-body")
    expect(brief).not_to_contain_text("C2(-)")
    actions = brief.locator("h3", has_text="권고 사항").locator("xpath=following-sibling::ul[1]")
    expect(actions).to_be_visible()
    screen_actions = actions.inner_text()
    assert "모니터링" in screen_actions
    assert ("초기화" in screen_actions) == active and ("격리" in screen_actions) == active, screen_actions
    assert ("차단" in screen_actions) == bool(c2), screen_actions
    if c2:
        assert c2 in screen_actions
    if source != "mock":
        expect(meta).not_to_contain_text("합성/가공 데이터")
        expect(brief).not_to_contain_text("실제와 무관")
        expect(brief.locator("h3").filter(has_text="합성 정답셋")).to_have_count(0)

    page.emulate_media(media="print")
    expect(actions).to_be_visible()
    assert actions.inner_text() == screen_actions
    expect(meta).to_be_visible()
    expect(meta).to_contain_text(expected)
    page.emulate_media(media="screen")

    # Capture the exact text handed to the clipboard without touching the host clipboard.
    page.evaluate("""() => Object.defineProperty(navigator, 'clipboard', {
        configurable: true, value: {writeText: async text => { window.copiedBrief = text; }}
    })""")
    page.locator("#brief-copy").click()
    expect(page.get_by_text("브리프 복사됨", exact=True)).to_be_visible()
    assert page.evaluate("window.copiedBrief") == re.sub(r"\n{3,}", "\n\n", brief.inner_text())

    if source == "partner":
        page.evaluate("""() => { navigator.clipboard.writeText = async () => {
            throw new Error('clipboard unavailable');
        }; }""")
        page.locator("#brief-copy").click()
        expect(page.get_by_text("선택해 복사", exact=False)).to_be_visible()


def check_report_recovery(page: Page, web: Path, demo: dict) -> None:
    vendors = demo["ranked_vendors"]
    api = {**demo, "ranked_vendors": [*vendors, vendors[0]]}
    snapshot = {**demo, "meta": {**demo["meta"], "source": "regional-feed"}}
    del snapshot["advisories"], snapshot["portfolio"]
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))

    def serve(route: Route) -> None:
        path = urlsplit(route.request.url).path
        if path == "/api/report":
            route.fulfill(json=api)
        elif path == "/report_data.js":
            route.fulfill(content_type="text/javascript", body=f"window.__REPORT__ = {json.dumps(snapshot)};")
        elif path in {"/login.html", "/index.html", "/app.js", "/styles.css"}:
            route.fulfill(path=web / path[1:])
        else:
            route.fulfill(status=404)

    page.route("**/*", serve)
    page.goto("http://scce.example/login.html")
    page.get_by_role("button", name="콘솔 접속").click()
    tag = page.locator("#tag-source")
    expect(tag).to_have_text("SOURCE: REGIONAL-FEED · OFFLINE")
    expect(page.locator("#view-overview")).to_be_visible()

    snapshot["advisories"] = [{**demo["advisories"][0], "vendor_id": "unknown-vendor"}]
    page.reload()
    recovery = page.locator("#report-unavailable")
    expect(recovery).to_be_visible()
    expect(recovery).to_contain_text("원래 출처")
    expect(recovery).not_to_contain_text("pipeline.py")
    expect(page.locator("#view-overview")).to_be_hidden()

    api = demo
    page.reload()
    expect(tag).to_have_text("SOURCE: MOCK · API")
    expect(page.locator("#view-overview")).to_be_visible()
    assert not errors, errors
    print("PASS invalid API fallback, invalid snapshot, and restored API", flush=True)


def main() -> None:
    demo = json.loads((ROOT / "data/report.json").read_text(encoding="utf-8"))
    day = demo["meta"]["generated_today"]
    primary, *other_campaigns = demo["campaigns"]
    missing_c2 = {**demo, "campaigns": [{**primary, "c2_host": "-"}, *other_campaigns]}
    cases = [
        (synthetic_partner_report(day, active=False), "partner", demo["meta"]["data_scope"], "파트너", False, None),
        (synthetic_partner_report(day, active=True), "partner", None, "파트너", True, None),
        (missing_c2, "regional-feed", None, "regional-feed", True, None),
        (demo, "mock", demo["meta"]["data_scope"], "합성", True, primary["c2_host"]),
    ]
    with TemporaryDirectory() as temp, sync_playwright() as playwright:
        web = Path(temp) / "web"
        copytree(ROOT / "web", web)
        with playwright.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH")) as browser:
            for fixture, source, scope, label, active, host in cases:
                meta = {**fixture["meta"], "source": source}
                if scope is None:
                    meta.pop("data_scope")
                else:
                    meta["data_scope"] = scope
                report = {**fixture, "meta": meta, "evaluation": fixture["evaluation"] if source == "mock" else None}
                payload = json.dumps(report, ensure_ascii=False)
                (web / "report_data.js").write_text(f"window.__REPORT__ = {payload};", encoding="utf-8")
                with browser.new_context(offline=True) as ctx:
                    page = ctx.new_page()
                    page.goto((web / "login.html").as_uri())
                    page.get_by_role("button", name="콘솔 접속").click()
                    check_brief(page, source, label, active, host)
                    print(f"PASS {source}, scope={scope!r}", flush=True)
            with browser.new_context() as ctx:
                check_report_recovery(ctx.new_page(), web, demo)


if __name__ == "__main__":
    main()
