#!/usr/bin/env python3
"""Check report source disclosure, snapshot fallback, and recovery in Chromium."""

import json
import os
import re
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from playwright.sync_api import Page, Route, expect, sync_playwright


def check_brief(page: Page, source: str, label: str) -> None:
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
    if source != "mock":
        expect(meta).not_to_contain_text("합성/가공 데이터")
        expect(brief).not_to_contain_text("실제와 무관")
        expect(brief.locator("h3").filter(has_text="합성 정답셋")).to_have_count(0)

    page.emulate_media(media="print")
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
    root = Path(__file__).resolve().parents[1]
    demo = json.loads((root / "data/report.json").read_text(encoding="utf-8"))
    cases = [
        ("partner", demo["meta"]["data_scope"], "파트너"),
        ("partner", None, "파트너"),
        ("regional-feed", None, "regional-feed"),
        ("mock", demo["meta"]["data_scope"], "합성"),
    ]
    with TemporaryDirectory() as temp, sync_playwright() as playwright:
        web = Path(temp) / "web"
        copytree(root / "web", web)
        with playwright.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH")) as browser:
            for source, scope, label in cases:
                meta = {**demo["meta"], "source": source}
                if scope is None:
                    meta.pop("data_scope")
                else:
                    meta["data_scope"] = scope
                report = {**demo, "meta": meta, "evaluation": demo["evaluation"] if source == "mock" else None}
                payload = json.dumps(report, ensure_ascii=False)
                (web / "report_data.js").write_text(f"window.__REPORT__ = {payload};", encoding="utf-8")
                with browser.new_context(offline=True) as ctx:
                    page = ctx.new_page()
                    page.goto((web / "login.html").as_uri())
                    page.get_by_role("button", name="콘솔 접속").click()
                    check_brief(page, source, label)
                    print(f"PASS {source}, scope={scope!r}", flush=True)
            with browser.new_context() as ctx:
                check_report_recovery(ctx.new_page(), web, demo)


if __name__ == "__main__":
    main()
