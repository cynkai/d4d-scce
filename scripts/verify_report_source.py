#!/usr/bin/env python3
"""Check source disclosure, evidence-based brief actions, and snapshot recovery in Chromium."""

import json
import os
import re
import sys
from copy import deepcopy
from datetime import date, timedelta
from pathlib import Path
from shutil import copytree, ignore_patterns
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import urlsplit

from playwright.sync_api import Page, Route, expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import pipeline


def synthetic_partner_report(*days: str) -> dict:
    domain = "hanbit-aero.example"
    logs = [{"computername": "demo-endpoint", "host": f"vpn.{domain}", "regdate": day} for day in days]
    with patch("stealthmole_client.search_domain", side_effect=[
        ({"data": []}, None), ({"data": logs}, None),
    ]):
        report = pipeline.run("partner", domains=[domain], write=False)
    assert report["kpis"]["active_compromises"] == len(days) and not report["campaigns"]
    return report


def check_recurring_partner(page: Page, web: Path, day: str) -> None:
    earlier = (date.fromisoformat(day) - timedelta(days=1)).isoformat()
    data = web.parent / "data"
    pipeline._write_report_files(synthetic_partner_report(earlier), data, web)
    page.goto((web / "login.html").as_uri())
    page.get_by_role("button", name="콘솔 접속").click()
    tag = page.locator("#tag-source")
    expect(tag).to_have_text("SOURCE: PARTNER · OFFLINE")
    triage = page.locator('[data-view="triage"]')
    triage.click()
    cards = page.locator("#triage-list .inc")
    previous = cards.filter(has_text=earlier)
    current = cards.filter(has_text=day)
    previous.locator('[data-a="ack"]').click()
    expect(previous.locator(".st-pill")).to_have_text("조사중")

    pipeline._write_report_files(synthetic_partner_report(earlier, day), data, web)
    page.reload()
    expect(tag).to_have_text("SOURCE: PARTNER · OFFLINE")
    triage.click()
    expect(cards).to_have_count(2)
    expect(current.locator(".st-pill")).to_have_text("신규")
    current.locator('[data-a="contain"]').click()
    expect(current.locator(".st-pill")).to_have_text("조치완료")
    expect(previous.locator(".st-pill")).to_have_text("조사중")
    expect(page.locator("#nav-triage-badge")).to_have_text("1")
    print("PASS separate triage for repeated partner observations on one device", flush=True)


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


def duplicate_incident(demo: dict) -> dict:
    # Same saved-state key with different evidence. Both summary counts still match.
    report = deepcopy(demo)
    vendor = report["ranked_vendors"][0]
    rows = vendor["active_incidents"]
    rows.append({**rows[0], "high_categories": ["sso"]})
    vendor["counts"]["active_incidents"] += 1
    report["kpis"]["active_compromises"] += 1
    return report


def check_file_recovery(page: Page, web: Path, demo: dict) -> None:
    def replace_snapshot(report: dict) -> None:
        (web / "report_data.js").write_text(f"window.__REPORT__ = {json.dumps(report)};", encoding="utf-8")

    requests = []
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.on("request", lambda req: requests.append(urlsplit(req.url).path))
    page.goto((web / "login.html").as_uri())
    page.get_by_role("button", name="콘솔 접속").click()
    retry = page.get_by_role("button", name="다시 불러오기")
    expect(retry).to_be_visible()
    expect(page.locator("#ops-clock")).to_have_text(re.compile(r"\d{2}:\d{2}:\d{2} KST"))
    page.evaluate("window.beforeRetry = true")
    campaign = demo["campaigns"][0]
    for invalid in (
        {},
        {**demo, "campaigns": [{**campaign, "affected_vendors": None}]},
        {**demo, "graph": {"nodes": [], "edges": [None]}},
    ):
        replace_snapshot(invalid)
        retry.click()
        expect(retry).to_be_visible()
        expect(page.locator("#view-overview")).to_be_hidden()
        assert page.evaluate("sessionStorage.getItem('scce_triage')") is None
    legacy = dict(campaign)
    del legacy["affected_count"]
    replace_snapshot({**demo, "campaigns": [legacy, *demo["campaigns"][1:]]})
    retry.click()
    expect(page.locator("#tag-source")).to_have_text("SOURCE: MOCK · OFFLINE")
    expect(page.locator("#report-unavailable")).to_be_hidden()
    expect(page.locator("#view-overview")).to_be_visible()
    assert page.evaluate("window.beforeRetry")
    page.locator('[data-view="brief"]').click()
    expect(page.locator("#brief-body p").first).to_contain_text(f"{len(legacy['affected_vendors'])}개사")

    # A bad replacement must leave the user's existing incident state alone.
    page.locator('[data-view="triage"]').click()
    card = page.locator("#triage-list .inc").first
    card.locator('[data-a="ack"]').click()
    expect(card.locator(".st-pill")).to_have_text("조사중")
    saved = page.evaluate("sessionStorage.getItem('scce_triage')")
    for broken in ({**demo, "graph": {}}, duplicate_incident(demo)):
        replace_snapshot(broken)
        page.reload()
        expect(retry).to_be_visible()
        expect(page.locator("#triage-list .inc")).to_have_count(0)
        assert saved and page.evaluate("sessionStorage.getItem('scce_triage')") == saved
    replace_snapshot(demo)
    retry.click()
    expect(page.locator("#tag-source")).to_have_text("SOURCE: MOCK · OFFLINE")
    page.locator('[data-view="triage"]').click()
    expect(card.locator(".st-pill")).to_have_text("조사중")
    assert not any(path.endswith("/api/report") for path in requests), requests
    assert not errors, errors
    print("PASS file recovery after missing and invalid snapshots", flush=True)


def broken_links(demo: dict):
    *others, last = demo["campaigns"]
    members = last["affected_vendors"]
    yield {**demo, "campaigns": [*demo["campaigns"], last]}
    for change in (
        {"affected_vendors": None},
        {"affected_vendors": [*members[:-1], members[0]]},
        {"affected_vendors": [*members[:-1], {**members[-1], "vendor_id": "absent"}]},
        {"affected_count": len(members) + 1},
    ):
        yield {**demo, "campaigns": [*others, {**last, **change}]}
    graph = demo["graph"]
    nodes, edges = graph["nodes"], graph["edges"]
    for change in (
        {},
        {**graph, "nodes": [*nodes, nodes[0]]},
        {**graph, "nodes": [*nodes[:-1], {**nodes[-1], "label": None}]},
        {**graph, "edges": [*edges, {"source": nodes[0]["id"], "target": "absent"}]},
    ):
        yield {**demo, "graph": change}


def broken_incidents(demo: dict):
    for change in (
        {"machine_id": 2**53}, {"log_id": " "}, {"infection_date": "2026-02-30"},
        {"high_categories": None}, {"exposed_urls": "not a list"},
    ):
        report = deepcopy(demo)
        report["ranked_vendors"][0]["active_incidents"][0].update(change)
        yield report
    report = deepcopy(demo)
    report["ranked_vendors"][0]["counts"]["active_incidents"] += 1
    yield report
    yield {**demo, "kpis": {**demo["kpis"], "active_compromises": 0}}
    yield duplicate_incident(demo)


def check_report_recovery(page: Page, web: Path, demo: dict) -> None:
    vendors = demo["ranked_vendors"]
    api = {**demo, "ranked_vendors": [*vendors, vendors[0]]}
    snapshot = {**demo, "meta": {**demo["meta"], "source": "regional-feed"}}
    del snapshot["advisories"], snapshot["portfolio"]
    api_path, snapshot_path = "/api/report", "/report_data.js"
    requests = []
    delayed = {}
    blocked = set()
    suffix = "\n"
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))

    def serve(route: Route) -> None:
        path = urlsplit(route.request.url).path
        if path in (api_path, snapshot_path):
            requests.append(path)
            if path in blocked:
                delayed[path] = route
                return
        if path == api_path:
            route.fulfill(json=api)
        elif path == snapshot_path:
            route.fulfill(content_type="text/javascript", body=f"window.__REPORT__ = {json.dumps(snapshot)};{suffix}")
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
    assert requests == [api_path, snapshot_path], requests

    snapshot["advisories"] = [{**demo["advisories"][0], "vendor_id": "unknown-vendor"}]
    page.reload()
    recovery = page.locator("#report-unavailable")
    expect(recovery).to_be_visible()
    expect(recovery).to_contain_text("원래 출처")
    expect(recovery).not_to_contain_text("pipeline.py")
    expect(page.locator("#view-overview")).to_be_hidden()

    del snapshot["advisories"]
    suffix = "window.extraScriptRan = true;"
    page.reload()
    expect(recovery).to_be_visible()
    assert not page.evaluate("window.extraScriptRan")
    suffix = "\n"

    # A server can return HTTP 200 for an incomplete report. Reject it before rendering.
    for api in (*broken_links(demo), *broken_incidents(demo)):
        requests.clear()
        page.reload()
        expect(tag).to_have_text("SOURCE: REGIONAL-FEED · OFFLINE")
        assert requests == [api_path, snapshot_path], requests
    page.locator('[data-view="triage"]').click()
    cards = page.locator("#triage-list .inc")
    total = demo["kpis"]["active_compromises"]
    expect(cards).to_have_count(total)
    cards.first.locator('[data-a="contain"]').click()
    expect(page.locator("#triage-list .inc.st-CONTAINED")).to_have_count(1)
    expect(page.locator("#nav-triage-badge")).to_have_text(str(total - 1))

    # Reports that predate these sections remain usable.
    api = {key: value for key, value in demo.items() if key not in ("campaigns", "graph")}
    requests.clear()
    page.reload()
    expect(tag).to_have_text("SOURCE: MOCK · API")
    expect(page.locator("#camp-count")).to_have_text("0건")
    expect(page.locator("#graph .gnode")).to_have_count(0)
    assert requests == [api_path], requests

    # A stalled snapshot must never block a healthy API, even during HTML parsing.
    api = demo
    requests.clear()
    blocked = {snapshot_path}
    page.reload(wait_until="commit")
    expect(tag).to_have_text("SOURCE: MOCK · API")
    expect(page.locator("#view-overview")).to_be_visible()
    assert requests == [api_path], requests

    page.clock.install(time="2026-07-04T00:00:00Z")
    page.clock.pause_at("2026-07-04T01:00:00Z")

    def expire(path: str) -> None:
        with page.expect_event("requestfailed", predicate=lambda req: urlsplit(req.url).path == path):
            page.clock.fast_forward(3001)

    requests.clear()
    blocked = {api_path}
    with page.expect_request("**/api/report"):
        page.reload(wait_until="commit")
    expire(api_path)
    expect(tag).to_have_text("SOURCE: REGIONAL-FEED · OFFLINE")
    assert requests == [api_path, snapshot_path], requests
    delayed.pop(api_path).fulfill(json=demo)
    expect(tag).to_have_text("SOURCE: REGIONAL-FEED · OFFLINE")

    # The fallback gets its own deadline. Recovery should not need a navigation.
    requests.clear()
    blocked = {api_path, snapshot_path}
    with page.expect_request("**/api/report"):
        page.reload(wait_until="commit")
    with page.expect_request(lambda req: urlsplit(req.url).path == snapshot_path):
        expire(api_path)
    expire(snapshot_path)
    expect(recovery).to_be_visible()
    expect(page.locator("#view-overview")).to_be_hidden()
    assert requests == [api_path, snapshot_path], requests
    page.evaluate("window.beforeRetry = true")
    blocked.clear()
    page.locator("#report-retry").click()
    expect(tag).to_have_text("SOURCE: MOCK · API")
    expect(recovery).to_be_hidden()
    expect(page.locator("#view-overview")).to_be_visible()
    assert requests == [api_path, snapshot_path, api_path], requests
    assert page.evaluate("window.beforeRetry")
    delayed.pop(api_path).fulfill(json=snapshot)
    delayed.pop(snapshot_path).fulfill(content_type="text/javascript", body=f"window.__REPORT__ = {json.dumps(snapshot)};")
    page.clock.fast_forward(3100)
    expect(tag).to_have_text("SOURCE: MOCK · API")
    assert not errors, errors
    print("PASS API priority, snapshot validation, request deadlines and retry", flush=True)


def main() -> None:
    demo = json.loads((ROOT / "data/report.json").read_text(encoding="utf-8"))
    day = demo["meta"]["generated_today"]
    primary, *other_campaigns = demo["campaigns"]
    missing_c2 = {**demo, "campaigns": [{**primary, "c2_host": "-"}, *other_campaigns]}
    cases = [
        (synthetic_partner_report(), "partner", demo["meta"]["data_scope"], "파트너", False, None),
        (synthetic_partner_report(day), "partner", None, "파트너", True, None),
        (missing_c2, "regional-feed", None, "regional-feed", True, None),
        (demo, "mock", demo["meta"]["data_scope"], "합성", True, primary["c2_host"]),
    ]
    with TemporaryDirectory() as temp, sync_playwright() as playwright:
        web = Path(temp) / "web"
        copytree(ROOT / "web", web, ignore=ignore_patterns("report_data.js"))
        with playwright.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH")) as browser:
            with browser.new_context(offline=True) as ctx:
                check_file_recovery(ctx.new_page(), web, demo)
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
            with browser.new_context(offline=True) as ctx:
                check_recurring_partner(ctx.new_page(), web, day)
            with browser.new_context() as ctx:
                check_report_recovery(ctx.new_page(), web, demo)


if __name__ == "__main__":
    main()
