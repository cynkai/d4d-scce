#!/usr/bin/env python3
"""Check offline campaign pivots and triage. Set CHROMIUM_PATH to use a local browser."""

from __future__ import annotations

import json
import os
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory

from playwright.sync_api import Page, expect, sync_playwright


def login(page: Page, root: Path) -> None:
    page.goto((root / "web/login.html").as_uri())
    page.get_by_role("button", name="콘솔 접속").click()
    expect(page.locator("#tag-source")).to_contain_text("OFFLINE")


def session_failures(page: Page, root: Path) -> None:
    page.goto((root / "web/login.html").as_uri())
    operator = page.locator("#u")
    operator.fill("offline-test")
    page.evaluate("""() => {
        const set = Storage.prototype.setItem;
        window.restoreWrites = () => { Storage.prototype.setItem = set; };
        Storage.prototype.setItem = () => { throw new DOMException('Full', 'QuotaExceededError'); };
    }""")
    connect = page.get_by_role("button", name="콘솔 접속")
    connect.click()
    expect(page.locator("#login-storage-warning")).to_be_visible()
    expect(operator).to_have_value("offline-test")
    page.evaluate("window.restoreWrites()")
    connect.click()
    expect(page.locator("#user-name")).to_have_text("offline-test")

    page.evaluate("""() => {
        const remove = Storage.prototype.removeItem;
        window.restoreRemoval = () => { Storage.prototype.removeItem = remove; };
        Storage.prototype.removeItem = () => { throw new Error('unavailable'); };
    }""")
    logout = page.get_by_role("button", name="로그아웃")
    logout.click()
    expect(page.get_by_text("로그아웃하지 못했습니다", exact=False)).to_be_visible()
    expect(page.locator("#user-name")).to_have_text("offline-test")
    page.evaluate("window.restoreRemoval()")
    logout.click()
    operator.fill("   ")
    connect.click()
    expect(page.locator("#user-name")).to_have_text("analyst@scce.example")


def vendor_campaigns(page: Page, root: Path) -> None:
    report = json.loads((root / "data/report.json").read_text(encoding="utf-8"))
    campaigns = [c for c in report["campaigns"]
                 if any(v["vendor_id"] == "V006" for v in c["affected_vendors"])]
    assert len(campaigns) == 2, "V006 must exercise both built-in campaigns"
    page.locator('[data-view="investigate"]').click()
    for campaign in campaigns:
        page.locator('.ent[data-k="vendor:V006"]').click()
        page.locator(f'#invest-detail .pivot[data-k="camp:{campaign["campaign_id"]}"]').click()
        expect(page.locator("#invest-detail .dt-name")).to_have_text(campaign["campaign_id"])
        page.locator('#invest-detail .pivot[data-k="vendor:V006"]').click()
        expect(page.locator("#invest-detail .dt-name")).to_have_text("동방센서텍")


def noncritical_pivots(page: Page, root: Path) -> None:
    report = json.loads((root / "data/report.json").read_text(encoding="utf-8"))
    page.locator('[data-view="investigate"]').click()
    vendor = next(v for v in report["ranked_vendors"] if v["vendor_id"] == "V009")
    assert not vendor["status"].startswith("CRITICAL")
    campaign = next(c for c in report["campaigns"]
                    if any(v["vendor_id"] == "V009" for v in c["affected_vendors"]))
    for key, title in (("camp:" + campaign["campaign_id"], campaign["campaign_id"]),
                       ("c2:" + campaign["c2_host"], campaign["c2_host"])):
        page.locator(f'.ent[data-k="{key}"]').click()
        # S00036 carries a V011 label but its credential hosts are outside the inventory.
        expect(page.locator('#invest-detail .pivot[data-k="vendor:V011"]')).to_have_count(0)
        page.locator('#invest-detail .pivot[data-k="vendor:V009"]').click()
        expect(page.locator("#invest-detail .dt-name")).to_have_text(vendor["name"])
        page.locator(f'#invest-detail .pivot[data-k="{key}"]').click()
        expect(page.locator("#invest-detail .dt-name")).to_have_text(title)


def update_incident_counts(report: dict) -> None:
    total = 0
    for vendor in report["ranked_vendors"]:
        count = len(vendor["active_incidents"])
        vendor["counts"]["active_incidents"] = count
        total += count
    report["kpis"]["active_compromises"] = total


def make_fixture(root: Path, destination: Path, *, legacy: bool = False) -> None:
    """Copy the offline bundle; only the temporary report gets synthetic incidents."""
    copytree(root / "web", destination / "web")
    report = json.loads((root / "data/report.json").read_text(encoding="utf-8"))
    vendors = {v["vendor_id"]: v for v in report["ranked_vendors"]}
    unique = vendors["V006"]["active_incidents"]
    incident = vendors["V007"]["active_incidents"][0].copy()
    incident["log_id"] = "SHARED-LOG"
    for vendor in vendors.values():
        vendor["active_incidents"] = [incident.copy()] if vendor["vendor_id"] in ("V007", "V003") else []
    if legacy:
        vendors["V006"]["active_incidents"] = unique
    update_incident_counts(report)
    campaign = report["campaigns"][0].copy()
    campaign.update(campaign_id="CAMP-UNRELATED", threat_actor="Unrelated Actor",
                    log_ids=["OTHER-LOG"], machines=[incident["machine_id"]],
                    affected_vendors=[{"vendor_id": key, "name": vendors[key]["name"]}
                                      for key in ("V007", "V003")], affected_count=2)
    related = campaign.copy()
    related.update(campaign_id="CAMP-RELATED", threat_actor="Related Actor", log_ids=["SHARED-LOG"],
                   affected_vendors=[{"vendor_id": key, "name": vendors[key]["name"]}
                                     for key in ("V007", "V006")])
    report["campaigns"] = [campaign, related]
    (destination / "web/report_data.js").write_text(
        "window.__REPORT__ = " + json.dumps(report, ensure_ascii=False) + ";\n", encoding="utf-8")


def incident_attribution(page: Page, _root: Path) -> None:
    page.locator('[data-view="triage"]').click()
    cards = page.locator(".inc")
    expect(cards).to_have_count(2)
    member = cards.filter(has_text="태성회로")
    expect(member.locator(".inc-tags .chip")).to_have_text("CAMP-RELATED · Related Actor")
    # The second vendor shares the log, but is outside the related campaign.
    expect(cards.filter(has_text="세종전술통신").locator(".inc-tags .chip")).to_have_count(0)


def shared_log_state(page: Page, _root: Path) -> None:
    page.locator('[data-view="triage"]').click()
    first = page.locator(".inc").filter(has_text="태성회로").filter(has_text="SHARED-LOG")
    second = page.locator(".inc").filter(has_text="세종전술통신").filter(has_text="SHARED-LOG")
    expect(first).to_have_count(1)
    expect(second).to_have_count(1)
    expect(page.locator("#nav-triage-badge")).to_have_text("2")
    first.locator('.inc-actions button[data-a="assign"]').click()
    first.locator('.inc-actions button[data-a="contain"]').click()
    for reloaded in (False, True):
        if reloaded:
            page.reload()
            expect(page.locator("#tag-source")).to_contain_text("OFFLINE")
            expect(page.locator("#nav-triage-badge")).to_have_text("1")
            page.locator('[data-view="triage"]').click()
        expect(first.locator(".st-pill")).to_have_text("조치완료")
        expect(first.locator(".assignee")).to_contain_text("김분석")
        expect(second.locator(".st-pill")).to_have_text("신규")
        expect(second.locator(".assignee")).to_contain_text("미지정")
        expect(second.locator('.inc-actions button[data-a="ack"]')).to_be_enabled()
        expect(page.locator("#nav-triage-badge")).to_have_text("1")


def advisory_handoff(page: Page, root: Path) -> None:
    report = json.loads((root / "data/report.json").read_text(encoding="utf-8"))
    notice = next(a for a in report["advisories"] if a["vendor_id"] == "V003")
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    triage = page.locator('[data-view="triage"]')
    triage.click()
    card = page.locator(".inc").filter(has_text="세종전술통신")
    marker = card.get_by_role("checkbox", name="수동 발송 기록")
    card.get_by_role("button", name="통보문 보기").click()
    advisory = page.locator("#detail-body .advisory")
    copy = advisory.get_by_role("button", name="통보문 복사")
    expect(copy).to_be_focused()
    assert advisory.locator("pre").text_content() == notice["notice_draft"]

    manual = page.get_by_text("통보문 본문을 선택해 복사하세요.", exact=False)
    copied = page.get_by_text("통보문 복사됨", exact=True)
    page.evaluate("() => Object.defineProperty(navigator, 'clipboard', {value: undefined, configurable: true})")
    copy.click()
    expect(manual).to_be_visible()
    page.evaluate("""() => Object.defineProperty(navigator, 'clipboard', {configurable: true, value: {
        writeText(text) {
            window.requestedNotice = text;
            return new Promise(resolve => { window.finishWrite = resolve; });
        }
    }})""")
    copy.click()
    assert page.evaluate("window.requestedNotice") == notice["notice_draft"]
    expect(copied).to_have_count(0)
    expect(copy).to_have_text("통보문 복사")
    page.evaluate("() => window.finishWrite()")
    expect(copied).to_be_visible()
    page.evaluate("""() => { navigator.clipboard.writeText = async () => { throw Error('permission denied'); }; }""")
    copy.click()
    expect(manual).to_be_visible()
    assert not errors, errors

    triage.click()
    expect(marker).not_to_be_checked()
    requests = []
    page.on("request", lambda request: requests.append(request.url))
    marker.check()
    expect(marker).to_be_checked()
    assert not requests, requests
    other = page.locator(".inc").filter(has_text="태성회로").get_by_role("checkbox", name="수동 발송 기록")
    for checked in (True, False):
        page.reload()
        triage.click()
        expect(marker).to_be_checked(checked=checked)
        expect(other).not_to_be_checked()
        if checked:
            marker.uncheck()

    page.evaluate("() => { Storage.prototype.setItem = () => { throw Error('storage unavailable'); }; }")
    marker.click()
    expect(marker).not_to_be_checked()
    expect(page.locator("#triage-storage-warning")).to_contain_text("저장하지 못해")
    page.reload()
    triage.click()
    expect(marker).not_to_be_checked()


def sla_deadline(page: Page, _root: Path) -> None:
    clock = page.locator("#ops-clock")
    expect(clock).to_have_text("23:59:59 KST")
    page.locator('[data-view="triage"]').click()
    cards = page.locator("#triage-list .inc")
    counter = page.locator("#triage-stats .breach b")
    expect(cards.locator(".clock")).to_have_text(["15:00"] * 4)
    cards.nth(1).get_by_role("button", name="접수").click()
    cards.nth(2).get_by_role("button", name="조치완료").click()
    cards.nth(3).get_by_role("button", name="에스컬레이션").click()

    # The wall clock crosses midnight before the first full second of the SLA.
    page.clock.run_for(400)
    expect(clock).to_have_text("00:00:00 KST")
    expect(cards.first.locator(".clock")).to_have_text("15:00")
    page.clock.run_for(600)
    expect(cards.first.locator(".clock")).to_have_text("14:59")

    # Simulate returning to the tab after a minute without timer callbacks.
    page.clock.set_system_time("2026-07-04T15:01:00.600Z")
    page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
    expect(clock).to_have_text("00:01:00 KST")
    expect(cards.first.locator(".clock")).to_have_text("13:59")
    page.clock.fast_forward(14 * 60 * 1000 - 2000)
    expect(cards.locator(".clock")).to_have_text(["00:01", "00:01", "완료 ✓", "이관됨"])
    expect(counter).to_have_text("0")
    page.clock.run_for(999)
    expect(clock).to_have_text("00:14:59 KST")
    expect(cards.first.locator(".clock")).to_have_text("00:01")
    expect(counter).to_have_text("0")
    page.clock.run_for(1)
    expect(cards.locator(".clock")).to_have_text(["SLA 위반", "SLA 위반", "완료 ✓", "이관됨"])
    expect(counter).to_have_text("2")

    cards.nth(0).get_by_role("button", name="조치완료").click()
    expect(counter).to_have_text("1")
    cards.nth(1).get_by_role("button", name="에스컬레이션").click()
    expect(counter).to_have_text("0")


def legacy_state(page: Page, _root: Path) -> None:
    # The old log-only format is test input; assertions use only the visible UI.
    page.evaluate("""() => sessionStorage.setItem('scce_triage', JSON.stringify({
        C00003: {status: 'INVESTIGATING', assignee: '이대응', dispatched: true, deadline: 1},
        'SHARED-LOG': {status: 'CONTAINED', assignee: '박관제', dispatched: true, deadline: 1}
    }))""")
    unique = page.locator(".inc").filter(has_text="동방센서텍").filter(has_text="C00003")
    shared = page.locator(".inc").filter(has_text="SHARED-LOG")
    for _ in range(2):
        page.reload()
        expect(page.locator("#tag-source")).to_contain_text("OFFLINE")
        expect(page.locator("#nav-triage-badge")).to_have_text("3")
        page.locator('[data-view="triage"]').click()
        expect(unique.locator(".st-pill")).to_have_text("조사중")
        expect(unique.locator(".assignee")).to_contain_text("이대응")
        expect(unique.get_by_role("checkbox", name="수동 발송 기록")).to_be_checked()
        expect(unique.locator(".clock")).to_have_text("SLA 위반")
        expect(shared).to_have_count(2)
        for card in shared.all():
            expect(card.locator(".st-pill")).to_have_text("신규")
            expect(card.locator(".assignee")).to_contain_text("미지정")
            expect(card.get_by_role("checkbox", name="수동 발송 기록")).not_to_be_checked()
            expect(card.locator(".clock")).not_to_have_text("SLA 위반")
        expect(page.locator("#nav-triage-badge")).to_have_text("3")


def vendor_keyed_legacy_state(page: Page, bundle: Path) -> None:
    snapshot = bundle / "web/report_data.js"
    script = snapshot.read_text(encoding="utf-8").strip()
    report = json.loads(script.removeprefix("window.__REPORT__ = ").removesuffix(";"))
    vendors = {v["vendor_id"]: v for v in report["ranked_vendors"]}
    first = vendors["V007"]["active_incidents"][0]
    first["log_id"] = "C00001"
    vendors["V003"]["active_incidents"] = [first.copy()]
    vendors["V006"]["active_incidents"] = [
        dict(first, log_id=log_id, infection_date=day) for log_id, day in (
            ("C00003", "2026-07-02"), ("C00003", "2026-07-03"),
            ("CDS-fixture", "2026-07-02"), ("custom-log", "2026-07-02"),
        )
    ]
    update_incident_counts(report)
    pairs = [["V007", "C00001"], ["V006", "C00003"], ["V006", "CDS-fixture"], ["V006", "custom-log"]]
    page.evaluate("""pairs => {
        const prior = {status: 'CONTAINED', assignee: '이대응', dispatched: true, deadline: 1};
        const entries = Object.fromEntries(pairs.map(pair => [JSON.stringify(pair), prior]));
        sessionStorage.setItem('scce_triage', JSON.stringify({version: 2, entries}));
    }""", pairs)

    def reload_report(source: str) -> None:
        report["meta"]["source"] = source
        snapshot.write_text("window.__REPORT__ = " + json.dumps(report) + ";", encoding="utf-8")
        page.reload()
        expect(page.locator("#tag-source")).to_have_text(f"SOURCE: {source.upper()} · OFFLINE")
        page.locator('[data-view="triage"]').click()

    cards = page.locator("#triage-list .inc")
    reload_report("partner")
    expect(cards.locator(".st-pill")).to_have_text(["신규"] * 6)
    reload_report("mock")
    migrated = cards.filter(has_text="태성회로").filter(has_text="C00001")
    expect(migrated.locator(".st-pill")).to_have_text("조치완료")
    expect(migrated.locator(".assignee")).to_contain_text("이대응")
    expect(migrated.get_by_role("checkbox", name="수동 발송 기록")).to_be_checked()
    expect(cards.filter(has_text="세종전술통신").locator(".st-pill")).to_have_text("신규")
    expect(cards.filter(has_text="동방센서텍").locator(".st-pill")).to_have_text(["신규"] * 4)
    first["infection_date"] = "2026-07-01"
    reload_report("mock")
    expect(migrated.locator(".st-pill")).to_have_text("신규")
    expect(migrated.locator(".assignee")).to_contain_text("미지정")


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    with TemporaryDirectory(prefix="scce-campaign-") as temporary, sync_playwright() as playwright:
        fixture = Path(temporary) / "shared"
        legacy_fixture = Path(temporary) / "legacy"
        make_fixture(root, fixture)
        make_fixture(root, legacy_fixture, legacy=True)
        with playwright.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH")) as browser:
            with browser.new_context(offline=True) as context:
                session_failures(context.new_page(), root)
                print("PASS session_failures", flush=True)
            for scenario, bundle in (
                (vendor_campaigns, root), (noncritical_pivots, root),
                (incident_attribution, fixture), (shared_log_state, fixture), (advisory_handoff, root),
                (legacy_state, legacy_fixture), (vendor_keyed_legacy_state, legacy_fixture),
                (sla_deadline, root),
            ):
                with browser.new_context(offline=True, timezone_id="UTC") as context:
                    page = context.new_page()
                    page.set_default_timeout(5000)
                    if scenario is sla_deadline:
                        page.clock.install(time="2026-07-04T14:00:00Z")
                        page.clock.pause_at("2026-07-04T14:59:59.600Z")
                    login(page, bundle)
                    scenario(page, bundle)
                    print(f"PASS {scenario.__name__}", flush=True)
            print(f"Campaign links and triage passed in Chromium {browser.version}")


if __name__ == "__main__":
    main()
