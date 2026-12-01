#!/usr/bin/env python3
"""Check SIEM playback in Chromium. Set CHROMIUM_PATH to use a local browser."""

import json
import os
from pathlib import Path

from playwright.sync_api import Page, expect, sync_playwright

TICK_MS = 180


def expect_restart(page: Page, timestamps: list[str]) -> None:
    times = page.locator("#siem-log .s-ts")
    expect(times).to_have_count(0)
    expect(page.locator("#siem-count")).to_have_text(f"0 / {len(timestamps)}건 재생")
    expect(page.locator("#siem-live-dot")).to_be_visible()
    page.clock.run_for(TICK_MS)
    expect(times).to_have_text(timestamps[:1])


def expect_stopped(page: Page, timestamps: list[str]) -> None:
    expect(page.locator("#siem-log .s-ts")).to_have_text(timestamps[::-1])
    expect(page.locator("#siem-count")).to_have_text(f"{len(timestamps)}건")
    expect(page.locator("#siem-play")).to_have_text("▶ 이벤트 재생")
    expect(page.locator("#siem-live-dot")).to_be_hidden()


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    report = json.loads((root / "data/report.json").read_text(encoding="utf-8"))
    events = report["siem"]["events"]
    high = [event for event in events if event["severity"] == "high"]
    leaks = [event for event in high if event["source"] == "cred_leak"]
    high_times = [event["ts"] for event in high]
    leak_times = [event["ts"] for event in leaks]
    vendor_times = [event["ts"] for event in leaks if event["vendor"] == "명성정밀"]
    assert len(vendor_times) >= 2, "demo query must exercise multiple replay ticks"

    with (
        sync_playwright() as playwright,
        playwright.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH")) as browser,
    ):
        page = browser.new_page()
        page.clock.install(time="2026-01-01T00:00:00Z")
        page.goto((root / "web/login.html").as_uri())
        page.get_by_role("button", name="콘솔 접속").click()
        expect(page.locator("#tag-source")).to_contain_text("OFFLINE")
        page.locator('[data-view="siem"]').click()
        expect(page.locator("#siem-log .slog")).to_have_count(len(events))
        page.clock.pause_at("2026-01-01T01:00:00Z")
        play = page.locator("#siem-play")
        search = page.locator("#siem-search")

        play.click()
        page.clock.run_for(2 * TICK_MS)
        page.locator('[data-sev="high"]').click()
        expect_restart(page, high_times)
        page.clock.run_for(TICK_MS)
        expect(page.locator("#siem-log .sev-high .s-ts")).to_have_text(high_times[:2][::-1])
        page.locator('[data-src="cred_leak"]').click()
        expect_restart(page, leak_times)
        expect(page.locator("#siem-log .s-rule")).to_have_text("CRED-LEAK")
        search.fill("명성정밀")
        expect_restart(page, vendor_times)
        expect(page.locator("#siem-log .s-vendor")).to_have_text("명성정밀")
        page.clock.run_for((len(vendor_times) - 1) * TICK_MS)
        expect_stopped(page, vendor_times)

        search.fill("")
        play.click()
        expect_restart(page, leak_times)
        play.click()
        page.clock.run_for(2 * TICK_MS)
        expect_stopped(page, leak_times)
        play.click()
        search.fill("__no_such_siem_event__")
        page.clock.run_for(2 * TICK_MS)
        expect_stopped(page, [])
        expect(play).to_be_disabled()
        search.fill("")
        expect_stopped(page, leak_times)
        expect(play).to_be_enabled()
        print(f"SIEM replay passed in Chromium {browser.version}")


if __name__ == "__main__":
    main()
