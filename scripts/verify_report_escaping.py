#!/usr/bin/env python3
"""보고서 값에 든 마크업이 대시보드에서 실행되지 않고 글자로 보이는지 Chromium에서 확인한다.

파트너 보고서는 외부에서 온 자료다. 업체 차수·임무 가중치·순위·위협 분류·캠페인 신뢰도 같은 값에 HTML이 들어 있어도
화면은 그대로 글자로 보여야 하고, 스크립트(onerror 등)는 한 번도 실행되면 안 된다.
"""

import json
import os
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory

from playwright.sync_api import expect, sync_playwright


def payload(n: int) -> str:
    return f'<img src="xss-{n}" onerror="window.__xss=(window.__xss||0)+1">'


def poison(report: dict) -> dict:
    vendor = report["ranked_vendors"][0]
    vendor["tier"] = payload(1)
    vendor["breakdown"]["mission_multiplier"] = payload(3)
    vendor["rank_analytics"]["rank"] = payload(4)
    categories = vendor["category_breakdown"]
    first = next(iter(categories))
    categories[payload(5)] = categories.pop(first)
    report["campaigns"][0]["confidence"] = payload(6)
    return report


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    report = poison(json.loads((root / "data/report.json").read_text(encoding="utf-8")))
    with TemporaryDirectory() as temp, sync_playwright() as playwright:
        web = Path(temp) / "web"
        copytree(root / "web", web)
        (web / "report_data.js").write_text(
            f"window.__REPORT__ = {json.dumps(report, ensure_ascii=False)};", encoding="utf-8")
        with playwright.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH")) as browser:
            with browser.new_context(offline=True) as ctx:
                page = ctx.new_page()
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.goto((web / "login.html").as_uri())
                page.get_by_role("button", name="콘솔 접속").click()
                expect(page.locator(".vrow").first).to_contain_text('<img src="xss-1"')
                page.locator(".vrow").first.click()
                expect(page.locator(".dt-crit")).to_contain_text('<img src="xss-1"')
                for view in ("siem", "triage", "investigate", "brief", "overview"):
                    page.locator(f'[data-view="{view}"]').click()
                    page.wait_for_timeout(300)
                assert page.evaluate("window.__xss || 0") == 0, "보고서 값의 스크립트가 실행됨"
                assert page.locator('img[src^="xss-"]').count() == 0, "보고서 값이 <img>로 삽입됨"
                assert not errors, errors
                print("PASS 보고서 값의 마크업이 글자로 표시되고 실행되지 않음", flush=True)


if __name__ == "__main__":
    main()
