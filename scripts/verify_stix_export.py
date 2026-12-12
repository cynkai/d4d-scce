#!/usr/bin/env python3
"""Check offline indicator exports and STIX downloads. Use CHROMIUM_PATH for a local browser."""

from __future__ import annotations

import json
import os
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
from uuid import UUID

from playwright.sync_api import Page, expect, sync_playwright
from stix2 import parse


def download(page: Page) -> bytes:
    expect(page.locator("#stix-download")).to_be_visible()
    expect(page.locator("#export-copy")).to_be_enabled()
    with page.expect_download() as pending:
        page.locator("#stix-download").click()
    result = pending.value
    assert result.failure() is None
    assert result.suggested_filename.endswith(".json")
    path = result.path()
    assert path is not None
    content = path.read_bytes()
    assert content == page.locator("#export-pre").inner_text().encode("utf-8")
    return content


def validate_bundle(content: bytes, expected: dict[str, str], report_time: str) -> None:
    # Inspect raw properties too: the parser can supply missing STIX defaults.
    bundle = json.loads(content)
    parsed = parse(content.decode("utf-8"), allow_custom=False)
    assert parsed.type == bundle["type"] == "bundle"
    assert bundle["id"].startswith("bundle--")
    assert UUID(bundle["id"].split("--", 1)[1]).version == 4
    assert len(expected) == len(bundle["objects"]) == 4
    by_pattern = {indicator["pattern"]: indicator for indicator in bundle["objects"]}
    assert by_pattern.keys() == expected.keys()
    ids = {bundle["id"]}
    for pattern, valid_from in expected.items():
        indicator = by_pattern[pattern]
        assert indicator["type"] == "indicator"
        assert indicator["spec_version"] == "2.1"
        assert indicator["pattern_type"] == "stix"
        assert indicator["indicator_types"] == ["malicious-activity"]
        assert indicator["name"] and indicator["description"]
        assert indicator["id"].startswith("indicator--")
        assert UUID(indicator["id"].split("--", 1)[1]).version == 4
        assert indicator["id"] not in ids
        ids.add(indicator["id"])
        assert indicator["created"] == indicator["modified"] == report_time
        assert indicator["valid_from"] == valid_from
        assert "synthetic" in indicator["labels"]


def make_fixture(root: Path, destination: Path, case: str) -> dict:
    """Change only the temporary offline report, keeping non-host IOC inputs."""
    copytree(root / "web", destination / "web")
    report = json.loads((root / "data/report.json").read_text(encoding="utf-8"))
    if case == "legacy":
        for ioc in report["iocs"]:
            ioc.pop("first_seen", None)
    else:
        report["iocs"] = [ioc for ioc in report["iocs"] if ioc["type"] not in ("domain", "ipv4")]
        assert report["iocs"], "exercise non-host exclusion, not just an empty list"
        if case == "invalid-hosts":
            report["iocs"].extend([
                {"type": "domain", "value": "  "},
                {"type": "ipv4", "value": 42},
                {"type": "domain", "value": "example.test\ninvalid"},
                {"type": "domain", "value": "-"},
                {"type": "domain", "value": "host with spaces"},
                {"type": "ipv4", "value": "999.999.999.999"},
                {"type": "domain", "value": "192.0.2.25"},
                {"type": "ipv4", "value": "network.example"},
            ])
        elif case == "valid-hosts":
            report["iocs"].extend([
                {"type": "domain", "value": "intranet"},
                {"type": "domain", "value": "gateway.example."},
                {"type": "domain", "value": "시험.example"},
                {"type": "ipv4", "value": "192.0.2.25"},
            ])
    serialized = json.dumps(report, ensure_ascii=False)
    (destination / "web/report_data.js").write_text("window.__REPORT__ = " + serialized + ";\n", encoding="utf-8")
    return report


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    report = json.loads((root / "data/report.json").read_text(encoding="utf-8"))
    report_time = report["meta"]["generated_today"] + "T00:00:00.000Z"
    observables = {"domain": "domain-name", "ipv4": "ipv4-addr"}
    with TemporaryDirectory(prefix="scce-stix-") as temporary, sync_playwright() as playwright:
        with playwright.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH")) as browser:
            for case in ("default", "legacy", "no-hosts", "invalid-hosts", "valid-hosts"):
                source = root
                if case != "default":
                    source = Path(temporary) / case
                    report = make_fixture(root, source, case)
                with browser.new_context(offline=True) as context:
                    page = context.new_page()
                    page.set_default_timeout(5000)
                    page.goto((source / "web/login.html").as_uri())
                    page.get_by_role("button", name="콘솔 접속").click()
                    expect(page.locator("#tag-source")).to_contain_text("OFFLINE")
                    page.locator('[data-view="brief"]').click()
                    expect(page.locator("#stix-download")).to_be_hidden()
                    if case in ("no-hosts", "invalid-hosts"):
                        for kind in ("stix", "sigma", "blocklist"):
                            page.locator(f'[data-export="{kind}"]').click()
                            expect(page.locator("#stix-download")).to_be_hidden()
                            expect(page.locator("#export-copy")).to_be_disabled()
                            expect(page.locator("#export-pre")).to_have_text("내보낼 도메인 또는 IPv4 지표가 없습니다.")
                        print(f"PASS {case}: all formats explain the empty result and disable export", flush=True)
                    else:
                        page.locator('[data-export="stix"]').click()
                        content = download(page)
                        dates = {
                            f"[{observables[ioc['type']]}:value = '{ioc['value']}']":
                                ioc.get("first_seen", report["meta"]["generated_today"]) + "T00:00:00.000Z"
                            for ioc in report["iocs"] if ioc["type"] in observables
                        }
                        validate_bundle(content, dates, report_time)
                        text_exports = {}
                        for kind in ("sigma", "blocklist"):
                            page.locator(f'[data-export="{kind}"]').click()
                            expect(page.locator("#stix-download")).to_be_hidden()
                            expect(page.locator("#export-copy")).to_be_enabled()
                            preview = page.locator("#export-pre").inner_text()
                            text_exports[kind] = preview
                            for ioc in report["iocs"]:
                                if ioc["type"] in observables:
                                    assert ioc["value"] in preview, (kind, ioc["value"])
                        sigma = text_exports["sigma"]
                        rule_id, = [line.removeprefix("id: ") for line in sigma.splitlines() if line.startswith("id: ")]
                        assert UUID(rule_id).version == 4 and str(UUID(rule_id)) == rule_id
                        page.locator('[data-export="sigma"]').click()
                        assert page.locator("#export-pre").inner_text() == sigma, "Repeated Sigma export must retain the rule ID"
                        page.locator('[data-export="stix"]').click()
                        assert download(page) == content, "Repeated export must retain IDs and bytes"
                        print(f"PASS {case}: text exports contain all four hosts, valid STIX, identical repeated downloads", flush=True)
            print(f"STIX export passed in Chromium {browser.version}")


if __name__ == "__main__":
    main()
