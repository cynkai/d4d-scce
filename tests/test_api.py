import json
from pathlib import Path
from shutil import copytree

import pytest
from fastapi.testclient import TestClient

import pipeline
import report_storage
from api import server
from api.server import app

client = TestClient(app, base_url="http://127.0.0.1:8000")


def test_report_and_vendor_endpoints():
    r = client.get("/api/report")
    assert r.status_code == 200
    top = r.json()["ranked_vendors"][0]["vendor_id"]
    assert client.get(f"/api/vendor/{top}").json()["vendor_id"] == top
    assert client.get("/api/vendor/NOPE").status_code == 404


def test_dashboard_is_served():
    assert client.get("/").status_code == 200


@pytest.mark.parametrize("method", ["GET", "HEAD"])
def test_served_snapshot_is_not_cached_between_report_replacements(method):
    response = client.request(method, "/report_data.js?v=20")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"


@pytest.fixture
def saved_report_path(monkeypatch, tmp_path):
    report_path = tmp_path / "report.json"
    monkeypatch.setattr(server, "DATA", report_path)
    return report_path


def assert_unavailable(vid):
    for url in ("/api/report", f"/api/vendor/{vid}", f"/api/advisory/{vid}"):
        response = client.get(url)
        assert response.status_code == 503
        detail = response.json()["detail"]
        assert "report.json" in detail
        assert "pipeline.py" not in detail


EMPTY_REPORT = {
    "meta": {"source": "partner", "generated_today": "2026-07-04"},
    "kpis": {},
    "ranked_vendors": [],
}


def report_bytes(**fields):
    return json.dumps({**EMPTY_REPORT, **fields}).encode()


@pytest.mark.parametrize("contents", [
    pytest.param(None, id="missing"),
    pytest.param(b'{"ranked_vendors":', id="invalid-json"),
    pytest.param(b"\xff", id="invalid-utf8"),
    pytest.param(b"null", id="null-report"),
    pytest.param(b'{"meta":{"source":"partner"}}', id="missing-index"),
    pytest.param(report_bytes(meta={"source": "partner"}), id="missing-date"),
    pytest.param(report_bytes(meta={"source": "partner", "generated_today": "2026-02-30"}), id="impossible-date"),
    pytest.param(report_bytes(meta={"generated_today": "2026-07-04"}), id="missing-source"),
    pytest.param(report_bytes(kpis=[]), id="invalid-kpis"),
    pytest.param(report_bytes(ranked_vendors={}), id="invalid-vendors"),
    pytest.param(report_bytes(advisories=None), id="invalid-advisories"),
    pytest.param(report_bytes(campaigns=None), id="null-campaigns"),
    pytest.param(report_bytes(graph=None), id="null-graph"),
    pytest.param(report_bytes(graph={}), id="incomplete-graph"),
    pytest.param(report_bytes(graph={"nodes": None, "edges": []}), id="null-nodes"),
    pytest.param(report_bytes(graph={"nodes": [], "edges": {}}), id="invalid-edges"),
    pytest.param(report_bytes(extra=[float("nan")]), id="nonfinite-extra"),
    pytest.param(report_bytes(extra=["1e400"]).replace(b'"1e400"', b"1e400"), id="nonfinite-exponent"),
])
def test_report_read_failure_returns_service_unavailable(saved_report_path, contents):
    if contents is not None:
        saved_report_path.write_bytes(contents)

    assert_unavailable("example")
    assert (saved_report_path.read_bytes() if saved_report_path.exists() else None) == contents


@pytest.mark.parametrize(("index", "overrides"), [
    pytest.param("ranked_vendors", None, id="null-row"),
    pytest.param("ranked_vendors", {}, id="duplicate-vendor"),
    pytest.param("ranked_vendors", {"vendor_id": "new", "risk_score": True}, id="boolean-score"),
    pytest.param("ranked_vendors", {"vendor_id": "new", "confidence": {"score": "0.5"}}, id="string-confidence"),
    pytest.param("ranked_vendors", {"vendor_id": "new", "counts": []}, id="invalid-counts"),
    pytest.param("advisories", {}, id="duplicate-advisory"),
    pytest.param("advisories", {"vendor_id": " "}, id="blank-advisory-id"),
    pytest.param("advisories", {"vendor_id": "absent"}, id="dangling-advisory"),
    pytest.param("campaigns", {}, id="duplicate-campaign"),
    pytest.param("campaigns", {"campaign_id": " "}, id="blank-campaign"),
    pytest.param("campaigns", {"campaign_id": "new", "affected_vendors": None}, id="null-members"),
    pytest.param("campaigns", {"campaign_id": "new", "affected_count": 0}, id="wrong-member-count"),
])
def test_invalid_trailing_row_rejects_all_reads_until_repaired(saved_report_path, index, overrides):
    report = json.loads((Path(pipeline.__file__).parent / "data" / "report.json").read_bytes())
    advisory = report["advisories"][0]
    vid = advisory["vendor_id"]
    vendor = next(v for v in report["ranked_vendors"] if v["vendor_id"] == vid)
    invalid_row = {**report[index][0], **overrides} if overrides is not None else None
    incomplete = {**report, index: [*report[index], invalid_row]}
    contents = json.dumps(incomplete).encode()
    saved_report_path.write_bytes(contents)
    assert_unavailable(vid)
    assert saved_report_path.read_bytes() == contents

    replacement = saved_report_path.with_suffix(".new")
    replacement.write_text(json.dumps(report), encoding="utf-8")
    replacement.replace(saved_report_path)
    assert client.get("/api/report").json() == report
    assert client.get(f"/api/vendor/{vid}").json() == {**vendor, "advisory": advisory}
    assert client.get(f"/api/advisory/{vid}").json() == advisory


@pytest.fixture
def incident_vendor():
    return {
        "vendor_id": "V1", "name": "Example", "status": "CRITICAL",
        "risk_score": 90, "confidence": {"score": 0.9}, "breakdown": {},
        "counts": {"active_incidents": 1},
        "active_incidents": [{
            "log_id": "log", "machine_id": "device", "infection_date": "2026-07-03",
            "high_categories": ["vpn"], "exposed_urls": ["https://vpn.example/"],
        }],
    }


@pytest.mark.parametrize("field,value", [
    ("log_id", None), ("log_id", " "), ("machine_id", None), ("machine_id", " "), ("machine_id", True),
    ("machine_id", 2**53), ("machine_id", []), ("infection_date", "2026-02-30"),
    ("infection_date", "2026-7-3"), ("high_categories", None), ("high_categories", []), ("high_categories", "vpn"),
    ("high_categories", [" "]), ("exposed_urls", {}), ("exposed_urls", [None]),
])
def test_invalid_incident_fields(saved_report_path, incident_vendor, field, value):
    incident = incident_vendor["active_incidents"][0]
    if value is None:
        del incident[field]
    else:
        incident[field] = value
    saved_report_path.write_bytes(report_bytes(ranked_vendors=[incident_vendor]))
    assert_unavailable(incident_vendor["vendor_id"])


@pytest.mark.parametrize("rows,count,total", [
    (None, 0, 0), ({}, 0, 0), ([None], 1, 1), ([], 1, 0), ([], 0, 1),
    ([], False, 0), ([], 0, False),
])
def test_invalid_incident_lists_and_counts(saved_report_path, incident_vendor, rows, count, total):
    incident_vendor["active_incidents"] = rows
    incident_vendor["counts"]["active_incidents"] = count
    saved_report_path.write_bytes(report_bytes(ranked_vendors=[incident_vendor], kpis={"active_compromises": total}))
    assert_unavailable(incident_vendor["vendor_id"])


def test_incident_identity_is_unique_within_vendor(saved_report_path, incident_vendor):
    rows = incident_vendor["active_incidents"]
    first = rows[0]
    rows.append({**first, "high_categories": ["sso"]})
    incident_vendor["counts"]["active_incidents"] = 2
    saved_report_path.write_bytes(report_bytes(ranked_vendors=[incident_vendor], kpis={"active_compromises": 2}))
    assert_unavailable(incident_vendor["vendor_id"])

    rows[1]["machine_id"] = 2**53 - 1
    del rows[1]["exposed_urls"]
    rows.append({**first, "infection_date": "2026-07-04", "age_days": 0})
    incident_vendor["counts"]["active_incidents"] = 3
    other = {**incident_vendor, "vendor_id": "other", "active_incidents": [first], "counts": {}}
    legacy = {**incident_vendor, "vendor_id": "legacy", "counts": {"active_incidents": 0}}
    del legacy["active_incidents"]
    vendors = [incident_vendor, other, legacy]
    saved_report_path.write_bytes(report_bytes(ranked_vendors=vendors, kpis={"active_compromises": 4}))
    assert client.get("/api/report").json()["ranked_vendors"] == vendors


@pytest.mark.parametrize("members,count", [
    ([None], 1),
    ([{"vendor_id": "missing", "name": "unknown"}], 1),
    ([{"vendor_id": "V007", "name": " "}], 1),
    ([{"vendor_id": "V007", "name": "name"}] * 2, 2),
    ([{"vendor_id": "V007", "name": "name"}], True),
])
def test_invalid_campaign_members(saved_report_path, members, count):
    report = json.loads((Path(pipeline.__file__).parent / "data" / "report.json").read_bytes())
    report["campaigns"][-1].update(affected_vendors=members, affected_count=count)
    saved_report_path.write_bytes(report_bytes(**report))
    assert_unavailable("V007")


@pytest.mark.parametrize("section,row", [
    ("nodes", None),
    ("nodes", {"id": "a", "type": "actor", "label": "duplicate"}),
    ("nodes", {"id": "b", "type": "actor", "label": " "}),
    ("nodes", {"id": "b", "type": [], "label": "unknown"}),
    ("nodes", {"id": "b", "type": "vendor", "label": "vendor", "status": 1}),
    ("edges", None),
    ("edges", {"source": "a", "target": "absent"}),
    ("edges", {"source": [], "target": "a"}),
])
def test_invalid_graph_rejects_all_reads_until_repaired(saved_report_path, section, row):
    graph = {"nodes": [{"id": "a", "type": "actor", "label": "actor"}], "edges": []}
    graph[section].append(row)
    saved_report_path.write_bytes(report_bytes(graph=graph))
    assert_unavailable("example")

    graph[section].pop()
    saved_report_path.write_bytes(report_bytes(graph=graph))
    assert client.get("/api/report").json()["graph"] == graph


@pytest.mark.parametrize("campaigns", [[], [{"campaign_id": "legacy", "affected_vendors": []}]])
def test_empty_links_and_legacy_campaign_without_count(saved_report_path, campaigns):
    report = {**EMPTY_REPORT, "campaigns": campaigns, "graph": {"nodes": [], "edges": []}}
    saved_report_path.write_bytes(report_bytes(**report))
    assert client.get("/api/report").json() == report


@pytest.mark.parametrize("field", ["title", "notice_draft"])
def test_incomplete_advisory_is_unavailable(saved_report_path, field):
    report = json.loads((Path(pipeline.__file__).parent / "data" / "report.json").read_bytes())
    notice = report["advisories"][0]
    notice[field] = " "
    saved_report_path.write_text(json.dumps(report), encoding="utf-8")
    assert_unavailable(notice["vendor_id"])


@pytest.mark.parametrize("include_vendor", [False, True], ids=["empty", "ranked-vendor"])
def test_legacy_report_without_advisories(saved_report_path, include_vendor):
    report = {**EMPTY_REPORT, "meta": {**EMPTY_REPORT["meta"], "source": "local-archive"}, "extension": [0, None]}
    if include_vendor:
        demo = json.loads((Path(pipeline.__file__).parent / "data" / "report.json").read_bytes())
        vendor = demo["ranked_vendors"][0]
        report["ranked_vendors"] = [vendor]
    saved_report_path.write_text(json.dumps(report), encoding="utf-8")
    response = client.get("/api/report")
    assert response.status_code == 200
    assert response.json() == report
    assert client.get("/api/vendor/example").status_code == 404
    assert client.get("/api/advisory/example").status_code == 404
    if include_vendor:
        assert client.get(f"/api/vendor/{vendor['vendor_id']}").json() == {**vendor, "advisory": None}
        assert client.get(f"/api/advisory/{vendor['vendor_id']}").status_code == 404


@pytest.fixture
def refresh_files(tmp_path, monkeypatch):
    data = tmp_path / "data"
    web = tmp_path / "web"
    copytree(Path(pipeline.__file__).parent / "data" / "synthetic", data / "synthetic")
    web.mkdir()
    monkeypatch.setattr(pipeline, "__file__", str(tmp_path / "pipeline.py"))
    monkeypatch.setattr(server, "DATA", data / "report.json")
    monkeypatch.setattr(server, "WEB", str(web))
    return data / "report.json", web / "report_data.js"


@pytest.fixture
def snapshot_mount(refresh_files, monkeypatch):
    report, snapshot = refresh_files
    mount = next(route for route in app.routes if route.name == "web")
    files = server.DashboardFiles(snapshot.parent, data_dir=report.parent)
    monkeypatch.setattr(mount, "app", files)
    return files


def test_published_snapshot_served_from_same_generation_as_api(refresh_files, snapshot_mount):
    report, snapshot = refresh_files
    old_etag = None
    for revision in ("이전", "새 보고서"):
        saved = {**EMPTY_REPORT, "revision": revision}
        pipeline._write_report_files(saved, report.parent, snapshot.parent)
        url = "/report_data.js?v=20"
        response = client.get(url, headers={"If-None-Match": old_etag} if old_etag else {})
        assert response.status_code == 200
        assert response.content == snapshot.read_bytes()
        assert json.loads(response.text.removeprefix("window.__REPORT__ = ").removesuffix(";")) == saved
        assert client.get("/api/report").json() == saved
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["content-type"].startswith("text/javascript")
        old_etag = response.headers["etag"]
        assert client.get(url, headers={"If-None-Match": old_etag}).status_code == 304
        head = client.head(url)
        assert head.status_code == 200 and head.content == b""
        assert int(head.headers["content-length"]) == len(response.content)
        assert head.headers["etag"] == old_etag

    assert client.post(url).status_code == 405
    (snapshot.parent / "other.js").symlink_to(snapshot.resolve())
    assert client.get("/other.js").status_code == 404
    assert client.get("/.report-store/current/report_data.js").status_code == 404
    snapshot.resolve().unlink()
    assert client.get(url).status_code == 404


@pytest.mark.parametrize("after_stat", [False, True], ids=["before-lookup", "after-legacy-stat"])
def test_first_publication_during_static_snapshot_lookup(refresh_files, snapshot_mount, monkeypatch, after_stat):
    report, snapshot = refresh_files
    saved = {**EMPTY_REPORT, "revision": "published during GET"}
    report.write_text(json.dumps(EMPTY_REPORT), encoding="utf-8")
    snapshot.write_text(f"window.__REPORT__ = {json.dumps(EMPTY_REPORT)};", encoding="utf-8")
    lookup_path = snapshot_mount.lookup_path

    def racing_lookup(path):
        if after_stat:
            result = lookup_path(path)
            assert result[1] is not None
        pipeline._write_report_files(saved, report.parent, snapshot.parent)
        return result if after_stat else lookup_path(path)

    monkeypatch.setattr(snapshot_mount, "lookup_path", racing_lookup)
    response = client.get("/report_data.js")
    assert response.status_code == 200
    assert response.content == snapshot.read_bytes()
    assert int(response.headers["content-length"]) == len(response.content)
    assert client.get("/api/report").json() == saved


@pytest.mark.parametrize("existing", ["empty", "mock-pair", "missing-snapshot"])
def test_refresh_publishes_mock_report_and_snapshot(refresh_files, existing):
    report, snapshot = refresh_files
    old = '{"meta":{"source":"mock"},"stale":true}'
    if existing != "empty":
        report.write_text(old, encoding="utf-8")
    if existing == "mock-pair":
        snapshot.write_text(f"window.__REPORT__ = {old};", encoding="utf-8")

    response = client.post("/api/refresh")

    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    published = client.get("/api/report").json()
    assert published["meta"]["source"] == "mock"
    assert published["ranked_vendors"]
    assert "stale" not in published
    script = snapshot.read_text(encoding="utf-8")
    assert script.startswith("window.__REPORT__ = ") and script.endswith(";")
    assert json.loads(script.removeprefix("window.__REPORT__ = ").removesuffix(";")) == published


MOCK_JSON = b'{"meta":{"source":"mock"}}'
MOCK_JS = b"window.__REPORT__ = " + MOCK_JSON + b";"


def test_refresh_after_failed_commit_sync_settles_pointer_before_reuse(refresh_files, monkeypatch):
    report, snapshot = refresh_files
    data, web = report.parent, snapshot.parent
    pipeline._write_report_files(json.loads(MOCK_JSON), data, web)
    previous = report.resolve(), snapshot.resolve()
    old_bytes = tuple(path.read_bytes() for path in previous)
    store = data / ".report-store"
    sync = report_storage._sync_directory

    def fail_after_switch(path):
        if path == store and report.resolve() != previous[0]:
            raise OSError("commit durability unknown")
        sync(path)

    with monkeypatch.context() as patch:
        patch.setattr(report_storage, "_sync_directory", fail_after_switch)
        for _ in range(2):
            assert client.post("/api/refresh").status_code == 503
            assert report.resolve() != previous[0]
            assert json.loads(report.read_bytes()) == json.loads(snapshot.read_text().split(" = ", 1)[1][:-1])
            assert tuple(path.read_bytes() for path in previous) == old_bytes
    assert client.post("/api/refresh").status_code == 200


@pytest.mark.parametrize(("saved", "expected"), [
    (b'window.__REPORT__ = {"meta":{"source":"partner"}};', 409),
    (b"window.__REPORT__ = {;", 503),
    (None, 503),
    (MOCK_JS, 200),
])
def test_refresh_checks_snapshot_already_in_use_by_another_dashboard(refresh_files, saved, expected):
    report, arriving = refresh_files
    live = report.parent.parent / "live" / arriving.name
    pipeline._write_report_files(json.loads(MOCK_JSON), report.parent, live.parent)
    if saved is None:
        member = live.resolve()
        member.unlink()
        member.symlink_to("missing.js")
    else:
        live.write_bytes(saved)
    original = report.read_bytes()

    response = client.post("/api/refresh")

    assert response.status_code == expected
    if expected == 200:
        assert arriving.read_bytes() == live.read_bytes()
        assert json.loads(report.read_bytes()) == client.get("/api/report").json()
    else:
        assert report.read_bytes() == original
        assert (live.read_bytes() if live.exists() else None) == saved
        assert not arriving.exists()


@pytest.mark.parametrize(("original", "saved_snapshot", "status"), [
    pytest.param(b'{"meta":{"source":"partner"}}', MOCK_JS, 409, id="partner-report"),
    pytest.param(b'{"meta":{"source":"partner"}}', None, 409, id="partner-report-only"),
    pytest.param(b'{"meta":{"source":"other"}}', MOCK_JS, 409, id="unknown-source"),
    pytest.param(b'{"meta":{}}', MOCK_JS, 409, id="missing-source"),
    pytest.param(None, MOCK_JS, 409, id="snapshot-only"),
    pytest.param(b'{"meta":', MOCK_JS, 503, id="invalid-report-json"),
    pytest.param(b"\xff", MOCK_JS, 503, id="invalid-report-utf8"),
    pytest.param(MOCK_JSON, b'window.__REPORT__ = {"meta":{"source":"partner"}};', 409, id="partner-snapshot"),
    pytest.param(MOCK_JSON, b"window.__REPORT__ = {};", 409, id="unattributed-snapshot"),
    pytest.param(MOCK_JSON, b"window.legacy = {};", 503, id="invalid-snapshot-wrapper"),
    pytest.param(MOCK_JSON, b'window.__REPORT__ = {"meta":;', 503, id="invalid-snapshot-json"),
    pytest.param(MOCK_JSON, b"\xff", 503, id="invalid-snapshot-utf8"),
])
def test_refresh_preserves_existing_files(refresh_files, original, saved_snapshot, status):
    report, snapshot = refresh_files
    if saved_snapshot is not None:
        snapshot.write_bytes(saved_snapshot)
    if original is not None:
        report.write_bytes(original)

    response = client.post("/api/refresh")

    assert response.status_code == status
    assert (report.read_bytes() if report.exists() else None) == original
    assert (snapshot.read_bytes() if snapshot.exists() else None) == saved_snapshot


@pytest.mark.parametrize("host", ["127.0.0.1:8000", "localhost:8000", "[::1]:8000", "scce.localhost", "LOCALHOST"])
def test_local_hosts_are_served(host):
    assert client.get("/api/report", headers={"host": host}).status_code == 200


@pytest.mark.parametrize("host", ["evil.example", "evil.example:8000", "127.0.0.1.evil.example", "localhost.evil.example", ""])
@pytest.mark.parametrize("path", ["/", "/api/report", "/report_data.js"])
def test_non_local_host_is_refused_before_any_handler(host, path):
    # DNS 리바인딩: 다른 사이트의 이름이 127.0.0.1을 가리키게 해도 Host는 그 사이트 이름 그대로 온다.
    response = client.get(path, headers={"host": host})
    assert response.status_code == 403
    assert "localhost" in response.json()["detail"]


@pytest.mark.parametrize("headers", [
    pytest.param({"sec-fetch-site": "cross-site"}, id="cross-site"),
    pytest.param({"sec-fetch-site": "same-site"}, id="same-site"),
    pytest.param({"origin": "https://evil.example"}, id="foreign-origin"),
    pytest.param({"origin": "http://127.0.0.1:9999"}, id="other-local-port"),
    pytest.param({"origin": "null"}, id="opaque-origin"),
])
def test_cross_site_refresh_is_refused_without_touching_files(refresh_files, headers):
    report, snapshot = refresh_files
    response = client.post("/api/refresh", headers=headers)
    assert response.status_code == 403
    assert not report.exists() and not snapshot.exists()


@pytest.mark.parametrize("headers", [
    pytest.param({}, id="local-tool-without-origin"),
    pytest.param({"origin": "http://127.0.0.1:8000", "sec-fetch-site": "same-origin"}, id="same-origin"),
    pytest.param({"sec-fetch-site": "none"}, id="user-initiated"),
])
def test_same_origin_or_local_refresh_still_runs(refresh_files, headers):
    report, snapshot = refresh_files
    assert client.post("/api/refresh", headers=headers).status_code == 200
    assert report.exists() and snapshot.exists()


def test_cross_site_reads_are_not_blocked_by_the_write_check():
    # 읽기는 브라우저의 동일 출처 정책이 막는다. 다른 사이트의 링크로 대시보드를 여는 것은 허용.
    assert client.get("/", headers={"sec-fetch-site": "cross-site"}).status_code == 200
