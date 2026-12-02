import json
from pathlib import Path
from shutil import copytree

import pytest
from fastapi.testclient import TestClient

import pipeline
from api import server
from api.server import app

client = TestClient(app)


def test_report_and_vendor_endpoints():
    r = client.get("/api/report")
    assert r.status_code == 200
    top = r.json()["ranked_vendors"][0]["vendor_id"]
    assert client.get(f"/api/vendor/{top}").json()["vendor_id"] == top
    assert client.get("/api/vendor/NOPE").status_code == 404


def test_dashboard_is_served():
    assert client.get("/").status_code == 200


@pytest.mark.parametrize("contents", [None, b'{"ranked_vendors":', b"\xff"])
def test_report_read_failure_returns_service_unavailable(monkeypatch, tmp_path, contents):
    report_path = tmp_path / "report.json"
    if contents is not None:
        report_path.write_bytes(contents)
    monkeypatch.setattr(server, "DATA", report_path)

    for url in ("/api/report", "/api/vendor/example", "/api/advisory/example"):
        response = client.get(url)
        assert response.status_code == 503
        assert "python pipeline.py" in response.json()["detail"]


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
