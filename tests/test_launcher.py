"""Exercise the shell launcher in a disposable checkout without binding a port."""

import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1]
SERVER = "api.server:app --host 127.0.0.1 --port 8000"


@pytest.fixture
def checkout(tmp_path):
    for name in ("run.sh", "pipeline.py"):
        shutil.copy2(ROOT / name, tmp_path / name)
    for name in ("src", "scripts", "data/synthetic"):
        shutil.copytree(ROOT / name, tmp_path / name, ignore=shutil.ignore_patterns("__pycache__"))
    (tmp_path / "web").mkdir()
    (tmp_path / "uvicorn.py").write_text(
        "import sys\nprint('TEST SERVER', *sys.argv[1:])\n", encoding="utf-8",
    )
    return tmp_path


def launch(checkout, *args, success=True):
    result = subprocess.run([checkout / "run.sh", *args], cwd=checkout.parent,
                            capture_output=True, text=True, timeout=20)
    assert (result.returncode == 0) == success, result.stderr
    servers = [line for line in result.stdout.splitlines() if line.startswith("TEST SERVER")]
    assert servers == ([f"TEST SERVER {SERVER}"] if success else []), result.stdout


def read_published_pair(checkout):
    report = json.loads((checkout / "data/report.json").read_bytes())
    snapshot = (checkout / "web/report_data.js").read_text(encoding="utf-8")
    assert snapshot.startswith("window.__REPORT__ = ") and snapshot.endswith(";")
    assert json.loads(snapshot.removeprefix("window.__REPORT__ = ").removesuffix(";")) == report
    return report


def test_duplicate_incident_cannot_replace_saved_pair(checkout):
    launch(checkout)
    report = read_published_pair(checkout)
    incident = report["ranked_vendors"][0]["active_incidents"][0]
    path = checkout / "data/synthetic/stealer_logs.json"
    rows = json.loads(path.read_bytes())
    repeated = next(row for row in rows if row["log_id"] == incident["log_id"])
    path.write_text(json.dumps([*rows, repeated]), encoding="utf-8")
    pointer = checkout / "data/.report-store/current"
    before = pointer.readlink()

    result = subprocess.run([sys.executable, checkout / "pipeline.py"], cwd=checkout,
                            capture_output=True, text=True, timeout=20)
    assert result.returncode == 1
    assert "중복" in result.stderr and "Traceback" not in result.stderr
    assert incident["machine_id"] not in result.stderr
    assert pointer.readlink() == before
    assert read_published_pair(checkout) == report


@pytest.mark.parametrize(("report", "snapshot"), [
    pytest.param(b'{"meta":{"source":"partner"}}', b'window.__REPORT__ = {"meta":{"source":"partner"}};', id="partner"),
    pytest.param(b'{"meta":{"source":"mock"},"custom":true}', None, id="custom-mock-report-only"),
    pytest.param(None, b"saved offline snapshot", id="snapshot-only"),
    pytest.param(b"incomplete JSON", b"incomplete snapshot", id="damaged-pair"),
])
def test_launch_preserves_saved_files(checkout, report, snapshot):
    paths = [(checkout / "data/report.json", report), (checkout / "web/report_data.js", snapshot)]
    for path, contents in paths:
        if contents is not None:
            path.write_bytes(contents)
    vendors = checkout / "data/synthetic/vendors.json"
    vendors.write_bytes(b"custom inputs")

    launch(checkout)

    for path, contents in paths:
        assert (path.read_bytes() if path.exists() else None) == contents
    assert vendors.read_bytes() == b"custom inputs"


def test_launch_initializes_from_existing_inputs_then_explicitly_rebuilds(checkout):
    vendors = checkout / "data/synthetic/vendors.json"
    original = vendors.read_bytes()
    custom = json.loads(original)
    custom[0]["name"] = "맞춤 협력사"
    vendors.write_text(json.dumps(custom), encoding="utf-8")
    report = checkout / "data/report.json"

    launch(checkout)
    first = read_published_pair(checkout)
    assert first["meta"]["source"] == "mock"
    assert any(v["name"] == "맞춤 협력사" for v in first["ranked_vendors"])
    assert json.loads(vendors.read_bytes()) == custom

    report.write_text('{"meta":{"source":"partner"}}', encoding="utf-8")
    launch(checkout, "--rebuild-demo")
    assert vendors.read_bytes() == original
    rebuilt = read_published_pair(checkout)
    assert rebuilt["meta"]["source"] == "mock"
    assert rebuilt["kpis"]["early_warning_lead_days"] == 8
    assert all(v["name"] != "맞춤 협력사" for v in rebuilt["ranked_vendors"])


@pytest.mark.parametrize("args", [("--unknown",), ("--rebuild-demo", "unexpected")])
def test_unknown_arguments_do_not_start_server_or_write(checkout, args):
    vendors = checkout / "data/synthetic/vendors.json"
    vendors.write_bytes(b"custom inputs")
    launch(checkout, *args, success=False)
    assert vendors.read_bytes() == b"custom inputs"
    assert not (checkout / "data/report.json").exists()
    assert not (checkout / "web/report_data.js").exists()


def test_failed_initialization_preserves_incomplete_inputs(checkout):
    vendors = checkout / "data/synthetic/vendors.json"
    vendors.unlink()
    leaks = checkout / "data/synthetic/leaked_credentials.json"
    leaks.write_bytes(b"custom inputs")

    launch(checkout, success=False)

    assert not vendors.exists()
    assert leaks.read_bytes() == b"custom inputs"
    assert not (checkout / "data/report.json").exists()
    assert not (checkout / "web/report_data.js").exists()
