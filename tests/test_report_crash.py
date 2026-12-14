"""Read both public paths immediately after SIGKILL, before any recovery or retry."""

import json
from multiprocessing import get_context
import os
from pathlib import Path
import shutil
import signal
from unittest.mock import patch

import pytest

import pipeline
from report_storage import managed_snapshot_bytes, saved_output_exists


OLD = {"generation": "old", "meta": {"source": "partner"}}
NEW = {"generation": "new", "meta": {"source": "mock"}}
SNAPSHOT_PREFIX = "window.__REPORT__ = "


def public_paths(root):
    return root / "data/report.json", root / "web/report_data.js"


def read_pair(root):
    report, snapshot = public_paths(root)
    script = snapshot.read_text(encoding="utf-8")
    assert script.startswith(SNAPSHOT_PREFIX) and script.endswith(";")
    return json.loads(report.read_bytes()), json.loads(script[len(SNAPSHOT_PREFIX):-1])


def interrupted_writer(root, checkpoint, when, payload):
    report, snapshot = public_paths(root)
    store = root / "data/.report-store"
    active = store / (store / "current").resolve().name
    targets = {
        "report": {report},
        "snapshot": {snapshot},
        "first-alias": {report, snapshot},
        "commit": {store / "current"},
        "preserve-report": {active / report.name},
        "inactive-json": {store / slot / report.name for slot in ("slot-a", "slot-b") if store / slot != active},
    }
    real_replace = Path.replace

    def replace(path, target):
        stop_here = Path(target) in targets.get(checkpoint, ())
        if stop_here and when == "before":
            os.kill(os.getpid(), signal.SIGKILL)
        result = real_replace(path, target)
        if stop_here and when == "after":
            os.kill(os.getpid(), signal.SIGKILL)
        return result

    def kill_mid_write(path, contents):
        with path.open("wb") as stream:
            stream.write(contents[:len(contents) // 2])
            stream.flush()
            os.kill(os.getpid(), signal.SIGKILL)

    real_write = Path.write_text
    real_copy = shutil.copy2

    def write_text(path, text, *args, **kwargs):
        if checkpoint == "partial-snapshot" and path.name == snapshot.name and path.is_relative_to(store / "staging"):
            kill_mid_write(path, text.encode("utf-8"))
        return real_write(path, text, *args, **kwargs)

    def copy2(source, destination, *args, **kwargs):
        if checkpoint == "partial-backup" and source.parent == active:
            kill_mid_write(destination, source.read_bytes())
        return real_copy(source, destination, *args, **kwargs)

    with (
        patch.object(Path, "replace", replace),
        patch.object(Path, "write_text", write_text),
        patch.object(shutil, "copy2", copy2),
    ):
        pipeline._write_report_files(payload, report.parent, snapshot.parent)


def kill_during_save(root, checkpoint, when, *, payload=NEW):
    child = get_context("spawn").Process(target=interrupted_writer, args=(root, checkpoint, when, payload))
    child.start()
    try:
        child.join(timeout=15)
        assert child.exitcode == -signal.SIGKILL, (checkpoint, when, child.exitcode)
    finally:
        if child.is_alive():
            child.kill()
            child.join(timeout=5)
        child.close()


@pytest.mark.parametrize("when", ["before", "after"])
@pytest.mark.parametrize("alias", ["report", "snapshot"])
def test_kill_during_legacy_migration_preserves_old_pair(tmp_path, alias, when):
    report, snapshot = public_paths(tmp_path)
    report.parent.mkdir()
    snapshot.parent.mkdir()
    report.write_text(json.dumps(OLD, indent=2), encoding="utf-8")
    snapshot.write_text(SNAPSHOT_PREFIX + json.dumps(OLD) + ";", encoding="utf-8")
    original_bytes = report.read_bytes(), snapshot.read_bytes()

    kill_during_save(tmp_path, alias, when)

    assert read_pair(tmp_path) == (OLD, OLD)
    assert (report.read_bytes(), snapshot.read_bytes()) == original_bytes
    assert pipeline.initialize_demo(report.parent, snapshot.parent) is False
    with pytest.raises(pipeline.DemoRefreshConflict):
        pipeline.refresh_demo(report.parent, snapshot.parent)
    assert read_pair(tmp_path) == (OLD, OLD)
    pipeline._write_report_files(NEW, report.parent, snapshot.parent)
    assert read_pair(tmp_path) == (NEW, NEW)


@pytest.mark.parametrize(("when", "expected"), [("before", OLD), ("after", NEW)])
def test_kill_at_managed_commit_publishes_exactly_one_version(tmp_path, when, expected):
    report, snapshot = public_paths(tmp_path)
    pipeline._write_report_files(OLD, report.parent, snapshot.parent)

    kill_during_save(tmp_path, "commit", when)

    assert read_pair(tmp_path) == (expected, expected)


@pytest.mark.parametrize("destination", ["empty", "bundled", "external", "dangling"])
def test_kill_while_attaching_another_dashboard_preserves_live_pair(tmp_path, destination):
    report, snapshot = public_paths(tmp_path)
    pipeline._write_report_files(OLD, report.parent, snapshot.parent)
    original = report.read_bytes(), snapshot.read_bytes()
    other = tmp_path / "second-checkout"
    other.mkdir()
    (other / "data").symlink_to(report.parent, target_is_directory=True)
    _, arriving = public_paths(other)
    bundle = b'window.__REPORT__ = {"meta":{"source":"mock"},"generation":"bundled"};'
    external = tmp_path / "external.js"
    if destination != "empty":
        arriving.parent.mkdir()
    if destination == "bundled":
        arriving.write_bytes(bundle)
    if destination in ("external", "dangling"):
        if destination == "external":
            external.write_bytes(bundle)
        arriving.symlink_to(external)

    kill_during_save(other, "snapshot", "before")
    assert (report.read_bytes(), snapshot.read_bytes()) == original
    if destination in ("bundled", "external"):
        assert arriving.read_bytes() == bundle
    else:
        assert not arriving.exists()

    for checkpoint, when in [("snapshot", "after"), ("inactive-json", "after"), ("commit", "before")]:
        kill_during_save(other, checkpoint, when)
        assert (report.read_bytes(), snapshot.read_bytes()) == original
        assert read_pair(other) == (OLD, OLD)
        assert managed_snapshot_bytes(report.parent, snapshot.parent) == original[1]
        assert managed_snapshot_bytes(other / "data", arriving.parent) == original[1]

    kill_during_save(other, "commit", "after")
    assert read_pair(tmp_path) == read_pair(other) == (NEW, NEW)
    pipeline._write_report_files(OLD, report.parent, snapshot.parent)
    assert read_pair(tmp_path) == read_pair(other) == (OLD, OLD)
    if destination == "external":
        assert external.read_bytes() == bundle
    if destination == "dangling":
        assert not external.exists()


def test_other_dashboard_cannot_initialize_over_a_surviving_snapshot(tmp_path):
    report, snapshot = public_paths(tmp_path)
    snapshot.parent.mkdir()
    original = (SNAPSHOT_PREFIX + json.dumps(OLD) + ";").encode()
    snapshot.write_bytes(original)
    kill_during_save(tmp_path, "snapshot", "after")
    assert not report.exists()

    other_web = tmp_path / "other-web"
    assert pipeline.initialize_demo(report.parent, other_web) is False
    with pytest.raises(pipeline.DemoRefreshConflict):
        pipeline.refresh_demo(report.parent, other_web)
    assert snapshot.read_bytes() == original
    assert not report.exists() and not other_web.exists()


@pytest.mark.parametrize("alias", ["report", "snapshot"])
@pytest.mark.parametrize("target", ["absolute", "relative", "active", "inactive"])
def test_kill_before_commit_preserves_relinked_pair(tmp_path, alias, target):
    report, snapshot = public_paths(tmp_path)
    path = report if alias == "report" else snapshot
    pipeline._write_report_files(OLD, report.parent, snapshot.parent)
    pinned = path.resolve()
    if target == "inactive":
        # Keep the same generation visible while its old slot becomes reusable.
        pipeline._write_report_files(OLD, report.parent, snapshot.parent)
        assert pinned != path.resolve()
    links = {
        "absolute": report.parent / ".report-store" / "current" / path.name,
        "relative": "./" + os.readlink(path),
        "active": pinned,
        "inactive": pinned,
    }
    path.unlink()
    path.symlink_to(links[target])
    original = report.read_bytes(), snapshot.read_bytes()

    kill_during_save(tmp_path, "commit", "before")

    assert (report.read_bytes(), snapshot.read_bytes()) == original
    assert read_pair(tmp_path) == (OLD, OLD)
    assert managed_snapshot_bytes(report.parent, snapshot.parent) == original[1]
    retry = {"generation": "retry"}
    pipeline._write_report_files(retry, report.parent, snapshot.parent)
    assert read_pair(tmp_path) == (retry, retry)


def test_repeated_kills_preserve_a_pair_pinned_to_an_older_generation(tmp_path):
    report, snapshot = public_paths(tmp_path)
    pipeline._write_report_files(OLD, report.parent, snapshot.parent)
    pinned = report.resolve(), snapshot.resolve()
    pipeline._write_report_files({"generation": "superseded"}, report.parent, snapshot.parent)
    for alias, saved in zip((report, snapshot), pinned):
        alias.unlink()
        alias.symlink_to(saved)

    for checkpoint in ("first-alias", "inactive-json"):
        kill_during_save(tmp_path, checkpoint, "after")
        assert read_pair(tmp_path) == (OLD, OLD)

    pipeline._write_report_files(NEW, report.parent, snapshot.parent)
    assert read_pair(tmp_path) == (NEW, NEW)


@pytest.mark.parametrize("alias", ["report", "snapshot", "both"])
@pytest.mark.parametrize("source", ["previous", "pending"])
def test_retry_preserves_links_inside_selected_generation(tmp_path, alias, source):
    report, snapshot = public_paths(tmp_path)
    pipeline._write_report_files(OLD, report.parent, snapshot.parent)
    if source == "previous":
        restored = report.resolve().parent
        pipeline._write_report_files(OLD, report.parent, snapshot.parent)
    else:
        kill_during_save(tmp_path, "commit", "before", payload=OLD)
        restored = report.parent / ".report-store" / ".current.next"

    # The public names still point through current, but the selected files
    # were restored by linking them to another generation.
    for name, path in [("report", report), ("snapshot", snapshot)]:
        if alias in (name, "both"):
            member = path.resolve()
            member.unlink()
            member.symlink_to(os.path.relpath(restored / path.name, member.parent))
    original = report.read_bytes(), snapshot.read_bytes()
    assert read_pair(tmp_path) == (OLD, OLD)

    kill_during_save(tmp_path, "partial-backup", "during")
    assert (report.read_bytes(), snapshot.read_bytes()) == original
    if alias == "both":
        kill_during_save(tmp_path, "preserve-report", "after")
        assert read_pair(tmp_path) == (OLD, OLD)
    for checkpoint, when in [("inactive-json", "after"), ("commit", "before")]:
        kill_during_save(tmp_path, checkpoint, when)
        assert (report.read_bytes(), snapshot.read_bytes()) == original
        if alias in ("snapshot", "both"):
            with pytest.raises(FileNotFoundError):
                managed_snapshot_bytes(report.parent, snapshot.parent)

    kill_during_save(tmp_path, "commit", "after")
    assert read_pair(tmp_path) == (NEW, NEW)
    assert managed_snapshot_bytes(report.parent, snapshot.parent) == snapshot.read_bytes()


@pytest.mark.parametrize("target", ["slot", "pending"])
def test_kill_preserves_missing_snapshot_link_in_selected_generation(tmp_path, target):
    report, snapshot = public_paths(tmp_path)
    pipeline._write_report_files(OLD, report.parent, snapshot.parent)
    member = snapshot.resolve()
    store = member.parent.parent
    inactive = next(slot for slot in store.glob("slot-*") if slot != member.parent)
    destination = inactive if target == "slot" else store / ".current.next"
    member.unlink()
    member.symlink_to(destination / snapshot.name)
    assert not snapshot.exists()

    kill_during_save(tmp_path, "commit", "before")

    assert json.loads(report.read_bytes()) == OLD
    assert not snapshot.exists()
    assert saved_output_exists(snapshot, report.parent)
    pipeline._write_report_files(NEW, report.parent, snapshot.parent)
    assert read_pair(tmp_path) == (NEW, NEW)


@pytest.mark.parametrize(("checkpoint", "when"), [("inactive-json", "after"), ("partial-snapshot", "during")])
def test_kill_while_staging_keeps_previous_version_and_allows_retry(tmp_path, checkpoint, when):
    report, snapshot = public_paths(tmp_path)
    pipeline._write_report_files(OLD, report.parent, snapshot.parent)

    kill_during_save(tmp_path, checkpoint, when)

    assert read_pair(tmp_path) == (OLD, OLD)
    pipeline._write_report_files(NEW, report.parent, snapshot.parent)
    assert read_pair(tmp_path) == (NEW, NEW)


@pytest.mark.parametrize("alias", ["report", "snapshot"])
@pytest.mark.parametrize("suffix", ["", ".old"], ids=["payload", "migration-copy"])
def test_retry_preserves_public_links_to_interrupted_staging(tmp_path, alias, suffix):
    report, snapshot = public_paths(tmp_path)
    path = report if alias == "report" else snapshot
    pipeline._write_report_files(OLD, report.parent, snapshot.parent)
    original = report.read_bytes(), snapshot.read_bytes()
    recovered = report.parent / ".report-store" / "staging" / (path.name + suffix)
    recovered.write_bytes(path.read_bytes())
    path.unlink()
    path.symlink_to(recovered)

    interruptions = [("partial-snapshot", "during"), ("commit", "before"), ("partial-snapshot", "during")]
    for checkpoint, when in interruptions:
        kill_during_save(tmp_path, checkpoint, when)
        assert (report.read_bytes(), snapshot.read_bytes()) == original
        assert read_pair(tmp_path) == (OLD, OLD)

    if alias == "snapshot":
        with pytest.raises(FileNotFoundError):
            managed_snapshot_bytes(report.parent, snapshot.parent)
    pipeline._write_report_files(NEW, report.parent, snapshot.parent)
    assert read_pair(tmp_path) == (NEW, NEW)
    assert managed_snapshot_bytes(report.parent, snapshot.parent) == snapshot.read_bytes()


def test_retry_preserves_files_recovered_from_two_interrupted_writes(tmp_path):
    report, snapshot = public_paths(tmp_path)
    staging = report.parent / ".report-store" / "staging"
    kill_during_save(tmp_path, "first-alias", "before")
    report.symlink_to(staging / report.name)
    kill_during_save(tmp_path, "first-alias", "before")
    snapshot.symlink_to(next(staging.glob("*/report_data.js")))
    assert read_pair(tmp_path) == (NEW, NEW)

    kill_during_save(tmp_path, "partial-snapshot", "during")

    assert read_pair(tmp_path) == (NEW, NEW)
    pipeline._write_report_files(OLD, report.parent, snapshot.parent)
    assert read_pair(tmp_path) == (OLD, OLD)


@pytest.mark.parametrize("location", ["staging", "active", "inactive"])
def test_kill_with_case_variant_snapshot_link(tmp_path, location):
    report, snapshot = public_paths(tmp_path)
    pipeline._write_report_files(OLD, report.parent, snapshot.parent)
    target = snapshot.resolve()
    if location == "staging":
        target = report.parent / ".report-store" / "staging" / snapshot.name
        target.write_bytes(snapshot.read_bytes())
    elif location == "inactive":
        pipeline._write_report_files(OLD, report.parent, snapshot.parent)
    alternate = target.with_name(target.name.upper())
    if not alternate.exists():
        pytest.skip("requires a case-insensitive filesystem")
    snapshot.unlink()
    snapshot.symlink_to(alternate)

    kill_during_save(tmp_path, "commit", "before")
    assert read_pair(tmp_path) == (OLD, OLD)
    pipeline._write_report_files(NEW, report.parent, snapshot.parent)
    assert read_pair(tmp_path) == (NEW, NEW)


def test_kill_does_not_populate_a_dangling_staging_link(tmp_path):
    report, snapshot = public_paths(tmp_path)
    pipeline._write_report_files(OLD, report.parent, snapshot.parent)
    snapshot.unlink()
    snapshot.symlink_to(report.parent / ".report-store" / "staging" / snapshot.name)

    kill_during_save(tmp_path, "partial-snapshot", "during")

    assert json.loads(report.read_bytes()) == OLD
    assert not snapshot.exists()
    assert saved_output_exists(snapshot, report.parent)
    pipeline._write_report_files(NEW, report.parent, snapshot.parent)
    assert read_pair(tmp_path) == (NEW, NEW)


@pytest.mark.parametrize("existing", ["report", "snapshot"])
@pytest.mark.parametrize("alias", ["report", "snapshot"])
def test_kill_during_partial_legacy_migration_preserves_single_output(tmp_path, existing, alias):
    report, snapshot = public_paths(tmp_path)
    if existing == "report":
        saved, absent = report, snapshot
        contents = json.dumps(OLD, indent=2)
    else:
        saved, absent = snapshot, report
        contents = SNAPSHOT_PREFIX + json.dumps(OLD) + ";"
    original = contents.encode("utf-8")
    saved.parent.mkdir()
    saved.write_bytes(original)

    kill_during_save(tmp_path, alias, "after")

    assert saved.read_bytes() == original
    with pytest.raises(FileNotFoundError):
        absent.read_bytes()
    assert pipeline.initialize_demo(report.parent, snapshot.parent) is False
    with pytest.raises(pipeline.DemoRefreshConflict):
        pipeline.refresh_demo(report.parent, snapshot.parent)
    assert saved.read_bytes() == original
    with pytest.raises(FileNotFoundError):
        absent.read_bytes()
    pipeline._write_report_files(NEW, report.parent, snapshot.parent)
    assert read_pair(tmp_path) == (NEW, NEW)


@pytest.mark.parametrize("retry", [pipeline.initialize_demo, pipeline.refresh_demo])
def test_kill_during_first_install_can_retry(tmp_path, retry):
    report, snapshot = public_paths(tmp_path)
    kill_during_save(tmp_path, "first-alias", "after")

    for path in (report, snapshot):
        with pytest.raises(FileNotFoundError):
            path.read_bytes()
    retry(report.parent, snapshot.parent)
    saved, offline = read_pair(tmp_path)
    assert saved == offline
    assert saved["meta"]["source"] == "mock"


@pytest.mark.parametrize("target_exists", [True, False], ids=["external", "dangling"])
def test_kill_during_legacy_snapshot_symlink_migration(tmp_path, target_exists):
    report, snapshot = public_paths(tmp_path)
    report.parent.mkdir()
    snapshot.parent.mkdir()
    report.write_text(json.dumps(OLD), encoding="utf-8")
    external = tmp_path / "saved.js"
    original = (SNAPSHOT_PREFIX + json.dumps(OLD) + ";").encode("utf-8")
    if target_exists:
        external.write_bytes(original)
    snapshot.symlink_to("../saved.js")

    kill_during_save(tmp_path, "snapshot", "after")

    assert json.loads(report.read_bytes()) == OLD
    assert saved_output_exists(snapshot, report.parent)
    with pytest.raises(FileNotFoundError):
        managed_snapshot_bytes(report.parent, snapshot.parent)
    if target_exists:
        assert snapshot.read_bytes() == original
    else:
        with pytest.raises(FileNotFoundError):
            snapshot.read_bytes()

    pipeline._write_report_files(NEW, report.parent, snapshot.parent)
    assert read_pair(tmp_path) == (NEW, NEW)
    assert (external.read_bytes() if external.exists() else None) == (original if target_exists else None)
