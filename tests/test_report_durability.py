"""Persistence errors must stop publication at the affected dependency."""

import json
import os

import pytest

import pipeline
import report_storage as storage


OLD = {"version": "old"}
NEW = {"version": "new"}


def read_pair(data, web):
    js = (web / "report_data.js").read_text()
    assert js.startswith(storage.SNAPSHOT_PREFIX) and js.endswith(";")
    return json.loads((data / "report.json").read_bytes()), json.loads(js[len(storage.SNAPSHOT_PREFIX):-1])


@pytest.mark.parametrize("failure", [
    "report.json", "report_data.js", "report.json.old", "report_data.js.old",
    "legacy-member", "web-alias", "new-slot", "commit",
])
def test_failed_sync_during_migration_is_not_acknowledged(tmp_path, monkeypatch, failure):
    data, web = tmp_path / "data", tmp_path / "web"
    data.mkdir()
    web.mkdir()
    report, snapshot = data / "report.json", web / "report_data.js"
    report.write_text(json.dumps(OLD))
    snapshot.write_text(storage.SNAPSHOT_PREFIX + json.dumps(OLD) + ";")
    store = data / ".report-store"
    active, upcoming = store / "slot-a", store / "slot-b"
    fsync = os.fsync

    def fail_sync(fd):
        def syncing(path):
            return path.exists() and os.path.samestat(path.stat(), os.fstat(fd))

        if failure == "legacy-member":
            stop = syncing(active) and (active / report.name).exists()
        elif failure == "web-alias":
            stop = syncing(web) and snapshot.is_symlink()
        elif failure == "new-slot":
            stop = syncing(upcoming) and (upcoming / snapshot.name).exists()
        elif failure == "commit":
            stop = syncing(store) and (store / "current").resolve() == upcoming
        else:
            stop = syncing(store / "staging" / failure)
        if stop:
            raise OSError("sync failed")
        fsync(fd)

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", fail_sync)
        with pytest.raises(OSError, match="sync failed"):
            pipeline._write_report_files(NEW, data, web)

    expected = NEW if failure == "commit" else OLD
    assert read_pair(data, web) == (expected, expected)
    if failure == "legacy-member":
        assert not report.is_symlink()
    if failure == "web-alias":
        assert not (upcoming / report.name).exists()
    pipeline._write_report_files(NEW, data, web)
    assert read_pair(data, web) == (NEW, NEW)


def test_retry_settles_interrupted_parent_creation(tmp_path, monkeypatch):
    parent = tmp_path / "checkout"
    web = parent / "web"
    sync = storage._sync_directory

    def interrupt(path):
        if path == tmp_path and parent.exists():
            raise OSError("parent not durable")
        sync(path)

    with monkeypatch.context() as patch:
        patch.setattr(storage, "_sync_directory", interrupt)
        for _ in range(2):
            with pytest.raises(OSError, match="parent not durable"):
                storage.ensure_output_directory(web)
            assert parent.is_dir() and not web.exists()
    storage.ensure_output_directory(web)
    assert web.is_dir()
