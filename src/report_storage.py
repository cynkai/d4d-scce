"""Publish the API JSON and offline JavaScript through one filesystem commit point."""

from itertools import count
import json
import os
from pathlib import Path
import shutil
import stat


SNAPSHOT_PREFIX = "window.__REPORT__ = "
_STORE = ".report-store"
_SLOTS = ("slot-a", "slot-b")


def _link_target(path: Path) -> str | None:
    return os.readlink(path) if path.is_symlink() else None


def _public_target(path: Path, store: Path) -> str:
    # Relative symlinks are interpreted from the physical parent, even if web/ is a link.
    target = store.parent.resolve() / store.name / "current" / path.name
    return os.path.relpath(target, path.parent.resolve())


def _selected_slot(store: Path) -> Path:
    name = _link_target(store / "current")
    if store.is_symlink() or name not in _SLOTS:
        raise FileNotFoundError("보고서 저장소의 현재 버전을 확인할 수 없습니다.")
    slot = store / name
    if slot.is_symlink() or not slot.is_dir():
        raise FileNotFoundError("선택한 보고서 버전의 디렉터리가 없습니다.")
    return slot


def saved_output_exists(path: Path, data_dir: Path) -> bool:
    """Only an absent member of our own selected slot counts as a missing alias."""
    store = data_dir / _STORE
    if _link_target(path) != _public_target(path, store):
        return os.path.lexists(path)
    try:
        slot = _selected_slot(store)
    except FileNotFoundError:
        return True  # Preserve an unresolvable user installation.
    return os.path.lexists(slot / path.name)


def shared_snapshot_path(data_dir: Path, web_dir: Path) -> Path | None:
    """Return the live snapshot when this dashboard has not joined the report store yet."""
    store = data_dir / _STORE
    report = data_dir / "report.json"
    snapshot = web_dir / "report_data.js"
    if _link_target(report) != _public_target(report, store):
        return None
    if _link_target(snapshot) == _public_target(snapshot, store):
        return None
    selected = _selected_slot(store) / snapshot.name
    return selected if os.path.lexists(selected) else None


def managed_snapshot_bytes(data_dir: Path, web_dir: Path) -> bytes | None:
    """Read only the selected snapshot outside the static root, through one open file."""
    path = web_dir / "report_data.js"
    store = data_dir / _STORE
    if _link_target(path) != _public_target(path, store):
        return None
    while True:
        snapshot = _selected_slot(store) / path.name
        expected = snapshot.lstat()
        if not stat.S_ISREG(expected.st_mode):
            raise FileNotFoundError("오프라인 스냅샷이 일반 파일이 아닙니다.")
        # Open through current; a previously selected slot may already be in reuse.
        with (store / "current" / path.name).open("rb") as stream:
            if os.path.samestat(expected, os.fstat(stream.fileno())):
                return stream.read()


def _directory(path: Path, mode: int) -> None:
    path.mkdir(mode=mode, exist_ok=True)
    if path.is_symlink() or not path.is_dir():
        raise OSError(f"보고서 저장용 디렉터리를 확인할 수 없습니다 ({path}).")


def _entry_key(path: Path) -> tuple[int, int] | str:
    # resolve() can retain different spellings of the same file on macOS.
    try:
        entry = path.lstat()
    except FileNotFoundError:
        # Reserve missing targets as well, before creating any scratch files.
        return str(path).casefold()
    return entry.st_dev, entry.st_ino


def _staging_directory(store: Path, outputs: dict[Path, str], shared: Path | None) -> Path:
    # A restored public link can still depend on a killed writer's payload or
    # migration copy. Reuse the first workspace that cannot touch either output.
    published = {_entry_key(path.resolve()) for path in outputs}
    if shared is not None:
        published.add(_entry_key(shared.resolve()))
    names = [path.name + suffix for path in outputs for suffix in ("", ".old", ".link")]
    root = store / "staging"
    for index in count():
        staging = root if index == 0 else root / f"retry-{index}"
        _directory(staging, 0o700)
        if all(_entry_key((staging / name).resolve()) not in published for name in names):
            return staging


def _replace_link(path: Path, target: str) -> None:
    pending = path.with_name("." + path.name + ".next")
    # A killed writer can leave its prepared link here. Resume only that link.
    if _link_target(pending) != target:
        pending.symlink_to(target, target_is_directory=path.name == "current")
    pending.replace(path)


def _keep_legacy_file(path: Path, previous: Path, staged: Path) -> None:
    staged.unlink(missing_ok=True)
    if path.is_symlink():
        active = previous.parent.resolve()
        members = {}
        for slot in _SLOTS:
            member = active.parent / slot / path.name
            members[_entry_key(member)] = member
        target = path.parent / path.readlink()
        # Resolve current, but keep the member itself if it is a legacy link.
        source = members.get(_entry_key(target.parent.resolve() / target.name))
        if source is None and path.exists():
            source = members.get(_entry_key(path.resolve()))
        if source == active / path.name:
            return  # Linking the member back to itself would create a loop.
        if source is not None:
            path = source
    if not os.path.lexists(path):
        previous.unlink(missing_ok=True)
        return
    link = _link_target(path)
    if link is not None and (not path.exists() or (
        path.name == "report_data.js" and not path.resolve().is_relative_to(path.parent.resolve())
    )):
        # Keep a dangling link, or an external snapshot which StaticFiles would
        # not serve. Copying its contents here would change its HTTP visibility.
        staged.symlink_to(os.path.join(os.path.relpath(path.parent.resolve(), previous.parent.resolve()), link))
    else:
        shutil.copy2(path, staged)
    staged.replace(previous)


def _preserve_linked_member(member: Path, upcoming: Path, staging: Path) -> None:
    """Detach a restored member before reusing the slot it still reads from."""
    if not member.is_symlink():
        return
    targets = (upcoming / member.name, upcoming.parent / ".current.next" / member.name)
    if _entry_key(member.resolve()) not in {_entry_key(path.resolve()) for path in targets}:
        return

    # Keep a symlink so a previously unserved snapshot stays private. The
    # staging selector protects this copy (or its absence) across retries.
    saved = staging / (member.name + ".old")
    saved.unlink(missing_ok=True)
    if member.exists():
        shutil.copy2(member, saved)
    link = staging / (member.name + ".link")
    link.unlink(missing_ok=True)
    link.symlink_to(os.path.relpath(saved, member.parent))
    link.replace(member)


def publish_report_files(report: dict, data_dir: Path, web_dir: Path) -> None:
    """Caller holds the report write lock. Only replacing 'current' publishes new data."""
    store = data_dir / _STORE
    snapshot = web_dir / "report_data.js"
    outputs = {
        data_dir / "report.json": json.dumps(report, ensure_ascii=False, indent=2),
        snapshot: SNAPSHOT_PREFIX + json.dumps(report, ensure_ascii=False) + ";",
    }
    # A reproducible build of the checked-in demo keeps its portable, ordinary files.
    if not os.path.lexists(store) and all(
        not path.is_symlink() and path.is_file() and path.read_bytes() == text.encode("utf-8")
        for path, text in outputs.items()
    ):
        return

    web_dir.mkdir(parents=True, exist_ok=True)
    _directory(store, 0o700)
    for name in _SLOTS:
        _directory(store / name, 0o700)
    current = store / "current"
    if not os.path.lexists(current):
        _replace_link(current, _SLOTS[0])
    active = _selected_slot(store)
    upcoming = store / (_SLOTS[1] if active.name == _SLOTS[0] else _SLOTS[0])
    shared = shared_snapshot_path(data_dir, web_dir)
    staging = _staging_directory(store, outputs, shared)
    # A link into this store is an explicit recovery of an earlier generation.
    # Other dashboards join the live pair without importing their own bundles.
    recovering = snapshot.is_symlink() and snapshot.resolve().is_relative_to(store.resolve())
    attach = shared is not None and not recovering

    for path, text in outputs.items():
        staged = staging / path.name
        staged.unlink(missing_ok=True)
        staged.write_text(text, encoding="utf-8")
        try:
            shutil.copymode(shared if attach and path == snapshot else path, staged)
        except FileNotFoundError:
            pass

    # A public name can still point directly into the upcoming slot. Preserve
    # both old values behind current before replacing either member of that slot.
    for path in outputs:
        target = _public_target(path, store)
        member = active / path.name
        if _link_target(path) != target:
            if not (attach and path == snapshot):
                _keep_legacy_file(path, member, staging / (path.name + ".old"))
            _replace_link(path, target)
        _preserve_linked_member(member, upcoming, staging)

    for path in outputs:
        # Replacing the inode preserves the bytes held by existing open readers.
        (staging / path.name).replace(upcoming / path.name)
    _replace_link(current, upcoming.name)
