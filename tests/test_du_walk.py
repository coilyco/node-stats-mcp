"""The pressure walk's accounting, against a plain lstat reference (COI-5484)."""

from __future__ import annotations

import os
import stat
import time
from pathlib import Path
from types import ModuleType

import pytest
from test_tools import _load


def _tree(base: Path) -> Path:
    top = base / "hot"
    for d in range(4):
        for s in range(3):
            leaf = top / f"d{d}" / f"s{s}"
            leaf.mkdir(parents=True)
            for f in range(5):
                (leaf / f"f{f}").write_bytes(b"x" * (f * 1500))
    (top / "link").symlink_to(base)  # a symlink is counted as itself, never followed
    return top


def _reference(top: Path) -> tuple[int, int]:
    """Allocated bytes and entries by a plain lstat of every name, as `du` counts them."""
    size = entries = 0
    for current, dirs, files in os.walk(top, followlinks=False):
        for name in [current, *(os.path.join(current, n) for n in dirs + files)]:
            if name == current and current != str(top):
                continue
            size += os.lstat(name).st_blocks * 512
            entries += 1
    return size, entries


def _server(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> ModuleType:
    return _load(monkeypatch, str(tmp_path), "", pressure_paths="/hot")


def _scan(
    server: ModuleType,
    top: Path,
    max_entries: int = 10**9,
    device: int | None = None,
    seconds: float = 60.0,
) -> dict:
    budget = server._ScanBudget(max_entries=10**9, deadline=time.monotonic() + seconds)
    root_device = os.lstat(top).st_dev if device is None else device
    return server._du_path(top, max_entries, root_device, budget)


def test_walk_totals_match_a_plain_lstat_reference(monkeypatch, tmp_path):
    top = _tree(tmp_path)
    got = _scan(_server(monkeypatch, tmp_path), top)
    size, entries = _reference(top)
    assert (got["size_bytes"], got["entries_scanned"]) == (size, entries)
    assert got["truncated"] is False
    assert got["size_is_lower_bound"] is False


def test_walk_stops_at_the_per_path_entry_cap(monkeypatch, tmp_path):
    got = _scan(_server(monkeypatch, tmp_path), _tree(tmp_path), max_entries=5)
    assert got["entries_scanned"] == 5
    assert got["truncation_reason"] == "per_path_entry_cap"
    assert got["size_is_lower_bound"] is True


def test_walk_stops_at_the_shared_entry_budget(monkeypatch, tmp_path):
    server = _server(monkeypatch, tmp_path)
    budget = server._ScanBudget(max_entries=7, deadline=time.monotonic() + 60)
    top = _tree(tmp_path)
    got = server._du_path(top, 10**9, os.lstat(top).st_dev, budget)
    assert got["truncation_reason"] == "global_entry_budget"
    assert budget.entries_scanned == 7


def test_walk_stops_when_the_clock_has_run_out(monkeypatch, tmp_path):
    got = _scan(_server(monkeypatch, tmp_path), _tree(tmp_path), seconds=-1.0)
    assert got["timed_out"] is True
    assert got["truncation_reason"] == "timeout"
    assert got["entries_scanned"] == 0


def test_walk_skips_another_filesystem(monkeypatch, tmp_path):
    got = _scan(_server(monkeypatch, tmp_path), _tree(tmp_path), device=-1)
    assert got["size_bytes"] == 0
    assert got["skipped_different_filesystem"] == 1


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads any directory")
def test_walk_counts_an_unreadable_directory_and_calls_the_total_a_floor(monkeypatch, tmp_path):
    top = _tree(tmp_path)
    shut = top / "d0" / "s0"
    shut.chmod(0)
    try:
        got = _scan(_server(monkeypatch, tmp_path), top)
    finally:
        shut.chmod(stat.S_IRWXU)
    assert got["permission_errors"] == 1
    assert got["size_is_lower_bound"] is True
