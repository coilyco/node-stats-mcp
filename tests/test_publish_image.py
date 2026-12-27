"""The publisher builds only an absent tag, so a rebuild never moves a pinned digest.

Origin: COI-1828. Runs scripts/publish-image.sh against a stub docker.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "publish-image.sh"
SHA = "b" * 40

STUB = """#!/usr/bin/env bash
echo "$1" >> "${STUB_DIR}/calls"
case "$1" in
  manifest)
    case "${MANIFEST}" in
      absent) [ -f "${STUB_DIR}/pushed" ] && exit 0
        echo "no such manifest: ghcr.io/coilyco/node-stats-mcp:tag" >&2; exit 1 ;;
      present) exit 0 ;;
      error) echo "Get ghcr.io: unauthorized" >&2; exit 1 ;;
    esac ;;
  push) touch "${STUB_DIR}/pushed" ;;
  buildx) echo "sha256:feedface" ;;
esac
"""


def run(tmp_path: Path, manifest: str) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    docker = bin_dir / "docker"
    docker.write_text(STUB)
    docker.chmod(0o755)
    env = {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "STUB_DIR": str(tmp_path),
        "MANIFEST": manifest,
        "GITHUB_TOKEN": "t",
        "GITHUB_SHA": SHA,
    }
    done = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True)
    calls = (tmp_path / "calls").read_text().split() if (tmp_path / "calls").exists() else []
    return done, calls


def test_an_absent_tag_is_built_and_pushed(tmp_path: Path) -> None:
    done, calls = run(tmp_path, "absent")
    assert done.returncode == 0, done.stderr
    assert "build" in calls
    assert "push" in calls


def test_an_existing_tag_is_neither_built_nor_pushed(tmp_path: Path) -> None:
    done, calls = run(tmp_path, "present")
    assert done.returncode == 0, done.stderr
    assert "build" not in calls
    assert "push" not in calls
    assert "already published at sha256:feedface" in done.stderr


def test_a_registry_error_is_not_read_as_absent(tmp_path: Path) -> None:
    done, calls = run(tmp_path, "error")
    assert done.returncode != 0
    assert "build" not in calls
    assert "push" not in calls
    assert "could not tell whether" in done.stderr


@pytest.mark.parametrize("manifest", ["absent", "present", "error"])
def test_the_lookup_comes_before_any_build(tmp_path: Path, manifest: str) -> None:
    _, calls = run(tmp_path, manifest)
    if "build" in calls:
        assert calls.index("manifest") < calls.index("build")
