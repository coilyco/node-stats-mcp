"""NVIDIA GPU readings taken through nvidia-smi's query mode, which changes nothing.

A field the driver does not report comes back null, never zero.
"""

from __future__ import annotations

import subprocess
from collections.abc import Callable
from pathlib import PureWindowsPath
from typing import Any

_TIMEOUT_SECONDS = 5.0

Field = tuple[str, str, Callable[[str], Any]]

_GPU_FIELDS: tuple[Field, ...] = (
    ("index", "index", int),
    ("uuid", "uuid", str),
    ("name", "name", str),
    ("driver_version", "driver_version", str),
    ("utilization.gpu", "utilization_percent", float),
    ("utilization.memory", "memory_utilization_percent", float),
    ("memory.used", "memory_used_mib", float),
    ("memory.total", "memory_total_mib", float),
    ("temperature.gpu", "temperature_c", float),
    ("power.draw", "power_draw_watts", float),
    ("power.limit", "power_limit_watts", float),
    ("clocks.sm", "sm_clock_mhz", float),
    ("clocks.mem", "memory_clock_mhz", float),
    ("fan.speed", "fan_percent", float),
)
# The name is last because it is a file path, which may itself hold a comma.
_PROCESS_FIELDS: tuple[Field, ...] = (
    ("gpu_uuid", "gpu_uuid", str),
    ("pid", "pid", int),
    ("used_gpu_memory", "memory_used_mib", float),
    ("process_name", "name", lambda path: PureWindowsPath(path).name),
)


def _value(raw: str, convert: Callable[[str], Any]) -> Any:
    text = raw.strip()
    # "[N/A]", "[Not Supported]" and "[Insufficient Permissions]" are all no reading.
    if not text or text.startswith("[") or text == "N/A":
        return None
    try:
        return convert(text)
    except ValueError:
        return None


def _query(
    smi: str, flag: str, fields: tuple[Field, ...], errors: list[str]
) -> list[dict[str, Any]] | None:
    """One query's rows, or None with the reason when it could not be read."""
    columns = ",".join(column for column, _key, _convert in fields)
    try:
        run = subprocess.run(
            [smi, f"{flag}={columns}", "--format=csv,noheader,nounits"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        errors.append(f"nvidia-smi {flag} timed out after {_TIMEOUT_SECONDS:g}s")
        return None
    except OSError as exc:
        errors.append(f"nvidia-smi {flag} did not start: {exc}")
        return None
    if run.returncode != 0:
        said = (run.stderr or run.stdout).strip().splitlines()
        errors.append(f"nvidia-smi {flag} exited {run.returncode}: {said[0] if said else ''}")
        return None

    rows = []
    for line in run.stdout.splitlines():
        if not line.strip():
            continue
        cells = line.split(",", len(fields) - 1)
        if len(cells) != len(fields):
            errors.append(f"nvidia-smi {flag} returned a row in an unexpected shape")
            return None
        rows.append(
            {
                key: _value(cell, convert)
                for cell, (_column, key, convert) in zip(cells, fields, strict=True)
            }
        )
    return rows


def read(smi: str) -> dict[str, Any]:
    """Every GPU's load, memory, heat, power and clocks, and who holds its memory."""
    errors: list[str] = []
    gpus = _query(smi, "--query-gpu", _GPU_FIELDS, errors)
    processes = _query(smi, "--query-compute-apps", _PROCESS_FIELDS, errors)
    return {
        "gpu_count": None if gpus is None else len(gpus),
        "compute_process_count": None if processes is None else len(processes),
        "errors": errors,
        "gpus": gpus,
        "compute_processes": processes,
    }
