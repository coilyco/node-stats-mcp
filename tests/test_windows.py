"""The Windows server. Runs on Linux too, and on a Windows runner in CI."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import subprocess
import sys
import time
from typing import Any

import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

from node_stats_mcp import gpu, windows

PORTABLE = {
    "get_cpu_info",
    "get_memory_info",
    "get_disk_info",
    "get_network_info",
    "get_top_processes",
    "get_system_snapshot",
}


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


async def _call_each(url: str) -> tuple[set[str], dict[str, Any]]:
    async with (
        streamablehttp_client(url) as (read, write, _),
        ClientSession(read, write) as session,
    ):
        await session.initialize()
        names = {tool.name for tool in (await session.list_tools()).tools}
        results = {}
        for name in sorted(PORTABLE):
            out = await session.call_tool(name, {})
            assert not out.isError, f"{name}: {out.content}"
            results[name] = json.loads(out.content[0].text)  # type: ignore[union-attr]
        return names, results


def test_the_server_answers_every_tool_over_http() -> None:
    port = _free_port()
    env = {key: value for key, value in os.environ.items() if key != "SENTRY_DSN"}
    env.update({"PORT": str(port), "HOST": "127.0.0.1"})
    server = subprocess.Popen([sys.executable, "-m", "node_stats_mcp.windows"], env=env)
    try:
        deadline = time.monotonic() + 60
        while True:
            assert server.poll() is None, "the server exited while starting"
            assert time.monotonic() < deadline, "the server never listened"
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.2)
        names, results = asyncio.run(_call_each(f"http://127.0.0.1:{port}/mcp"))
    finally:
        server.terminate()
        server.wait(timeout=30)

    assert PORTABLE <= names <= PORTABLE | {"get_gpu_info"}
    assert results["get_memory_info"]["virtual"]["total"] > 0
    assert any(part["usage"] for part in results["get_disk_info"]["partitions"])
    assert results["get_top_processes"]["processes"]
    load = results["get_system_snapshot"]["load_avg_1_5_15"]
    assert load is None if sys.platform == "win32" else len(load) == 3


@pytest.mark.parametrize(("found", "offered"), [(None, False), ("nvidia-smi", True)])
def test_the_gpu_tool_exists_only_where_nvidia_smi_does(
    monkeypatch: pytest.MonkeyPatch, found: str | None, offered: bool
) -> None:
    monkeypatch.setattr(windows.shutil, "which", lambda _name: found)

    names = {tool.name for tool in asyncio.run(windows.build().list_tools())}

    assert ("get_gpu_info" in names) is offered
    assert not any(name.startswith("get_k3s_") for name in names)


def test_gpu_readings_keep_unreported_fields_null(monkeypatch: pytest.MonkeyPatch) -> None:
    replies = {
        "--query-gpu": "0, GPU-a, RTX, 600.1, 97, 40, 1024, 24576, 71, 350.5, [N/A], 1800, "
        "9500, [Not Supported]\n",
        "--query-compute-apps": "GPU-a, 41, [N/A], C:\\Apps, old\\blender.exe\n",
    }

    def run(argv: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(argv, 0, replies[argv[1].split("=")[0]], "")

    monkeypatch.setattr(gpu.subprocess, "run", run)

    got = gpu.read("nvidia-smi")

    card = got["gpus"][0]
    assert (card["utilization_percent"], card["memory_total_mib"]) == (97.0, 24576.0)
    assert (card["power_limit_watts"], card["fan_percent"]) == (None, None)
    assert got["compute_processes"] == [
        {"gpu_uuid": "GPU-a", "pid": 41, "memory_used_mib": None, "name": "blender.exe"}
    ]


def test_a_stuck_nvidia_smi_reads_as_an_error_not_as_no_gpus(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def run(argv: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(argv, 5)

    monkeypatch.setattr(gpu.subprocess, "run", run)

    got = gpu.read("nvidia-smi")

    assert (got["gpu_count"], got["gpus"]) == (None, None)
    assert "timed out" in got["errors"][0]
