"""node-stats for a Windows host: the tools that mean the same thing there, plus NVIDIA.

A tool with no Windows meaning is not registered, so no caller reads an emulated zero.
See docs/windows.md.
"""

from __future__ import annotations

import os
import shutil
from typing import Any

from mcp.server.fastmcp import FastMCP

from node_stats_mcp import gpu
from node_stats_mcp.crash import init_crash_reporting


def build() -> FastMCP:
    """The server with its Windows tool set. Call after crash reporting has started."""
    # Imported here so that crash reporting wraps what gets registered (COI-2912).
    from node_stats_mcp import server

    mcp = FastMCP(
        "node-stats",
        instructions=os.environ.get("NODE_STATS_INSTRUCTIONS", "").strip() or None,
        # Loopback unless told otherwise: nothing here authenticates a caller.
        host=os.environ.get("HOST", "127.0.0.1"),
        port=int(os.environ.get("PORT", "8080")),
    )
    tools = [
        server.get_cpu_info,
        server.get_memory_info,
        server.get_disk_info,
        server.get_network_info,
        server.get_top_processes,
        server.get_system_snapshot,
    ]
    smi = shutil.which("nvidia-smi")
    if smi:

        def get_gpu_info() -> dict[str, Any]:
            """NVIDIA GPUs: utilization, VRAM, temperature, power, clocks, compute processes.

            A null is a field the driver did not report. Per-process memory is
            null on Windows display-driver (WDDM) GPUs. Graphics-only processes
            are not listed.
            """
            return gpu.read(smi)

        tools.append(get_gpu_info)
    for tool in tools:
        mcp.tool()(server._logged(tool))
    return mcp


def main() -> None:
    """Run the Windows server over streamable-HTTP (endpoint served at /mcp)."""
    init_crash_reporting("mcp_server")
    build().run(transport="streamable-http")


if __name__ == "__main__":
    main()
