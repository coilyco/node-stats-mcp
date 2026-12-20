# Windows host

`node-stats-windows` serves the tools that mean the same thing on Windows as on a Linux node,
with the same names and result shapes, plus NVIDIA GPU readings. It is read-only.

## Run it

```
uvx --from git+https://github.com/coilyco/node-stats-mcp node-stats-windows
```

To keep it up, register that command as a scheduled task or a Windows service.

* `HOST` (default `127.0.0.1`) - the address to listen on. Nothing authenticates a caller, so
  widen it only to a private network address, such as the host's tailnet address.
* `PORT` (default 8080).
* `NODE_STATS_INSTRUCTIONS` - the server instructions returned on `initialize`.
* `SENTRY_DSN` - optional crash reports and traces.

## Tools

* `get_cpu_info`, `get_memory_info`, `get_disk_info`, `get_network_info`,
  `get_top_processes`, `get_system_snapshot` - as in [host tools](tools-host.md).
* `get_gpu_info` - utilization, VRAM used and total, temperature, power, clocks, fan, and the
  compute processes holding the GPU. Present only where `nvidia-smi` is on `PATH`.

## What is absent or null

A tool with no Windows meaning is not offered, so there are no k3s, pressure-stall, conntrack,
firewall, or deleted-file tools, and no file readers.

* `load_avg_1_5_15` is null. Windows has no load average.
* Per-process VRAM is null on display-driver (WDDM) GPUs, which do not report it.
* Graphics-only processes are not listed, only compute ones.
* A stuck or failing `nvidia-smi` gives null counts and a line in `errors`, never an empty GPU
  list that reads as "no GPU".
