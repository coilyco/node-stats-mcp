# Configuration

Every setting is an environment variable. Scan budgets are in
[scan configuration](configuration-scans.md) and export settings in
[OTLP export](otlp-export.md).

## Core

- `PORT` (default 8080), `HOST` (default 0.0.0.0).
- `NODE_STATS_INSTRUCTIONS` (default unset) - the server instructions returned on `initialize`, which a client reads to decide when to call this server.
- `ROOTFS` (default `/`) - where the host root is mounted in the pod (`/host` in the deploy).
- `NODE_STATS_READABLE_ROOTS` - colon-separated read allowlist, interpreted inside `ROOTFS`.
- `NODE_STATS_STAT_ONLY_PATHS` - colon-separated exact files `stat_path` may describe and nothing may read, inside `ROOTFS`.
- `NODE_STATS_MAX_READ_BYTES` (default 65536).
- `NODE_STATS_FRESHNESS_CHECKS` (default `[]`) - JSON list of fixed host-marker descriptors. Each object supplies `name`, absolute `path`, and positive `max_age_seconds`.
- `NODE_STATS_DISK_WARN_PERCENT` (default 80).
- `NODE_STATS_DISK_CRITICAL_PERCENT` (default 85).
- [FEATURES.md](FEATURES.md) - the inventory.

## k3s

- `NODE_STATS_KUBECONFIG` (default `/etc/rancher/k3s/k3s.yaml`, interpreted inside `ROOTFS`) - host kubeconfig used for the k3s inventory when present.
- `NODE_STATS_K8S_TIMEOUT_SECONDS` (default 3) - timeout for Kubernetes API reads.
- `NODE_STATS_K3S_NODE_NAME` - optional fixed node for node-health and kubelet-summary reads. A cluster with exactly one node needs no setting.
- `NODE_STATS_K3S_CONDITION_RESOURCES` (default `[]`) - JSON list of fixed custom-resource descriptors. Each object supplies `name`, `group`, `version`, `resource`, and optional `namespace`.
- `SENTRY_DSN` (default unset) - turns on crash reporting and request traces for both processes.
- `NODE_STATS_SENTRY_TRACES_SAMPLE_RATE` (default 0.1, 0 to 1) - the share of requests traced. 0 turns tracing off.
- `NODE_STATS_ALERT_SENTRY_DSN` (default unset) - Sentry DSN the exporter sends not-Ready events to, on its own client. Unset turns the alert off. See [not-ready alerting](not-ready-alerting.md).
- `NODE_STATS_NOTREADY_GRACE_SECONDS` (default 900, bounded 60 to 86400) - how long a `Ready` condition stays false before the first event.
- `NODE_STATS_NOTREADY_RENOTIFY_SECONDS` (default 3600, bounded 300 to 86400) - the gap between repeat events for one resource.
- `NODE_STATS_K3S_VOLUME_ROOTS` (default `/var/lib/rancher/k3s/storage`) - colon-separated fixed roots that may contain local PV paths.
- `NODE_STATS_MAX_K3S_VOLUME_PATHS` (default 1000) - cap on local PV and unattributed child paths considered by one volume-usage request.

## Why the server reads what it reads

True node stats, not the pod's cgroup view, depend on the deployment giving the pod the
host's namespaces: `hostPID` for processes and `hostNetwork` for net counters. CPU and memory
come from the non-namespaced `/proc/stat` and `/proc/meminfo`. Disk reads resolve under
`ROOTFS`, the host root mounted read-only at `/host`. The k3s inventory tools read the
Kubernetes API through the host-mounted k3s admin kubeconfig when there is one, with a
service-account fallback. The deploy bundle is in `coilyco/deploy`, `services/node-stats-mcp`.

`stat_path` and both `read_text_*` tools resolve the real path and refuse anything outside
`NODE_STATS_READABLE_ROOTS`, which is empty by default, so file reads are denied. An
allowlist of roots, not a free path, means the tool cannot be walked into `/host/root/.ssh`.
