# node-stats-mcp features

Living inventory of what ships here: a read-only MCP server over host and k3s
diagnostics, with an OTLP exporter.

## Tools

All read-only: 19 host and node tools in [host tools](tools-host.md) and 14
cluster tools in [k3s tools](tools-k3s.md), covering CPU, memory, disk,
filesystem and PSI pressure, usage attribution, deleted open files, network,
processes, and the k3s pod, workload, storage, event, namespace, network,
volume, scheduling, and health views.

The cluster tools cover the read-only `kubectl` surface a live investigation
reaches for: container failure reasons and exit codes, workload rollout state
against the spec image, claim binding, object-scoped events, routing and ready
endpoints, and bounded container logs. Every one narrows by namespace at the
API rather than returning the cluster.

A [networking surface](tools-network.md) covers connection tracking, TCP socket
states, ephemeral port usage, and the node and pod DNS resolvers, with
per-interface filtering so a k3s node's per-pod veth churn does not bury the
interfaces that carry traffic. It also states which of its readings are
cumulative counters and which are instantaneous gauges, because only a
counter's movement is interpretable and a gauge sampled coarsely reads clean
through the event it was meant to catch.

A [host firewall tool](tools-firewall.md) reports whether ufw is enabled, its
default policies, the IPv4 and IPv6 rules, and what the input rules decide for
each listening socket. It reads ufw's own files through the existing read-only
host mount, so it needs no new host privilege, and it says plainly that it does
not confirm the kernel chains.

## Windows host

A second entry point serves [a Windows host](windows.md): CPU, memory, disk, network, processes,
system snapshot, and NVIDIA GPU readings where `nvidia-smi` exists. Tools with no Windows
meaning are absent rather than returning zero.

## MCP Apps views

Ten tools declare `ui://` views that a host speaking MCP Apps renders: disk, memory, system snapshot, CPU, filesystem pressure, network, conntrack, and the k3s pods, workloads, and node health. The network and conntrack views can resample counters through the host to show movement. Every other host keeps the unchanged text result. See [MCP Apps views](mcp-apps-views.md) and [the node and k3s views](mcp-apps-views-node.md).

## OTLP export

A same-image `node-stats-exporter` sidecar runs independently of the MCP
process, on fast and slow cadences, emitting stable metric dimensions and
bounded structured logs over independent signals. A pod that is not ready is
exported by name, so a stuck pod can be alerted on directly. Network counters
and gauge high-water marks are exported, so a past incident can be read. See
[OTLP export](otlp-export.md).

## Not-Ready alerting

The exporter sends one Sentry event for each configured Kubernetes resource
whose Ready condition has stayed false past a grace period, and again each
hour while it does, tagged `alert=true` for the fleet-heartbeats rule. See
[not-ready alerting](not-ready-alerting.md).

## Exporter health endpoint

With `NODE_STATS_HEALTH_PORT` set, the exporter serves `GET /healthz` with the
age of its last filesystem collection, for a Gatus probe. See
[exporter health](exporter-health.md).

## Coverage before data

Every tool result puts counts, flags, and errors ahead of its lists and long
text, so a consumer that keeps only the head still learns how much it saw.
Capped lists report how many there were and how many came back. A value that
could not be read is null, never zero.

## Crash reporting and traces

With `SENTRY_DSN` set, both processes send every crash to Sentry, tagged by
node, with no per-process event cap (`src/node_stats_mcp/crash.py`). A tool that
raises returns an error result, so it counts as handled and stays out, as do
error logs and deliberate 5xx responses (teable:coilyco/deploy#8347).

The server also traces a share of its HTTP requests, 0.1 by default. A trace
carries timing and tool names: arguments, results, argv, log lines, request
bodies, headers, and Kubernetes API paths are removed before it leaves.

## Security and configuration

Read-only by construction, an allowlisted read surface, and bounded traversal:
[security](security.md). Settings are environment-only, in
[configuration](configuration.md) and
[scan configuration](configuration-scans.md).

## Deploy

Every push to canonical `main` publishes and verifies the private image at a
full source SHA. Rollout lives in
[deploy](https://github.com/coilyco/deploy).

## See also

- [../README.md](../README.md) - human-facing intro.
- [../AGENTS.md](../AGENTS.md) - agent operating context.

Cross-reference convention from [features-release-tooling.md](features-release-tooling.md).
