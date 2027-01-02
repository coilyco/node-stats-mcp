import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from node_stats_mcp import exporter


def _config() -> exporter.ExportConfig:
    return exporter.ExportConfig(
        endpoint="http://collector:4318",
        interval_seconds=60,
        volume_interval_seconds=900,
        limit=50,
        max_log_bytes=2_048,
        max_payload_bytes=65_536,
        max_metric_points=2_000,
        timeout_seconds=5.0,
    )


def _snapshots() -> dict[str, dict[str, Any]]:
    return {
        "contention": {
            "pressure_stall_information": {"cpu": {"some": {"avg10": 1.25, "total": 100}}},
            "vm_pressure_counters": {"pgmajfault": 3},
            "block_devices": [
                {
                    "device": "nvme0n1",
                    "read_bytes": 10,
                    "write_bytes": 20,
                    "read_count": 1,
                    "write_count": 2,
                    "busy_time": 3,
                }
            ],
            "errors": [],
        },
        "kubelet": {
            "node": {
                "cpu": {"usageNanoCores": 1_000_000_000},
                "memory": {"workingSetBytes": 4_096},
                "filesystem": {"usedBytes": 1_000},
                "runtime": {},
            },
            "pods": [
                {
                    "namespace": "apps",
                    "pod": "high-cardinality-pod-abc123",
                    "cpu": {"usageNanoCores": 500_000_000},
                    "memory": {"workingSetBytes": 2_048},
                    "ephemeral_storage": {"usedBytes": 512},
                }
            ],
            "pod_count": 1,
            "errors": [],
        },
        "health": {
            "node": {
                "unschedulable": False,
                "taints": [],
                "conditions": [{"type": "Ready", "status": "True"}],
            },
            "events": [{"type": "Warning", "reason": "DiskPressure", "count": 2}],
            "errors": [],
        },
        "scheduled_work": {
            "jobs": [{"namespace": "ops", "active": 0, "succeeded": 1, "failed": 0}],
            "cronjobs": [
                {
                    "namespace": "ops",
                    "cronjob": "backup",
                    "last_successful_age_seconds": 60,
                    "active_jobs": [],
                    "suspended": False,
                }
            ],
            "errors": [],
        },
        "freshness": {
            "checks": [{"name": "backup", "status": "fresh", "age_seconds": 60}],
            "errors": [],
        },
        "conditions": {
            "sources": [
                {
                    "name": "external-secrets",
                    "items": [
                        {
                            "namespace": "ops",
                            "name": "registry",
                            "conditions": [{"type": "Ready", "status": "True"}],
                        }
                    ],
                    "errors": [],
                }
            ],
            "errors": [],
        },
        "filesystem": {
            "root": {
                "total_bytes": 10_000,
                "available_bytes": 4_000,
                "pressure_used_bytes": 6_000,
                "used_percent": 60.0,
                "inodes_used_percent": 10.0,
                "status": "ok",
            }
        },
        "volumes": {
            "namespaces": [
                {
                    "namespace": "apps",
                    "used_bytes": 2_048,
                    "volume_count": 1,
                    "pod_count": 1,
                    "truncated_volume_count": 0,
                }
            ],
            "volumes": [
                {
                    "namespace": "apps",
                    "persistent_volume_claim": "data",
                    "persistent_volume": "opaque-generated-name",
                    "usage": {"size_bytes": 2_048},
                    "requested_bytes": 4_096,
                    "capacity_bytes": 4_096,
                    "scan_status": "scanned",
                    "pvc_finalizers": [],
                    "pv_finalizers": [],
                    "pvc_conditions": [],
                }
            ],
            "unattributed_paths": [],
            "unattributed_path_count": 0,
            "errors": [],
        },
    }


def test_metric_mapping_uses_rollups_without_pod_or_pv_labels() -> None:
    points = exporter.metric_points(_snapshots(), cycle_duration_seconds=0.25)

    assert any(
        point.name == "node_stats.kubernetes.namespace.memory.working_set"
        and point.value == 2_048
        and point.attributes == {"namespace": "apps"}
        for point in points
    )
    assert any(
        point.name == "node_stats.kubernetes.volume.claim.used"
        and point.attributes == {"namespace": "apps", "claim": "data"}
        for point in points
    )
    assert all("pod" not in point.attributes for point in points)
    assert all("persistent_volume" not in point.attributes for point in points)
    assert "high-cardinality-pod-abc123" not in json.dumps([point.attributes for point in points])
    assert "opaque-generated-name" not in json.dumps([point.attributes for point in points])


def test_oversize_source_log_becomes_valid_truncation_envelope() -> None:
    body = exporter.bounded_log_body("health", {"events": ["x" * 10_000]}, 2_048)
    decoded = json.loads(body)

    assert len(body.encode()) <= 2_048
    assert decoded["source"] == "health"
    assert decoded["truncated"] is True
    assert decoded["original_bytes"] > 10_000
    assert decoded["summary"] == {}


def test_collect_sources_preserves_a_source_exception(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_contention(limit: int) -> dict[str, Any]:
        raise OSError("pressure unavailable")

    async def empty_async(*args: Any, **kwargs: Any) -> dict[str, Any]:
        return {"errors": []}

    monkeypatch.setattr(exporter.server, "get_node_pressure_stalls", fail_contention)
    monkeypatch.setattr(exporter.server, "get_k3s_resource_usage", empty_async)
    monkeypatch.setattr(exporter.server, "get_k3s_pods", lambda limit: {"pods": []})
    monkeypatch.setattr(exporter.server, "get_conntrack", lambda: {"totals": {}})
    monkeypatch.setattr(exporter.server, "get_network_info", lambda: {"per_interface": {}})
    monkeypatch.setattr(exporter.server, "network_gauges", dict)
    monkeypatch.setattr(exporter.server, "get_k3s_node_health", empty_async)
    monkeypatch.setattr(exporter.server, "get_k3s_scheduled_work", empty_async)
    monkeypatch.setattr(exporter.server, "get_configured_freshness", lambda: {"errors": []})
    monkeypatch.setattr(exporter.server, "get_k3s_configured_conditions", empty_async)
    monkeypatch.setattr(exporter.server, "get_filesystem_pressure", lambda: {"root": {}})

    snapshots = asyncio.run(exporter.collect_sources(10, include_volume=False))

    assert set(snapshots) == {
        "contention",
        "kubelet",
        "pods",
        "network",
        "health",
        "scheduled_work",
        "freshness",
        "conditions",
        "filesystem",
    }
    assert snapshots["contention"]["collection_error"] == "OSError: pressure unavailable"
    assert snapshots["kubelet"] == {"errors": []}


def test_collect_sources_does_not_schedule_mcp_process_volume_snapshot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def empty_async(*args: Any, **kwargs: Any) -> dict[str, Any]:
        return {"errors": []}

    def fake_volume(
        limit: int,
        max_entries_per_volume: int,
        *,
        schedule_host_snapshot: bool,
    ) -> dict[str, Any]:
        assert limit == 10
        assert max_entries_per_volume > 0
        assert schedule_host_snapshot is False
        return {"volumes": [], "errors": []}

    monkeypatch.setattr(exporter.server, "get_node_pressure_stalls", lambda limit: {"errors": []})
    monkeypatch.setattr(exporter.server, "get_k3s_resource_usage", empty_async)
    monkeypatch.setattr(exporter.server, "get_k3s_pods", lambda limit: {"pods": []})
    monkeypatch.setattr(exporter.server, "get_conntrack", lambda: {"totals": {}})
    monkeypatch.setattr(exporter.server, "get_network_info", lambda: {"per_interface": {}})
    monkeypatch.setattr(exporter.server, "network_gauges", dict)
    monkeypatch.setattr(exporter.server, "get_k3s_node_health", empty_async)
    monkeypatch.setattr(exporter.server, "get_k3s_scheduled_work", empty_async)
    monkeypatch.setattr(exporter.server, "get_configured_freshness", lambda: {"errors": []})
    monkeypatch.setattr(exporter.server, "get_k3s_configured_conditions", empty_async)
    monkeypatch.setattr(exporter.server, "get_filesystem_pressure", lambda: {"root": {}})
    monkeypatch.setattr(exporter.server, "_k3s_volume_usage", fake_volume)

    snapshots = asyncio.run(exporter.collect_sources(10, include_volume=True))

    assert snapshots["volumes"] == {"volumes": [], "errors": []}


def test_run_cycle_posts_independent_bounded_metric_and_log_payloads(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fake_collect(
        limit: int, *, include_volume: bool, **_: Any
    ) -> dict[str, dict[str, Any]]:
        assert limit == 50
        assert include_volume is True
        return _snapshots()

    requests: list[tuple[str, bytes, float]] = []

    def fake_post(url: str, body: bytes, timeout: float) -> int:
        requests.append((url, body, timeout))
        return 200

    monkeypatch.setattr(exporter, "collect_sources", fake_collect)

    result = asyncio.run(exporter.run_cycle(_config(), include_volume=True, post=fake_post))

    assert result.succeeded
    assert {request[0] for request in requests} == {
        "http://collector:4318/v1/metrics",
        "http://collector:4318/v1/logs",
    }
    assert all(len(body) <= _config().max_payload_bytes for _, body, _ in requests)
    assert all(timeout == 5.0 for _, _, timeout in requests)
    decoded = [json.loads(body) for _, body, _ in requests]
    assert any("resourceMetrics" in payload for payload in decoded)
    assert any("resourceLogs" in payload for payload in decoded)


def test_one_signal_failure_does_not_cancel_the_other(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fake_collect(
        limit: int, *, include_volume: bool, **_: Any
    ) -> dict[str, dict[str, Any]]:
        return {"filesystem": {"root": {"status": "ok"}}}

    calls: list[str] = []

    def fake_post(url: str, body: bytes, timeout: float) -> int:
        calls.append(url)
        if url.endswith("/metrics"):
            raise OSError("collector refused metrics")
        return 200

    monkeypatch.setattr(exporter, "collect_sources", fake_collect)
    result = asyncio.run(exporter.run_cycle(_config(), include_volume=False, post=fake_post))

    assert len(calls) == 2
    assert result.metrics_status is None
    assert result.logs_status == 200
    assert result.errors == ("metrics: OSError: collector refused metrics",)


def _pod(namespace: str, name: str, phase: str, *ready: bool, **extra: Any) -> dict[str, Any]:
    return {
        "namespace": namespace,
        "pod": name,
        "phase": phase,
        "restart_count": extra.pop("restarts", 0),
        "containers": [{"name": f"c{i}", "ready": value} for i, value in enumerate(ready)],
        **extra,
    }


def test_pod_readiness_names_only_the_unready_pods_and_counts_every_namespace() -> None:
    wedged = _pod("sirens", "worker-1", "Running", True, False, restarts=7)
    wedged["containers"][1]["state_detail"] = {"reason": "CreateContainerConfigError"}
    pods = [
        wedged,
        _pod("sirens", "intake-1", "Running", True),
        _pod("apps", "web-1", "Running", True, True),
        _pod("apps", "job-1", "Succeeded", False),
        _pod("apps", "pull-1", "Pending", False),
    ]
    listing = {"pods": pods, "pod_count": 5, "returned_pod_count": 5, "errors": []}

    summary = exporter.pod_readiness(listing, limit=50)

    assert summary["not_ready_count"] == 2
    assert summary["pods_truncated"] is False
    assert [pod["pod"] for pod in summary["not_ready_pods"]] == ["worker-1", "pull-1"]
    points = exporter.metric_points({"pods": summary}, cycle_duration_seconds=1.0)
    by_name: dict[str, dict[str, float]] = {}
    for point in points:
        key = point.attributes.get("pod") or point.attributes.get("namespace")
        by_name.setdefault(point.name, {})[str(key)] = point.value
    assert by_name["node_stats.kubernetes.namespace.pods.not_ready"] == {"apps": 1, "sirens": 1}
    assert by_name["node_stats.kubernetes.namespace.container.restarts"]["sirens"] == 7
    assert by_name["node_stats.kubernetes.pod.containers.ready"] == {"worker-1": 1, "pull-1": 0}
    assert by_name["node_stats.kubernetes.pod.containers.desired"] == {"worker-1": 2, "pull-1": 1}
    reasons = {p.attributes["reason"] for p in points if p.attributes.get("pod") == "worker-1"}
    assert reasons == {"CreateContainerConfigError"}


def test_pod_readiness_says_when_it_could_not_name_or_list_every_pod() -> None:
    pods = [_pod("apps", f"p{i}", "Pending", False) for i in range(3)]
    listing = {"pods": pods, "pod_count": 9, "returned_pod_count": 3, "errors": ["api"]}

    summary = exporter.pod_readiness(listing, limit=2)

    assert len(summary["not_ready_pods"]) == 2
    assert summary["not_ready_count"] == 3
    assert summary["not_ready_truncated"] is True
    assert summary["pods_truncated"] is True
    assert summary["errors"] == ["api"]


def test_watermarks_keep_a_spike_that_an_export_tick_would_miss(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    readings = iter([100, 900, 40, 120, 130])
    monkeypatch.setattr(
        exporter.server, "network_gauges", lambda: {"conntrack_entries": next(readings)}
    )
    marks = exporter.Watermarks()
    for _ in range(3):
        marks.sample()

    first = marks.drain()
    second = marks.drain()

    assert first["current"] == {"conntrack_entries": 120}
    assert first["max"] == {"conntrack_entries": 900}
    assert first["min"] == {"conntrack_entries": 40}
    assert second["max"] == second["min"] == {"conntrack_entries": 130}


def test_network_points_export_counters_as_sums_and_skip_unread_columns() -> None:
    snapshot = {
        "conntrack": {"max": 1000, "totals": {"insert_failed": 3, "drop": 1}},
        "gauges": {
            "current": {"conntrack_entries": 10, "tcp_time_wait": 5},
            "max": {"conntrack_entries": 90, "tcp_time_wait": 8},
            "min": {"conntrack_entries": 2, "tcp_time_wait": 1},
        },
        "interfaces": {"flannel.1": {"errin": 0, "errout": 0, "dropin": 0, "dropout": 6}},
    }

    points = exporter.metric_points({"network": snapshot}, cycle_duration_seconds=1.0)

    by_key = {(p.name, tuple(sorted(p.attributes.items()))): p for p in points}
    failed = by_key["node_stats.linux.conntrack.errors", (("kind", "insert_failed"),)]
    assert (failed.value, failed.kind) == (3, "sum")
    assert ("node_stats.linux.conntrack.errors", (("kind", "early_drop"),)) not in by_key
    assert by_key["node_stats.linux.conntrack.entries.max", ()].value == 90
    assert by_key["node_stats.linux.conntrack.entries.min", ()].value == 2
    assert by_key["node_stats.linux.tcp.sockets.max", (("state", "time_wait"),)].value == 8
    dropout = (("direction", "out"), ("interface", "flannel.1"), ("kind", "drop"))
    assert by_key["node_stats.linux.network.errors", dropout].value == 6


def test_network_gauges_leave_out_what_cannot_be_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(exporter.server, "ROOTFS", str(tmp_path))
    assert exporter.server.network_gauges() == {}
    (tmp_path / "proc/net").mkdir(parents=True)
    (tmp_path / "proc/net/sockstat").write_text("TCP: inuse 4 orphan 1 tw 7 alloc 9 mem 2\n")
    assert exporter.server.network_gauges() == {
        "tcp_inuse": 4,
        "tcp_time_wait": 7,
        "tcp_orphan": 1,
    }


def test_cycle_line_reports_resident_memory(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A slow climb (COI-1672) has to be readable from the exporter's own log."""
    monkeypatch.setattr(exporter.server, "_rss_mb", lambda: 42)

    exporter._report(exporter.CycleResult(0, 0, 0, 0, 0, False, 0.0, 200, 200, ()), dry_run=False)

    assert json.loads(capsys.readouterr().err)["rss_mb"] == 42


def test_collect_sources_can_skip_the_conditions_read(monkeypatch: pytest.MonkeyPatch) -> None:
    async def empty_async(*args: Any, **kwargs: Any) -> dict[str, Any]:
        return {"errors": []}

    def boom(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise AssertionError("the conditions read ran")

    monkeypatch.setattr(exporter.server, "get_node_pressure_stalls", lambda limit: {"errors": []})
    monkeypatch.setattr(exporter.server, "get_k3s_resource_usage", empty_async)
    monkeypatch.setattr(exporter.server, "get_k3s_pods", lambda limit: {"pods": []})
    monkeypatch.setattr(exporter.server, "get_conntrack", lambda: {"totals": {}})
    monkeypatch.setattr(exporter.server, "get_network_info", lambda: {"per_interface": {}})
    monkeypatch.setattr(exporter.server, "network_gauges", dict)
    monkeypatch.setattr(exporter.server, "get_k3s_node_health", empty_async)
    monkeypatch.setattr(exporter.server, "get_k3s_scheduled_work", empty_async)
    monkeypatch.setattr(exporter.server, "get_configured_freshness", lambda: {"errors": []})
    monkeypatch.setattr(exporter.server, "get_k3s_configured_conditions", boom)
    monkeypatch.setattr(exporter.server, "get_filesystem_pressure", lambda: {"root": {}})

    snapshots = asyncio.run(
        exporter.collect_sources(10, include_volume=False, include_conditions=False)
    )

    assert "conditions" not in snapshots


def test_conditions_interval_defaults_to_the_export_interval(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("NODE_STATS_EXPORT_CONDITIONS_INTERVAL_SECONDS", raising=False)
    monkeypatch.setenv("NODE_STATS_EXPORT_INTERVAL_SECONDS", "60")
    assert exporter.load_config(require_endpoint=False).conditions_interval_seconds == 60

    monkeypatch.setenv("NODE_STATS_EXPORT_CONDITIONS_INTERVAL_SECONDS", "300")
    assert exporter.load_config(require_endpoint=False).conditions_interval_seconds == 300

    monkeypatch.setenv("NODE_STATS_EXPORT_CONDITIONS_INTERVAL_SECONDS", "15")
    assert exporter.load_config(require_endpoint=False).conditions_interval_seconds == 60


def test_the_exporter_reads_conditions_on_their_own_cadence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[bool] = []

    async def fake_cycle(
        config: exporter.ExportConfig, *, include_conditions: bool, **_: Any
    ) -> exporter.CycleResult:
        seen.append(include_conditions)
        return exporter.CycleResult(0, 0, 0, 0, 0, False, 0.0, None, None, ())

    async def no_sleep(_seconds: float) -> None:
        if len(seen) == 7:
            raise asyncio.CancelledError

    monkeypatch.setattr(exporter, "run_cycle", fake_cycle)
    monkeypatch.setattr(exporter, "_report", lambda *a, **k: None)
    monkeypatch.setattr(exporter.asyncio, "sleep", no_sleep)
    monkeypatch.setattr(exporter.time, "monotonic", lambda: len(seen) * 60.0)
    config = exporter.ExportConfig(
        "http://c:4318", 60, 900, 50, 2_048, 65_536, 2_000, 5.0, conditions_interval_seconds=180
    )

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(exporter.run_exporter(config, once=False, dry_run=True))

    assert seen == [True, False, False, True, False, False, True]
