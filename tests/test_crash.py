"""Sentry receives crashes only (teable:coilyco/deploy#8347)."""

from __future__ import annotations

import json
import logging
from typing import Any

import pytest
import sentry_sdk
from mcp.server.fastmcp import FastMCP
from sentry_sdk.transport import Transport
from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from node_stats_mcp import crash

DSN = "https://public@example.invalid/1"


class _Capture(Transport):
    def __init__(self) -> None:
        super().__init__()
        self.events: list[Any] = []
        self.transactions: list[Any] = []

    def capture_envelope(self, envelope: Any) -> None:
        event = envelope.get_event()
        if event is not None:
            self.events.append(event)
        transaction = envelope.get_transaction_event()
        if transaction is not None:
            self.transactions.append(transaction)


def _reset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(crash, "_initialized", False)
    monkeypatch.setattr(crash, "_active", False)


@pytest.fixture
def captured(monkeypatch: pytest.MonkeyPatch) -> Any:
    transport = _Capture()
    real_init = sentry_sdk.init
    monkeypatch.setattr(
        crash.sentry_sdk, "init", lambda **kwargs: real_init(transport=transport, **kwargs)
    )
    _reset(monkeypatch)
    monkeypatch.setenv("SENTRY_DSN", DSN)
    monkeypatch.setenv("NODE_STATS_K3S_NODE_NAME", "node-b")
    yield transport
    real_init()


def _app() -> Starlette:
    async def crashed(_request: Request) -> PlainTextResponse:
        raise RuntimeError("route crashed")

    async def handled(_request: Request) -> PlainTextResponse:
        logging.getLogger("node_stats_mcp.test").error("psutil read failed, returning partial")
        return PlainTextResponse("ok")

    async def refused(_request: Request) -> PlainTextResponse:
        raise HTTPException(status_code=503, detail="deliberate")

    return Starlette(
        routes=[Route("/crash", crashed), Route("/handled", handled), Route("/refused", refused)]
    )


def _values(transport: _Capture) -> list[str]:
    return [event["exception"]["values"][-1]["value"] for event in transport.events]


def test_no_dsn_leaves_sentry_off(monkeypatch: pytest.MonkeyPatch) -> None:
    _reset(monkeypatch)
    monkeypatch.delenv("SENTRY_DSN", raising=False)
    assert crash.init_crash_reporting("mcp_server") is False


def test_an_uncaught_route_exception_reaches_sentry_tagged_by_node(captured: Any) -> None:
    assert crash.init_crash_reporting("mcp_server") is True
    client = TestClient(_app(), raise_server_exceptions=False)
    assert client.get("/crash").status_code == 500
    sentry_sdk.flush()
    assert _values(captured) == ["route crashed"]
    assert captured.events[0]["tags"]["node"] == "node-b"
    assert captured.events[0]["tags"]["component"] == "mcp_server"


def test_handled_errors_stay_out_of_sentry(captured: Any) -> None:
    crash.init_crash_reporting("mcp_server")
    client = TestClient(_app(), raise_server_exceptions=False)
    assert client.get("/handled").status_code == 200
    assert client.get("/refused").status_code == 503
    sentry_sdk.flush()
    assert captured.events == []


def test_the_mcp_integration_annotates_with_pii_off(captured: Any) -> None:
    crash.init_crash_reporting("mcp_server")
    client = sentry_sdk.get_client()
    assert client.get_integration("mcp") is not None
    # The MCP integration records tool arguments and results only with PII on.
    assert client.options["send_default_pii"] is False


def test_every_crash_is_sent_with_no_per_minute_cap(captured: Any) -> None:
    crash.init_crash_reporting("mcp_server")
    client = TestClient(_app(), raise_server_exceptions=False)
    for _ in range(60):
        client.get("/crash")
    sentry_sdk.flush()
    assert len(captured.events) == 60


def test_a_traced_mcp_request_carries_no_arguments_argv_or_logs(
    captured: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(crash.TRACES_SAMPLE_RATE_ENV, "1.0")
    monkeypatch.setattr("sys.argv", ["node-stats-mcp", "--secret-argv-marker"])
    crash.init_crash_reporting("mcp_server")
    server = FastMCP("traced", stateless_http=True, json_response=True)

    @server.tool()
    def stat_path(path: str) -> str:
        logging.getLogger("node_stats_mcp.test").warning("log-line-marker")
        return "ok"

    call = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "stat_path", "arguments": {"path": "/var/log/path-marker"}},
    }
    headers = {"Accept": "application/json, text/event-stream"}
    with TestClient(server.streamable_http_app(), base_url="http://127.0.0.1:8000") as client:
        assert client.post("/mcp", json=call, headers=headers).status_code == 200
    sentry_sdk.flush()

    (trace,) = captured.transactions
    assert trace["tags"]["node"] == "node-b"
    spans = [span for span in trace["spans"] if span["op"] == "mcp.server"]
    assert spans[0]["data"]["mcp.tool.name"] == "stat_path"
    sent = json.dumps(trace, default=str)
    for marker in ("path-marker", "argv-marker", "log-line-marker"):
        assert marker not in sent


def test_a_trace_keeps_only_mcp_spans() -> None:
    event: Any = {
        "spans": [
            {"op": "http.client", "description": "GET https://k3s/api/v1/namespaces/x/pods"},
            {"op": "mcp.server", "data": {"mcp.request.argument.pod": "p", "mcp.tool.name": "t"}},
        ],
        "request": {"method": "POST", "url": "http://n/mcp", "data": {"a": 1}, "headers": {}},
    }

    stripped: Any = crash._strip_trace(event, {})

    assert stripped["spans"] == [{"op": "mcp.server", "data": {"mcp.tool.name": "t"}}]
    assert stripped["request"] == {"method": "POST", "url": "http://n/mcp"}


@pytest.mark.parametrize(("raw", "rate"), [("", 0.1), ("0", 0.0), ("2", 0.1), ("x", 0.1)])
def test_the_trace_rate_stays_between_zero_and_one(
    raw: str, rate: float, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(crash.TRACES_SAMPLE_RATE_ENV, raw)
    assert crash.traces_sample_rate() == rate


def test_init_failure_logs_the_class_and_never_the_dsn(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def refuse(**_kwargs: Any) -> None:
        raise ValueError("https://secret-key@o0.ingest.example/1")

    _reset(monkeypatch)
    monkeypatch.setattr(crash.sentry_sdk, "init", refuse)
    monkeypatch.setenv("SENTRY_DSN", "https://secret-key@o0.ingest.example/1")
    with caplog.at_level(logging.WARNING, logger="node_stats_mcp.crash"):
        assert crash.init_crash_reporting("mcp_server") is False
    assert "ValueError" in caplog.text
    assert "secret-key" not in caplog.text


def test_a_crash_keeps_locals_and_scrubs_process_data(captured: Any) -> None:
    secret = "-".join(["HOST", "SECRET"])

    async def crashed(request: Request) -> PlainTextResponse:
        sample = await request.json()
        tool_name = sample["tool"]  # noqa: F841
        cmdline = sample["cmdline"]  # noqa: F841
        logging.getLogger("node_stats_mcp.test").warning("reading processes")
        raise RuntimeError("route crashed")

    assert crash.init_crash_reporting("mcp_server") is True
    app = Starlette(routes=[Route("/crash", crashed, methods=["POST"])])
    client = TestClient(app, raise_server_exceptions=False)
    body = {"tool": "get_top_processes", "cmdline": ["worker", "--token=" + secret]}
    assert client.post("/crash", json=body).status_code == 500
    sentry_sdk.flush()
    (event,) = captured.events
    assert event["exception"]["values"][-1]["value"] == "route crashed"
    frame_vars = event["exception"]["values"][-1]["stacktrace"]["frames"][-1]["vars"]
    # Locals are what make the trace useful, so a harmless one stays readable.
    assert "get_top_processes" in frame_vars["tool_name"]
    assert secret not in repr(captured.events)
    crumbs = [crumb.get("message") for crumb in event["breadcrumbs"]["values"]]
    assert "reading processes" in crumbs
    assert event["request"]["method"] == "POST"
    assert event["request"]["url"].endswith("/crash")
