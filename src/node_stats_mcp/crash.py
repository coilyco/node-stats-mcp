"""Sentry reporting: fully annotated crashes, plus request traces.

Handled errors stay out of Sentry (teable:coilyco/deploy#8347). Every integration
stays on to annotate a crash, and the scrubber takes the keys that hold process
and host data. A trace is cut down further, to timing (COI-2912).
"""

from __future__ import annotations

import logging
import os
import socket
from typing import TYPE_CHECKING, Any

import sentry_sdk
from sentry_sdk.integrations.logging import LoggingIntegration
from sentry_sdk.integrations.starlette import StarletteIntegration
from sentry_sdk.scrubber import DEFAULT_DENYLIST, EventScrubber

if TYPE_CHECKING:
    from sentry_sdk.types import Event

_log = logging.getLogger(__name__)

TRACES_SAMPLE_RATE_ENV = "NODE_STATS_SENTRY_TRACES_SAMPLE_RATE"
DEFAULT_TRACES_SAMPLE_RATE = 0.1

# The MCP integration records arguments, host paths and pod names included,
# whether or not PII is on. So its attributes are kept by name, never by exclusion.
_MCP_ATTRIBUTES = frozenset(
    {"mcp.tool.name", "mcp.method.name", "mcp.transport", "mcp.tool.result.is_error"}
)

# Frame locals and request bodies stay on to annotate a crash. These keys hold
# process command lines and environments, which can carry secrets.
USER_DATA_KEYS = [
    "cmdline",
    "argv",
    "args",
    "environ",
    "env",
    "command",
    "body",
    "payload",
]
_initialized = False
_active = False


def node_name() -> str:
    """The node this process reads, since the same image runs on two nodes."""
    return os.environ.get("NODE_STATS_K3S_NODE_NAME", "").strip() or socket.gethostname()


def traces_sample_rate() -> float:
    """The share of requests traced. A value outside 0 to 1 falls back to the default."""
    raw = os.environ.get(TRACES_SAMPLE_RATE_ENV, "").strip()
    try:
        rate = float(raw) if raw else DEFAULT_TRACES_SAMPLE_RATE
    except ValueError:
        rate = -1.0
    if not 0.0 <= rate <= 1.0:
        _log.warning("%s is not a number from 0 to 1; using the default", TRACES_SAMPLE_RATE_ENV)
        return DEFAULT_TRACES_SAMPLE_RATE
    return rate


def _public(attributes: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in attributes.items() if not k.startswith("mcp.") or k in _MCP_ATTRIBUTES}


def _strip_trace_context(event: dict[str, Any]) -> None:
    """The span in progress also rides on the event, where no scrubber looks."""
    trace = (event.get("contexts") or {}).get("trace")
    if isinstance(trace, dict) and isinstance(trace.get("data"), dict):
        trace["data"] = _public(trace["data"])


def _before_send(event: Event, _hint: dict[str, Any]) -> Event | None:
    values = (event.get("exception") or {}).get("values") or []
    # A tool that raises answers with an error result, so it is handled, not a crash.
    if any((value.get("mechanism") or {}).get("type") == "mcp" for value in values):
        return None
    _strip_trace_context(event)  # type: ignore[arg-type]
    return event


def _strip_trace(event: Event, _hint: dict[str, Any]) -> Event:
    """Drop what a transaction carries beyond timing: argv, log lines, bodies, paths.

    Only MCP spans are kept, since an HTTP client span names a Kubernetes API path.
    """
    data: dict[str, Any] = dict(event)
    for key in ("breadcrumbs", "extra"):
        data.pop(key, None)
    request = data.get("request")
    if isinstance(request, dict):
        data["request"] = {key: request[key] for key in ("method", "url") if key in request}
    spans = []
    for span in data.get("spans") or []:
        if not str(span.get("op", "")).startswith("mcp."):
            continue
        kept = _public(span.get("data") or {})
        # Rebuilt, because a resource span's own description carries the asked-for URI.
        named = [kept.get("mcp.method.name"), kept.get("mcp.tool.name")]
        spans.append({**span, "description": " ".join(filter(None, named)), "data": kept})
    data["spans"] = spans
    _strip_trace_context(data)
    return data  # type: ignore[return-value]


def init_crash_reporting(component: str) -> bool:
    """Send unhandled exceptions and request traces once, when SENTRY_DSN is set."""
    global _active, _initialized
    if _initialized:
        return _active
    _initialized = True
    dsn = os.environ.get("SENTRY_DSN", "").strip()
    if not dsn:
        return False
    try:
        sentry_sdk.init(
            dsn=dsn,
            traces_sample_rate=traces_sample_rate(),
            before_send=_before_send,
            before_send_transaction=_strip_trace,
            # No sentry-trace headers on calls to the Kubernetes API or a collector.
            trace_propagation_targets=[],
            environment=os.environ.get("OTEL_DEPLOYMENT_ENVIRONMENT", "homelab"),
            send_default_pii=False,
            event_scrubber=EventScrubber(
                denylist=DEFAULT_DENYLIST + USER_DATA_KEYS, recursive=True
            ),
            integrations=[
                # Breadcrumbs only: an ERROR log is a handled error, kept in SigNoz.
                LoggingIntegration(event_level=None),
                # Only uncaught exceptions, never a 5xx response the server chose to send.
                StarletteIntegration(failed_request_status_codes=set()),
            ],
        )
        sentry_sdk.set_tag("node", node_name())
        sentry_sdk.set_tag("component", component)
    except Exception as exc:
        # The class only: a BadDsn message can carry the DSN itself.
        _log.warning("Sentry initialization failed (%s); continuing", type(exc).__name__)
        return False
    _active = True
    return True
