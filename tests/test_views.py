"""MCP Apps views: what a host sees over the wire, through a real client session.

The tests drive tools/list, resources/list, resources/read and tools/call the way
a host does, so they assert the protocol surface and not the Python attributes.
The served page is also parsed as HTML. No test runs the View's script, so what it
draws and how it talks to the host are unguarded (docs/mcp-apps-views.md).
"""

from __future__ import annotations

import asyncio
import importlib
import inspect
import json
import re
from collections import namedtuple
from collections.abc import Awaitable, Callable
from html.parser import HTMLParser
from types import ModuleType
from typing import Any

import pytest
from mcp import ClientSession
from mcp.shared.memory import create_connected_server_and_client_session
from mcp.types import TextContent, TextResourceContents
from pydantic import AnyUrl

MIME = "text/html;profile=mcp-app"


def _load(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    monkeypatch.setenv("NODE_STATS_DISK_WARN_PERCENT", "70")
    monkeypatch.setenv("NODE_STATS_DISK_CRITICAL_PERCENT", "90")
    import node_stats_mcp.server as server

    return importlib.reload(server)


def _with_client[T](server: ModuleType, body: Callable[[ClientSession], Awaitable[T]]) -> T:
    async def run() -> T:
        async with create_connected_server_and_client_session(server.mcp._mcp_server) as client:
            return await body(client)

    return asyncio.run(run())


def _ui_uri(tool: Any) -> str | None:
    return ((tool.meta or {}).get("ui") or {}).get("resourceUri")


def _declared(server: ModuleType) -> dict[str, str]:
    async def body(client: ClientSession) -> dict[str, str | None]:
        return {t.name: _ui_uri(t) for t in (await client.list_tools()).tools}

    return {name: uri for name, uri in _with_client(server, body).items() if uri}


def _pages(server: ModuleType) -> dict[str, str]:
    """View kind -> the page a host receives for it from resources/read."""
    uris = sorted(_declared(server).values())

    async def body(client: ClientSession) -> dict[str, str]:
        out = {}
        for uri in uris:
            (content,) = (await client.read_resource(AnyUrl(uri))).contents
            assert isinstance(content, TextResourceContents)
            out[uri.rsplit("/", 1)[1]] = content.text
        return out

    return _with_client(server, body)


class _Page(HTMLParser):
    """Every element with its attributes and own text. Script bodies stay raw text."""

    VOID = frozenset({"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta"})

    def __init__(self, html: str) -> None:
        super().__init__()
        self.elements: list[tuple[str, dict[str, str | None], list[str]]] = []
        self._open: list[tuple[str, list[str]]] = []
        self.feed(html)
        self.close()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        text: list[str] = []
        self.elements.append((tag, dict(attrs), text))
        if tag not in self.VOID:
            self._open.append((tag, text))

    def handle_endtag(self, tag: str) -> None:
        if self._open and self._open[-1][0] == tag:
            self._open.pop()

    def handle_data(self, data: str) -> None:
        if self._open:
            self._open[-1][1].append(data)

    def tags(self, name: str) -> list[tuple[dict[str, str | None], str]]:
        return [(attrs, "".join(text)) for tag, attrs, text in self.elements if tag == name]


def _baked_config(script: str) -> dict[str, Any]:
    match = re.search(r"^const CONFIG = (.*);$", script, re.MULTILINE)
    assert match, "the script declares no CONFIG"
    config: dict[str, Any] = json.loads(match.group(1))
    return config


def test_every_view_tool_declares_its_view_and_no_other_tool_does(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from node_stats_mcp import views

    server = _load(monkeypatch)

    declared = _declared(server)

    # tools/list is what a host sees. A tool missing here is text-only, which is
    # the right state for every tool the table does not name.
    assert declared == views.TOOL_VIEWS
    assert declared["get_disk_info"] == "ui://node-stats/disk"
    assert declared["get_memory_info"] == "ui://node-stats/memory"
    assert len(set(declared.values())) == len(declared)


def test_every_declared_view_is_a_listed_resource_that_reads_as_mcp_app_html(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server = _load(monkeypatch)

    expected = set(_declared(server).values())

    async def body(client: ClientSession) -> tuple[set[str], dict[str, list[Any]], dict[str, str]]:
        uris = {u for t in (await client.list_tools()).tools if (u := _ui_uri(t))}
        listed = {str(r.uri): r for r in (await client.list_resources()).resources}
        reads = {u: (await client.read_resource(AnyUrl(u))).contents for u in uris}
        return uris, reads, {u: listed[u].mimeType or "" for u in uris}

    uris, reads, listed_mime = _with_client(server, body)

    assert uris == expected
    assert len(uris) >= 10
    for uri in uris:
        assert listed_mime[uri] == MIME
        (content,) = reads[uri]
        assert isinstance(content, TextResourceContents)
        assert content.mimeType == MIME
        assert content.text.lower().startswith("<!doctype html>")
        assert "__NODE_STATS_VIEW_CONFIG__" not in content.text


def test_view_carries_the_servers_own_thresholds_not_a_copy_of_them(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server = _load(monkeypatch)

    ((_, script),) = _Page(_pages(server)["disk"]).tags("script")
    config = _baked_config(script)

    assert config["kind"] == "disk"
    assert config["warnPercent"] == 70.0
    assert config["criticalPercent"] == 90.0


def test_each_view_names_its_own_kind_and_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    """One shell serves every view, so the baked-in config is all that tells them apart."""
    server = _load(monkeypatch)
    declared = _declared(server)
    pages = _pages(server)

    for tool, uri in declared.items():
        kind = uri.rsplit("/", 1)[1]
        ((_, script),) = _Page(pages[kind]).tags("script")
        config = _baked_config(script)
        assert (config["kind"], config["tool"]) == (kind, tool)


def test_every_declared_view_has_a_renderer_and_no_renderer_is_orphaned(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from node_stats_mcp import views

    server = _load(monkeypatch)

    ((_, script),) = _Page(_pages(server)["disk"]).tags("script")
    table = re.search(r"^const VIEWS = \{$(.*?)^\};$", script, re.MULTILINE | re.DOTALL)
    assert table, "the script declares no VIEWS table"
    entries = re.findall(r'^\s*"?([\w-]+)"?: \[', table.group(1), re.MULTILINE)

    assert sorted(entries) == sorted(views.TOOL_KINDS.values())


def test_view_opens_waiting_with_nothing_drawn(monkeypatch: pytest.MonkeyPatch) -> None:
    """What a host shows before the tool result arrives."""
    server = _load(monkeypatch)

    for kind, html in _pages(server).items():
        page = _Page(html)
        ((status, status_text),) = [p for p in page.tags("p") if p[0].get("id") == "status"]
        assert status.get("role") == "status", kind
        assert "hidden" not in status, kind
        assert status_text == "Waiting for the tool result.", kind
        ((view, drawn),) = page.tags("main")
        assert view.get("id") == "view" and "hidden" in view, kind
        assert drawn == "", kind


def test_view_asks_the_network_for_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    """The spec's default CSP is connect-src 'none' and no external scripts or styles."""
    server = _load(monkeypatch)

    for html in _pages(server).values():
        assert "http://" not in html
        assert "https://" not in html
        assert "@import" not in html
        assert "url(" not in "".join(css for _, css in _Page(html).tags("style"))
        for tag, attrs, _ in _Page(html).elements:
            assert tag != "link"
            assert not {"src", "srcset", "href", "action", "data"} & set(attrs), (tag, attrs)


def test_a_baked_value_cannot_break_out_of_the_script_block() -> None:
    from node_stats_mcp import views

    hostile = "</script><img src=x>"

    page = _Page(
        views.render(views.DISK_URI, warn_percent=hostile, critical_percent=90.0)  # type: ignore[arg-type]
    )

    assert page.tags("img") == []
    ((_, script),) = page.tags("script")
    assert _baked_config(script)["warnPercent"] == hostile


def test_text_result_is_unchanged_and_is_what_the_view_reads(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server = _load(monkeypatch)
    Virtual = namedtuple("Virtual", "total available percent used free")
    Swap = namedtuple("Swap", "total used free percent sin sout")
    monkeypatch.setattr(server.psutil, "virtual_memory", lambda: Virtual(100, 40, 60.0, 60, 10))
    monkeypatch.setattr(server.psutil, "swap_memory", lambda: Swap(50, 5, 45, 10.0, 0, 0))

    async def body(client: ClientSession) -> Any:
        return await client.call_tool("get_memory_info", {})

    result = _with_client(server, body)

    (block,) = result.content
    assert isinstance(block, TextContent)
    assert json.loads(block.text) == server.get_memory_info()
    assert result.structuredContent == server.get_memory_info()
    assert not result.isError


def test_every_view_tool_keeps_its_text_result_and_structured_content(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Declaring a view must not change what a host without MCP Apps receives."""
    server = _load(monkeypatch)
    # No cluster here, so the k3s tools run their no-API path: empty lists plus errors.
    monkeypatch.setattr(server, "_k8s_list", lambda path: ([], []))
    tools = sorted(_declared(server))

    async def body(client: ClientSession) -> dict[str, tuple[Any, Any]]:
        out = {}
        for name in tools:
            direct = getattr(server, name)()
            if inspect.isawaitable(direct):
                direct = await direct
            out[name] = (await client.call_tool(name, {}), direct)
        return out

    results = _with_client(server, body)

    assert len(results) >= 10
    for name, (result, direct) in results.items():
        assert not result.isError, name
        (block,) = result.content
        assert isinstance(block, TextContent)
        text_payload = json.loads(block.text)
        assert isinstance(text_payload, dict), name
        assert result.structuredContent == text_payload, name
        # Same keys as a direct call. The values drift between calls.
        assert set(text_payload) == set(direct), name
