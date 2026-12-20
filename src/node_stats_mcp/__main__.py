"""Entrypoint so `python -m node_stats_mcp` and the console script both run the server."""

from node_stats_mcp.crash import init_crash_reporting


def main() -> None:
    # Before the import that builds the server: Sentry's MCP integration wraps only
    # the handlers registered after it starts, so a late start traces no tool.
    init_crash_reporting("mcp_server")
    from node_stats_mcp.server import main as serve

    serve()


if __name__ == "__main__":
    main()
