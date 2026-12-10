from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Sequence

from .config import IdaAgentConfig, load_settings
from .server import create_server


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Standalone MCP gateway for IDA Pro.")
    parser.add_argument(
        "--transport",
        choices=("stdio", "streamable-http"),
        default=None,
        help="MCP transport to expose.",
    )
    parser.add_argument("--server", action="store_true", help="Run in server mode over Streamable HTTP.")
    parser.add_argument("--config", default=None, help="TOML configuration file (server default: ida-pro-agent.toml).")
    parser.add_argument("--host", default=None, help="HTTP bind host (server: 0.0.0.0; otherwise: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=None, help="HTTP bind port (default: 8765).")
    parser.add_argument("--ida-install-dir", default=None, help="IDA installation directory.")
    parser.add_argument("--autorun-script", default=None, help="autorun.py path. Defaults to the packaged ida_pro_agent/autorun.py.")
    parser.add_argument("--default-ida-host", default="127.0.0.1", help="Default host used for launched IDA MCP servers.")
    parser.add_argument("--default-ida-port", type=int, default=13337, help="Default starting port for launched IDA MCP servers.")
    parser.add_argument("--default-ida-port-span", type=int, default=100, help="Port span to scan after the starting port.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.server and args.transport == "stdio":
        parser.error("--server requires streamable-http transport.")
    transport = args.transport or ("streamable-http" if args.server else "stdio")
    if not 1 <= args.default_ida_port <= args.default_ida_port + args.default_ida_port_span <= 65535:
        parser.error("The IDA port range must be between 1 and 65535.")
    try:
        settings, config_dir = load_settings(args.config, server_mode=args.server)
        server_settings = settings.get("server", {})
        ida_settings = settings.get("ida", {})
        if not isinstance(server_settings, dict) or not isinstance(ida_settings, dict):
            raise ValueError("server and ida must be TOML tables.")
        host = args.host or server_settings.get("host", "0.0.0.0" if args.server else "127.0.0.1")
        if not isinstance(host, str) or not host.strip():
            raise ValueError("The HTTP host must be a non-empty string.")
        port = args.port if args.port is not None else server_settings.get("port", 8765)
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            raise ValueError("The HTTP port must be between 1 and 65535.")
        token = os.getenv("IDA_PRO_AGENT_TOKEN", server_settings.get("token", "")) if transport == "streamable-http" else None
        if token is not None and not isinstance(token, str):
            raise ValueError("server.token must be a string.")
        token = token.strip() if token else None
        storage = server_settings.get("idb_dir")
        if storage:
            storage = Path(storage).expanduser()
            if not storage.is_absolute():
                storage = config_dir / storage
        config = IdaAgentConfig.from_inputs(
            ida_install_dir=args.ida_install_dir or ida_settings.get("install_dir"),
            autorun_script=args.autorun_script,
            default_host=args.default_ida_host,
            default_port=args.default_ida_port,
            default_port_span=args.default_ida_port_span,
            server_mode=args.server,
            idb_dir=storage,
            headless=server_settings.get("headless") if args.server else False,
        )
        server = create_server(
            config,
            transport_host=host,
            transport_port=port,
            auth_token=token,
        )
    except (OSError, ValueError, TypeError) as exc:
        parser.error(str(exc))
    if transport == "streamable-http":
        url_host = f"[{host}]" if ":" in host else host
        print(f"Listening on http://{url_host}:{port}/mcp", file=sys.stderr)
    try:
        server.run(transport)
    finally:
        server._ida_gateway.create_jobs.close()
    return 0
