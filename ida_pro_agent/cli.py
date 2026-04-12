from __future__ import annotations

import argparse
from typing import Sequence

from .config import IdaAgentConfig
from .server import create_server


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Standalone MCP gateway for IDA Pro.")
    parser.add_argument(
        "--transport",
        choices=("stdio", "streamable-http"),
        default="stdio",
        help="MCP transport to expose.",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host for streamable-http transport.")
    parser.add_argument("--port", type=int, default=8765, help="Bind port for streamable-http transport.")
    parser.add_argument("--workspace-root", default=None, help="Workspace root used to scan session manifests.")
    parser.add_argument("--ida-install-dir", default=None, help="IDA installation directory.")
    parser.add_argument("--autorun-script", default=None, help="autorun.py path. Defaults to the packaged ida_pro_agent/autorun.py.")
    parser.add_argument("--default-ida-host", default="127.0.0.1", help="Default host used for launched IDA MCP servers.")
    parser.add_argument("--default-ida-port", type=int, default=13337, help="Default starting port for launched IDA MCP servers.")
    parser.add_argument("--default-ida-port-span", type=int, default=100, help="Port span to scan after the starting port.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    config = IdaAgentConfig.from_inputs(
        workspace_root=args.workspace_root,
        ida_install_dir=args.ida_install_dir,
        autorun_script=args.autorun_script,
        default_host=args.default_ida_host,
        default_port=args.default_ida_port,
        default_port_span=args.default_ida_port_span,
    )
    server = create_server(
        config,
        transport_host=args.host,
        transport_port=args.port,
    )
    print(f"Starting IDA Pro MCP gateway with {args.transport} transport...")
    print(f"Listening on {args.host}:{args.port}...")
    server.run(args.transport)
    return 0
