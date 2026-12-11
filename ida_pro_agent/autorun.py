"""IDA bootstrap script used by ida_pro_agent.

Launch with:
    ida.exe -S"path\\to\\autorun.py" path\\to\\database.i64

Environment variables:
    IDA_PRO_AGENT_HOST
    IDA_PRO_AGENT_PORT
    IDA_PRO_AGENT_PORT_SPAN
    IDA_PRO_AGENT_MANIFEST_PATH
    IDA_PRO_AGENT_HEADLESS
"""

from __future__ import annotations

import atexit
import json
import os
import sys
import time
from pathlib import Path

import ida_kernwin
import ida_loader
import ida_nalt


if os.name == "nt":
    PLUGIN_DIRS = [Path(os.getenv("APPDATA", "")) / "Hex-Rays" / "IDA Pro" / "plugins"]
else:
    idausr = Path(os.getenv("IDAUSR", Path.home() / ".idapro"))
    PLUGIN_DIRS = [idausr / "plugins"]
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 13337
DEFAULT_PORT_SPAN = 100
_MANIFEST_PATH: Path | None = None

for plugin_dir in PLUGIN_DIRS:
    if str(plugin_dir) not in sys.path:
        sys.path.append(str(plugin_dir))


def unload_package(package_name: str) -> None:
    """Remove a package and all of its children from sys.modules."""

    to_remove = [
        module_name
        for module_name in sys.modules
        if module_name == package_name or module_name.startswith(package_name + ".")
    ]
    for module_name in to_remove:
        del sys.modules[module_name]


def getenv_int(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw, 10)
    except ValueError:
        print(f"[ida_pro_agent] Invalid integer for {name!s}: {raw!r}")
        return default


def derive_manifest_path() -> Path:
    raw = os.getenv("IDA_PRO_AGENT_MANIFEST_PATH", "").strip()
    if raw:
        return Path(raw)

    try:
        idb_path = Path(ida_loader.get_path(ida_loader.PATH_TYPE_IDB))
    except Exception:
        idb_path = None

    if idb_path:
        return idb_path.with_name(idb_path.name + ".mcp.json")
    return Path.cwd() / "ida-session.mcp.json"


def cleanup_manifest() -> None:
    if _MANIFEST_PATH is None or not _MANIFEST_PATH.exists():
        return

    try:
        payload = json.loads(_MANIFEST_PATH.read_text(encoding="utf-8"))
    except Exception:
        return

    if payload.get("pid") != os.getpid():
        return

    try:
        _MANIFEST_PATH.unlink()
    except OSError:
        pass


def write_manifest(host: str, port: int, manifest_path: Path) -> None:
    try:
        idb_path = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
    except Exception:
        idb_path = None

    try:
        input_path = ida_nalt.get_input_file_path()
    except Exception:
        input_path = None

    try:
        module = ida_nalt.get_root_filename()
    except Exception:
        module = None

    payload = {
        "schema_version": 1,
        "pid": os.getpid(),
        "host": host,
        "port": port,
        "streamable_http_url": f"http://{host}:{port}/mcp",
        "sse_url": f"http://{host}:{port}/sse",
        "config_url": f"http://{host}:{port}/config.html",
        "idb_path": idb_path,
        "input_path": input_path,
        "module": module,
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }

    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    print(f"[ida_pro_agent] Session manifest: {manifest_path}")


def load_ida_mcp():
    unload_package("ida_mcp")
    from ida_mcp import MCP_SERVER, IdaMcpHttpRequestHandler, init_caches

    return MCP_SERVER, IdaMcpHttpRequestHandler, init_caches


def start_mcp_server() -> None:
    global _MANIFEST_PATH

    host = os.getenv("IDA_PRO_AGENT_HOST", DEFAULT_HOST).strip() or DEFAULT_HOST
    start_port = getenv_int("IDA_PRO_AGENT_PORT", DEFAULT_PORT)
    port_span = max(0, getenv_int("IDA_PRO_AGENT_PORT_SPAN", DEFAULT_PORT_SPAN))
    manifest_path = derive_manifest_path()

    server, request_handler, init_caches = load_ida_mcp()

    try:
        init_caches()
    except Exception as exc:
        print(f"[ida_pro_agent] Cache warmup failed: {exc}")

    last_error: OSError | None = None
    final_port: int | None = None
    for port in range(start_port, start_port + port_span + 1):
        try:
            server.serve(host, port, request_handler=request_handler)
            final_port = port
            break
        except OSError as exc:
            last_error = exc
            if exc.errno in (48, 98, 10048):
                continue
            raise

    if final_port is None:
        if last_error is not None:
            print(
                "[ida_pro_agent] Failed to start MCP server:",
                f"{last_error}",
            )
        else:
            print("[ida_pro_agent] Failed to start MCP server")
        return

    _MANIFEST_PATH = manifest_path
    write_manifest(host, final_port, manifest_path)


class ReadyHooks(ida_kernwin.UI_Hooks):
    def ready_to_run(self):
        try:
            ida_kernwin.cvar.batch = 0
            start_mcp_server()
        finally:
            self.unhook()


atexit.register(cleanup_manifest)

if os.getenv("IDA_PRO_AGENT_HEADLESS") == "1":
    import ida_auto

    if not hasattr(ida_kernwin, "serve"):
        raise RuntimeError("Headless sessions require ida_kernwin.serve (IDA 9.4+). Set server.headless = false to use the GUI.")
    ida_auto.auto_wait()
    start_mcp_server()
    if _MANIFEST_PATH is not None:
        ida_kernwin.serve()
else:
    _hooks = ReadyHooks()
    _hooks.hook()
