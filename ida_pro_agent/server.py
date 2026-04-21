from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import anyio
from mcp.server.fastmcp import Context, FastMCP

from .config import IdaAgentConfig
from .launcher import (
    create_idb,
    default_manifest_path,
    is_pid_running,
    launch_ida,
    listening_pids_by_ports,
    scan_open_ports,
    terminate_process,
)
from .manifests import IdaSessionRecord, load_manifest, same_path, session_from_mapping
from .remote import RemoteMcpClient, extract_structured_payload, serialize_model


class IdaGateway:
    def __init__(self, config: IdaAgentConfig) -> None:
        self.config = config
        self.sessions: dict[str, IdaSessionRecord] = {}
        self.remote_clients: dict[str, RemoteMcpClient] = {}
        self.active_sessions_by_client: dict[int, str] = {}

    def _record_is_live(self, record: IdaSessionRecord) -> bool:
        if not record.alive:
            return False
        if record.pid is not None and not is_pid_running(record.pid):
            record.alive = False
            return False
        return True

    def _prune_active_sessions(self) -> None:
        live_ids = {
            session_id
            for session_id, record in self.sessions.items()
            if self._record_is_live(record)
        }
        for client_key, session_id in list(self.active_sessions_by_client.items()):
            if session_id not in live_ids:
                self.active_sessions_by_client.pop(client_key, None)

    def client_key(self, ctx: Context) -> int:
        return id(ctx.request_context.session)

    def active_session_id(self, client_key: int | None) -> str | None:
        if client_key is None:
            return None
        return self.active_sessions_by_client.get(client_key)

    def _get_remote_client(self, url: str) -> RemoteMcpClient:
        client = self.remote_clients.get(url)
        if client is None:
            client = RemoteMcpClient(
                url,
                request_timeout=self.config.request_timeout,
                read_timeout=self.config.read_timeout,
            )
            self.remote_clients[url] = client
        return client

    async def _probe_remote(
        self,
        url: str,
        *,
        source: str,
        seed: dict[str, Any] | None = None,
    ) -> IdaSessionRecord:
        seed = seed or {}
        client = self._get_remote_client(url)
        result = await anyio.to_thread.run_sync(client.call_tool, "server_health", {})
        payload = extract_structured_payload(result) or {}
        payload.update(
            {
                "streamable_http_url": url,
                "pid": seed.get("pid") if seed.get("pid") is not None else payload.get("pid"),
                "host": seed.get("host") or payload.get("host"),
                "port": seed.get("port") or payload.get("port"),
                "idb_path": payload.get("idb_path") or seed.get("idb_path"),
                "input_path": payload.get("input_path") or seed.get("input_path"),
                "module": payload.get("module") or seed.get("module"),
                "sse_url": seed.get("sse_url"),
                "config_url": seed.get("config_url"),
                "started_at": seed.get("started_at"),
            }
        )
        record = session_from_mapping(
            payload,
            source=source,
            manifest_path=seed.get("manifest_path"),
        )
        record.alive = True
        self.sessions[record.session_id] = record
        return record

    async def discover_manifest_sessions(self) -> list[IdaSessionRecord]:
        records: list[IdaSessionRecord] = []
        for path in sorted(self.config.workspace_root.rglob("*.mcp.json")):
            if ".git" in path.parts:
                continue
            manifest = load_manifest(path)
            if manifest is None:
                continue
            if manifest.pid is not None and not is_pid_running(manifest.pid):
                continue
            try:
                record = await self._probe_remote(
                    manifest.streamable_http_url,
                    source="manifest",
                    seed=manifest.to_dict(),
                )
            except Exception:
                continue
            records.append(record)
        return records

    async def scan_port_sessions(
        self,
        *,
        host: str | None = None,
        port_start: int | None = None,
        port_end: int | None = None,
    ) -> list[IdaSessionRecord]:
        host = host or self.config.default_host
        first_port = port_start if port_start is not None else self.config.default_port
        last_port = port_end if port_end is not None else self.config.default_port + self.config.default_port_span
        open_ports = scan_open_ports(
            host,
            port_start=first_port,
            port_end=last_port,
            timeout_sec=self.config.scan_connect_timeout,
        )
        port_to_pid = listening_pids_by_ports(open_ports)

        records: list[IdaSessionRecord] = []
        for port in open_ports:
            url = f"http://{host}:{port}/mcp"
            try:
                record = await self._probe_remote(
                    url,
                    source="scan",
                    seed={"host": host, "port": port, "pid": port_to_pid.get(port)},
                )
            except Exception:
                continue
            records.append(record)
        return records

    async def list_sessions(
        self,
        *,
        scan_ports: bool = False,
        host: str | None = None,
        port_start: int | None = None,
        port_end: int | None = None,
    ) -> list[IdaSessionRecord]:
        discovered = {record.session_id: record for record in await self.discover_manifest_sessions()}
        if scan_ports:
            for record in await self.scan_port_sessions(
                host=host,
                port_start=port_start,
                port_end=port_end,
            ):
                discovered[record.session_id] = record
        for record in self.sessions.values():
            if self._record_is_live(record):
                discovered.setdefault(record.session_id, record)
        self.sessions = discovered
        self._prune_active_sessions()
        return sorted(
            discovered.values(),
            key=lambda item: ((item.module or "").lower(), item.port or 0, item.pid or 0),
        )

    async def resolve_session_with_refresh(
        self,
        ref: str | None,
        *,
        client_key: int | None,
        host: str | None = None,
        port_start: int | None = None,
        port_end: int | None = None,
    ) -> IdaSessionRecord:
        try:
            return self.resolve_session(ref, client_key=client_key)
        except ValueError:
            await self.list_sessions(
                scan_ports=True,
                host=host,
                port_start=port_start,
                port_end=port_end,
            )
            return self.resolve_session(ref, client_key=client_key)

    async def connect_streamable_http(
        self,
        *,
        streamable_http_url: str,
        pid: int | None = None,
        idb_path: str | None = None,
        input_path: str | None = None,
        module: str | None = None,
    ) -> IdaSessionRecord:
        parsed = urlparse(streamable_http_url)
        return await self._probe_remote(
            streamable_http_url,
            source="direct",
            seed={
                "host": parsed.hostname or self.config.default_host,
                "port": parsed.port,
                "pid": pid,
                "idb_path": idb_path,
                "input_path": input_path,
                "module": module,
            },
        )

    def resolve_session(self, ref: str | None, *, client_key: int | None) -> IdaSessionRecord:
        active_id = self.active_sessions_by_client.get(client_key) if client_key is not None else None
        if ref is None:
            if active_id and active_id in self.sessions:
                active_record = self.sessions[active_id]
                if self._record_is_live(active_record):
                    return active_record
                self.active_sessions_by_client.pop(client_key, None)
            live_records = [record for record in self.sessions.values() if self._record_is_live(record)]
            if len(live_records) == 1:
                return live_records[0]
            if not live_records:
                raise ValueError("No live IDA session is available.")
            raise ValueError("Multiple IDA sessions are available. Select one with ida_use_session.")

        matches: list[IdaSessionRecord] = []
        needle = ref.strip()
        if not needle:
            raise ValueError("Session reference cannot be empty.")

        for record in self.sessions.values():
            if not self._record_is_live(record):
                continue
            candidates = {
                record.session_id,
                record.streamable_http_url,
                record.idb_path or "",
                Path(record.idb_path).name if record.idb_path else "",
                Path(record.idb_path).stem if record.idb_path else "",
                record.module or "",
                str(record.pid or ""),
                str(record.port or ""),
            }
            if needle in candidates:
                matches.append(record)
                continue
            if record.idb_path and same_path(needle, record.idb_path):
                matches.append(record)

        if not matches:
            raise ValueError(f"Unable to find IDA session: {needle}")
        if len(matches) > 1:
            raise ValueError(f"Session reference is ambiguous: {needle}")
        return matches[0]

    def select_session(self, client_key: int, ref: str | None) -> IdaSessionRecord:
        record = self.resolve_session(ref, client_key=client_key)
        self.active_sessions_by_client[client_key] = record.session_id
        return record

    def clear_session(self, client_key: int) -> None:
        self.active_sessions_by_client.pop(client_key, None)

    async def wait_for_session(
        self,
        *,
        idb_path: str,
        timeout_sec: float,
        port_start: int,
        port_end: int,
    ) -> IdaSessionRecord:
        deadline = anyio.current_time() + timeout_sec
        manifest_path = default_manifest_path(Path(idb_path))

        while anyio.current_time() < deadline:
            manifest = load_manifest(manifest_path)
            if manifest is not None:
                try:
                    record = await self._probe_remote(
                        manifest.streamable_http_url,
                        source="manifest",
                        seed=manifest.to_dict(),
                    )
                    if same_path(record.idb_path, idb_path):
                        return record
                except Exception:
                    pass

            scanned = await self.scan_port_sessions(
                host=self.config.default_host,
                port_start=port_start,
                port_end=port_end,
            )
            for record in scanned:
                if same_path(record.idb_path, idb_path):
                    return record

            await anyio.sleep(1.0)

        raise TimeoutError(f"Timed out while waiting for IDA session for {idb_path}")

    async def proxy_call_tool(
        self,
        record: IdaSessionRecord,
        *,
        name: str,
        arguments: dict[str, Any] | None,
    ) -> dict[str, Any]:
        client = self._get_remote_client(record.streamable_http_url)
        result = await anyio.to_thread.run_sync(client.call_tool, name, arguments or {})
        return {
            "session": record.to_dict(),
            "tool_name": name,
            "is_error": bool(result.get("isError", False)),
            "structured_content": serialize_model(result.get("structuredContent")),
            "content": serialize_model(result.get("content", [])),
        }

    async def proxy_list_tools(self, record: IdaSessionRecord) -> dict[str, Any]:
        client = self._get_remote_client(record.streamable_http_url)
        result = await anyio.to_thread.run_sync(client.list_tools)
        return {
            "session": record.to_dict(),
            "tools": serialize_model(result.get("tools", [])),
        }

    async def proxy_list_resources(self, record: IdaSessionRecord) -> dict[str, Any]:
        client = self._get_remote_client(record.streamable_http_url)
        result = await anyio.to_thread.run_sync(client.list_resources)
        return {
            "session": record.to_dict(),
            "resources": serialize_model(result.get("resources", [])),
        }

    async def proxy_list_resource_templates(self, record: IdaSessionRecord) -> dict[str, Any]:
        client = self._get_remote_client(record.streamable_http_url)
        result = await anyio.to_thread.run_sync(client.list_resource_templates)
        return {
            "session": record.to_dict(),
            "resource_templates": serialize_model(result.get("resourceTemplates", [])),
        }

    async def proxy_read_resource(self, record: IdaSessionRecord, uri: str) -> dict[str, Any]:
        client = self._get_remote_client(record.streamable_http_url)
        result = await anyio.to_thread.run_sync(client.read_resource, uri)
        return {
            "session": record.to_dict(),
            "uri": uri,
            "contents": serialize_model(result.get("contents", [])),
        }


def create_server(
    config: IdaAgentConfig,
    *,
    transport_host: str = "127.0.0.1",
    transport_port: int = 8765,
) -> FastMCP:
    gateway = IdaGateway(config)
    server = FastMCP(
        name="ida_pro_agent",
        instructions=(
            "Manage IDA launches, create IDB files, select an active IDA session, "
            "and proxy ida_mcp tools/resources through cached Streamable HTTP clients."
        ),
        host=transport_host,
        port=transport_port,
        streamable_http_path="/mcp",
        log_level="ERROR"
    )

    @server.tool(name="ida_list_sessions", description="List known IDA sessions. Scans the configured port range by default.")
    async def ida_list_sessions(
        scan_ports: bool = True,
        host: str | None = None,
        port_start: int | None = None,
        port_end: int | None = None,
        ctx: Context | None = None,
    ) -> dict[str, Any]:
        client_key = gateway.client_key(ctx) if ctx is not None else None
        sessions = await gateway.list_sessions(
            scan_ports=scan_ports,
            host=host,
            port_start=port_start,
            port_end=port_end,
        )
        active_id = gateway.active_session_id(client_key)
        return {
            "active_session_id": active_id,
            "sessions": [record.to_dict(selected=record.session_id == active_id) for record in sessions],
        }

    @server.tool(name="ida_scan_sessions", description="Scan the IDA MCP port range and register reachable sessions.")
    async def ida_scan_sessions(
        host: str | None = None,
        port_start: int | None = None,
        port_end: int | None = None,
        ctx: Context | None = None,
    ) -> dict[str, Any]:
        return await ida_list_sessions(
            scan_ports=True,
            host=host,
            port_start=port_start,
            port_end=port_end,
            ctx=ctx,
        )

    @server.tool(name="ida_connect_streamable_http", description="Connect to an existing ida_mcp Streamable HTTP URL.")
    async def ida_connect_streamable_http(
        streamable_http_url: str,
        pid: int | None = None,
        idb_path: str | None = None,
        input_path: str | None = None,
        module: str | None = None,
        select: bool = True,
        ctx: Context | None = None,
    ) -> dict[str, Any]:
        record = await gateway.connect_streamable_http(
            streamable_http_url=streamable_http_url,
            pid=pid,
            idb_path=idb_path,
            input_path=input_path,
            module=module,
        )
        client_key = gateway.client_key(ctx) if ctx is not None else None
        if select and client_key is not None:
            gateway.select_session(client_key, record.session_id)
        return {
            "selected": bool(select and client_key is not None),
            "session": record.to_dict(
                selected=bool(client_key is not None and gateway.active_session_id(client_key) == record.session_id)
            ),
        }

    @server.tool(name="ida_use_session", description="Select the active IDA session for the current MCP client.")
    async def ida_use_session(session: str, ctx: Context) -> dict[str, Any]:
        client_key = gateway.client_key(ctx)
        record = await gateway.resolve_session_with_refresh(session, client_key=client_key)
        gateway.active_sessions_by_client[client_key] = record.session_id
        return {
            "active_session_id": record.session_id,
            "session": record.to_dict(selected=True),
        }

    @server.tool(name="ida_get_active_session", description="Return the active IDA session for the current MCP client.")
    async def ida_get_active_session(ctx: Context) -> dict[str, Any]:
        client_key = gateway.client_key(ctx)
        active_id = gateway.active_session_id(client_key)
        if active_id is None:
            return {"active_session_id": None, "session": None}
        await gateway.list_sessions(scan_ports=True)
        try:
            record = gateway.resolve_session(active_id, client_key=client_key)
        except ValueError:
            gateway.clear_session(client_key)
            return {"active_session_id": None, "session": None}
        return {"active_session_id": record.session_id, "session": record.to_dict(selected=True)}

    @server.tool(name="ida_clear_active_session", description="Clear the active IDA session for the current MCP client.")
    async def ida_clear_active_session(ctx: Context) -> dict[str, Any]:
        gateway.clear_session(gateway.client_key(ctx))
        return {"ok": True}

    @server.tool(name="ida_create_idb", description="Create an IDB file from a raw input binary using headless IDA.")
    async def ida_create_idb(
        input_path: str,
        output_path: str | None = None,
        overwrite: bool = False,
        timeout_sec: float = 900.0,
    ) -> dict[str, Any]:
        return create_idb(
            config,
            input_path=input_path,
            output_path=output_path,
            overwrite=overwrite,
            timeout_sec=timeout_sec,
        )

    @server.tool(name="ida_open_idb", description="Launch IDA with autorun.py, wait for the MCP session, and optionally select it.")
    async def ida_open_idb(
        idb_path: str,
        timeout_sec: float = 120.0,
        host: str | None = None,
        port_start: int | None = None,
        port_span: int | None = None,
        select: bool = True,
        ctx: Context | None = None,
    ) -> dict[str, Any]:
        resolved_host = host or config.default_host
        first_port = port_start if port_start is not None else config.default_port
        span = port_span if port_span is not None else config.default_port_span
        launch = launch_ida(
            config,
            idb_path=idb_path,
            host=resolved_host,
            port=first_port,
            port_span=span,
        )
        record = await gateway.wait_for_session(
            idb_path=str(Path(idb_path).expanduser().resolve()),
            timeout_sec=timeout_sec,
            port_start=first_port,
            port_end=first_port + span,
        )
        client_key = gateway.client_key(ctx) if ctx is not None else None
        if select and client_key is not None:
            gateway.select_session(client_key, record.session_id)
        return {
            "launch": launch,
            "selected": bool(select and client_key is not None),
            "session": record.to_dict(
                selected=bool(client_key is not None and gateway.active_session_id(client_key) == record.session_id)
            ),
        }

    @server.tool(name="ida_close_session", description="Optionally save the current IDB and then terminate the target IDA process.")
    async def ida_close_session(
        session: str | None = None,
        save: bool = False,
        graceful: bool = True,
        graceful_timeout_sec: float = 10.0,
        force: bool = True,
        ctx: Context | None = None,
    ) -> dict[str, Any]:
        client_key = gateway.client_key(ctx) if ctx is not None else None
        record = await gateway.resolve_session_with_refresh(session, client_key=client_key)
        save_result = None
        if save:
            save_result = await gateway.proxy_call_tool(record, name="idb_save", arguments={})

        pid = record.pid
        if pid is None and record.port is not None:
            pid = listening_pids_by_ports([record.port]).get(record.port)
        if pid is None:
            raise ValueError("Unable to determine the IDA process id for this session.")

        graceful_result: dict[str, Any] | None = None
        if graceful:
            try:
                code = "import idaapi\nidaapi.qexit(0)"
                tool_call = await gateway.proxy_call_tool(
                    record,
                    name="py_eval",
                    arguments={"code": code},
                )
                deadline = anyio.current_time() + max(graceful_timeout_sec, 0.0)
                while anyio.current_time() < deadline:
                    if not is_pid_running(pid):
                        break
                    await anyio.sleep(0.5)
                graceful_result = {
                    "tool": "py_eval",
                    "tool_result": tool_call,
                    "code": code,
                    "exited": not is_pid_running(pid),
                }
            except Exception as exc:
                graceful_result = {"tool": None, "exited": False, "error": str(exc)}

        if not is_pid_running(pid):
            terminate_result = {
                "ok": True,
                "pid": pid,
                "force": False,
                "returncode": 0,
                "stdout": "",
                "stderr": "",
            }
        else:
            terminate_result = terminate_process(pid, force=force)
        record.alive = False
        for key, value in list(gateway.active_sessions_by_client.items()):
            if value == record.session_id:
                gateway.active_sessions_by_client.pop(key, None)
        return {
            "session": record.to_dict(),
            "save_result": save_result,
            "graceful_result": graceful_result,
            "terminate_result": terminate_result,
        }

    @server.tool(name="ida_list_remote_tools", description="List tools exposed by the selected ida_mcp session.")
    async def ida_list_remote_tools(session: str | None = None, ctx: Context | None = None) -> dict[str, Any]:
        client_key = gateway.client_key(ctx) if ctx is not None else None
        record = await gateway.resolve_session_with_refresh(session, client_key=client_key)
        return await gateway.proxy_list_tools(record)

    @server.tool(name="ida_list_remote_resources", description="List resources exposed by the selected ida_mcp session.")
    async def ida_list_remote_resources(session: str | None = None, ctx: Context | None = None) -> dict[str, Any]:
        client_key = gateway.client_key(ctx) if ctx is not None else None
        record = await gateway.resolve_session_with_refresh(session, client_key=client_key)
        return await gateway.proxy_list_resources(record)

    @server.tool(name="ida_list_remote_resource_templates", description="List resource templates exposed by the selected ida_mcp session.")
    async def ida_list_remote_resource_templates(
        session: str | None = None,
        ctx: Context | None = None,
    ) -> dict[str, Any]:
        client_key = gateway.client_key(ctx) if ctx is not None else None
        record = await gateway.resolve_session_with_refresh(session, client_key=client_key)
        return await gateway.proxy_list_resource_templates(record)

    @server.tool(name="ida_read_remote_resource", description="Read a resource from the selected ida_mcp session.")
    async def ida_read_remote_resource(
        uri: str,
        session: str | None = None,
        ctx: Context | None = None,
    ) -> dict[str, Any]:
        client_key = gateway.client_key(ctx) if ctx is not None else None
        record = await gateway.resolve_session_with_refresh(session, client_key=client_key)
        return await gateway.proxy_read_resource(record, uri)

    @server.tool(name="ida_call_remote_tool", description="Call any tool on the selected ida_mcp session.")
    async def ida_call_remote_tool(
        name: str,
        arguments: dict[str, Any] | None = None,
        session: str | None = None,
        ctx: Context | None = None,
    ) -> dict[str, Any]:
        client_key = gateway.client_key(ctx) if ctx is not None else None
        record = await gateway.resolve_session_with_refresh(session, client_key=client_key)
        return await gateway.proxy_call_tool(record, name=name, arguments=arguments)

    server._ida_gateway = gateway  # type: ignore[attr-defined]
    return server
