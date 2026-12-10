from __future__ import annotations

from functools import partial
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import anyio
from mcp.server.auth.settings import AuthSettings
from mcp.server.fastmcp import Context, FastMCP

from .auth import BearerTokenVerifier
from .config import IdaAgentConfig
from .files import MAX_CHUNK_SIZE, download_file, resolve_file_path, upload_file
from .jobs import IdaCreateJobs
from .launcher import (
    default_manifest_path,
    ensure_idb_output_path,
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
        self.create_jobs = IdaCreateJobs(config)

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

    def resolve_path(self, value: str, *, allow_root: bool = False) -> Path:
        if not self.config.server_mode:
            return resolve_file_path(value)
        root = self.config.idb_dir
        if root is None:
            raise ValueError("The server database directory is not configured.")
        candidate = Path(value).expanduser()
        if not candidate.is_absolute():
            candidate = root / candidate
        candidate = candidate.resolve()
        if not candidate.is_relative_to(root) or (candidate == root and not allow_root):
            raise ValueError("The path must stay inside the server database directory.")
        return candidate

    def display_path(self, path: Path) -> str:
        if self.config.server_mode and self.config.idb_dir is not None:
            return path.relative_to(self.config.idb_dir).as_posix()
        return str(path)

    def ensure_not_open(self, path: Path) -> None:
        if self.create_jobs.is_pending(path):
            raise ValueError("Wait for the database creation task to finish before modifying this file or directory.")
        for record in self.sessions.values():
            if record.idb_path and self._record_is_live(record):
                database = Path(record.idb_path).resolve()
                if database == path or database.is_relative_to(path):
                    raise ValueError("Close the IDA session before modifying its database or directory.")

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
        if not 1 <= first_port <= last_port <= 65535:
            raise ValueError("The IDA port range must be between 1 and 65535.")
        open_ports = await anyio.to_thread.run_sync(
            partial(scan_open_ports, host, port_start=first_port, port_end=last_port,
                    timeout_sec=self.config.scan_connect_timeout)
        )
        port_to_pid = await anyio.to_thread.run_sync(listening_pids_by_ports, open_ports)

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
        discovered: dict[str, IdaSessionRecord] = {}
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
        try:
            path_ref = str(self.resolve_path(needle))
        except ValueError:
            path_ref = needle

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
            if record.idb_path and same_path(path_ref, record.idb_path):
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
        host: str | None = None,
        pid: int | None = None,
    ) -> IdaSessionRecord:
        deadline = anyio.current_time() + timeout_sec
        manifest_path = default_manifest_path(Path(idb_path))

        while anyio.current_time() < deadline:
            if pid is not None and not is_pid_running(pid):
                raise RuntimeError(f"IDA process {pid} exited before its MCP server became available.")
            manifest = load_manifest(manifest_path)
            if manifest is not None and (pid is None or manifest.pid == pid):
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
                host=host or self.config.default_host,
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
    auth_token: str | None = None,
) -> FastMCP:
    url_host = f"[{transport_host}]" if ":" in transport_host else transport_host
    base_url = f"http://{url_host}:{transport_port}"
    gateway = IdaGateway(config)
    server = FastMCP(
        name="ida_pro_agent",
        instructions=(
            "Call ida_get_config first to determine local or server mode and path rules. "
            "Manage IDA sessions and proxy ida_mcp tools/resources. "
            "In server mode, browse files with ida_list_files and use paths relative to the database directory; "
            "ida_create_idb chooses its output path automatically. In local mode, provide absolute input and output paths."
            " Database creation returns job_id immediately; poll ida_get_create_status until completed before opening the database."
        ),
        host=transport_host,
        port=transport_port,
        streamable_http_path="/mcp",
        log_level="ERROR",
        token_verifier=BearerTokenVerifier(auth_token) if auth_token else None,
        auth=AuthSettings(issuer_url=base_url, resource_server_url=f"{base_url}/mcp") if auth_token else None,
    )

    @server.tool(name="ida_get_config", description="Get local/server mode, path rules, database storage, and GUI/headless launch mode before other calls.")
    async def ida_get_config() -> dict[str, Any]:
        return {
            "mode": "server" if config.server_mode else "local",
            "headless": config.headless,
            "idb_directory": str(config.idb_dir) if config.server_mode else None,
            "path_format": "relative_to_idb_directory" if config.server_mode else "absolute",
            "create_output_path_required": not config.server_mode,
            "create_execution": "background",
            "create_status_tool": "ida_get_create_status",
            "max_transfer_chunk_bytes": MAX_CHUNK_SIZE,
        }

    @server.tool(name="ida_list_files", description="List files and directories. Server paths are relative to its database directory; an empty path lists the root. Local mode requires an absolute path.")
    async def ida_list_files(path: str = "", offset: int = 0, limit: int = 200) -> dict[str, Any]:
        directory = gateway.resolve_path(path, allow_root=True)
        if offset < 0 or not 1 <= limit <= 1000:
            raise ValueError("offset must be non-negative and limit must be between 1 and 1000.")

        def list_entries() -> dict[str, Any]:
            entries = sorted(directory.iterdir(), key=lambda entry: (not entry.is_dir(), entry.name.lower()))
            items = []
            for entry in entries[offset:offset + limit]:
                if config.server_mode and not entry.resolve().is_relative_to(config.idb_dir):
                    continue
                stat = entry.stat()
                items.append({
                    "name": entry.name, "path": gateway.display_path(entry),
                    "type": "directory" if entry.is_dir() else "file",
                    "size": stat.st_size if entry.is_file() else None, "modified_at": stat.st_mtime,
                })
            next_offset = offset + limit if offset + limit < len(entries) else None
            return {"path": gateway.display_path(directory), "entries": items, "next_offset": next_offset}

        return await anyio.to_thread.run_sync(list_entries)

    @server.tool(name="ida_create_directory", description="Create a directory and any missing parents using the current mode's path rules.")
    async def ida_create_directory(path: str) -> dict[str, Any]:
        directory = gateway.resolve_path(path)
        await anyio.to_thread.run_sync(partial(directory.mkdir, parents=True, exist_ok=True))
        return {"path": gateway.display_path(directory)}

    @server.tool(name="ida_move_file", description="Move or rename a file or directory. The destination must not exist; close affected IDA sessions first.")
    async def ida_move_file(path: str, destination: str) -> dict[str, Any]:
        source = gateway.resolve_path(path)
        target = gateway.resolve_path(destination)
        gateway.ensure_not_open(source)
        gateway.ensure_not_open(target)
        if target.exists():
            raise FileExistsError(f"Destination already exists: {destination}")
        await anyio.to_thread.run_sync(source.rename, target)
        return {"path": gateway.display_path(target)}

    @server.tool(name="ida_delete_file", description="Delete a file or an empty directory. Close affected IDA sessions first.")
    async def ida_delete_file(path: str) -> dict[str, Any]:
        target = gateway.resolve_path(path)
        gateway.ensure_not_open(target)
        await anyio.to_thread.run_sync(target.rmdir if target.is_dir() else target.unlink)
        return {"deleted": True, "path": gateway.display_path(target)}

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

    @server.tool(name="ida_upload_file", description="Upload a Base64 chunk (at most 1 MiB). Use current mode's path rules; append with next_offset. overwrite applies only at offset 0.")
    async def ida_upload_file(
        path: str,
        data_base64: str,
        offset: int = 0,
        overwrite: bool = False,
    ) -> dict[str, Any]:
        target = gateway.resolve_path(path)
        gateway.ensure_not_open(target)
        result = await anyio.to_thread.run_sync(
            partial(upload_file, str(target), data_base64, offset=offset, overwrite=overwrite)
        )
        result["path"] = gateway.display_path(target)
        return result

    @server.tool(name="ida_download_file", description="Download a Base64 chunk using current mode's path rules. Continue with next_offset until eof is true; save and close IDA before downloading a database.")
    async def ida_download_file(
        path: str,
        offset: int = 0,
        length: int = MAX_CHUNK_SIZE,
    ) -> dict[str, Any]:
        target = gateway.resolve_path(path)
        result = await anyio.to_thread.run_sync(partial(download_file, str(target), offset=offset, length=length))
        result["path"] = gateway.display_path(target)
        return result

    def job_response(job: dict[str, Any]) -> dict[str, Any]:
        if config.server_mode:
            for key in ("input_path", "idb_path", "log_path"):
                job[key] = gateway.display_path(Path(job[key]))
            if job.get("result"):
                job["result"] = dict(job["result"])
                for key in ("input_path", "idb_path", "log_path"):
                    job["result"][key] = gateway.display_path(Path(job["result"][key]))
        return job

    @server.tool(name="ida_get_create_status", description="Query a background database creation task by job_id. Returns queued/running/completed/failed status, elapsed time, recent IDA log output and final result. Poll until completed or failed.")
    async def ida_get_create_status(job_id: str) -> dict[str, Any]:
        return job_response(await anyio.to_thread.run_sync(gateway.create_jobs.get, job_id))

    @server.tool(name="ida_create_idb", description="Start background IDB creation and return job_id immediately; poll ida_get_create_status before opening. Server mode uses relative paths and automatically saves to <input_stem>.i64; local mode requires absolute input_path and output_path.")
    async def ida_create_idb(
        input_path: str,
        output_path: str | None = None,
        overwrite: bool = False,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        binary = gateway.resolve_path(input_path)
        if not binary.is_file():
            raise FileNotFoundError(f"Input file was not found: {input_path}")
        if timeout_sec is not None and timeout_sec <= 0:
            raise ValueError("timeout_sec must be positive.")
        if output_path is None:
            if not config.server_mode:
                raise ValueError("output_path is required in local mode. Call ida_get_config for path rules.")
            output_path = binary.with_suffix(".i64").name
        target = ensure_idb_output_path(gateway.resolve_path(output_path))
        if target == binary or (target.exists() and target.samefile(binary)):
            raise ValueError("input_path and output_path must refer to different files.")
        gateway.ensure_not_open(target)
        return job_response(gateway.create_jobs.submit(
            input_path=binary, output_path=target, overwrite=overwrite, timeout_sec=timeout_sec,
        ))

    @server.tool(name="ida_open_idb", description="Open an IDB using current mode's path rules and configured GUI/headless mode, wait for MCP, and optionally select the session.")
    async def ida_open_idb(
        idb_path: str,
        timeout_sec: float = 120.0,
        host: str | None = None,
        port_start: int | None = None,
        port_span: int | None = None,
        select: bool = True,
        ctx: Context | None = None,
    ) -> dict[str, Any]:
        database_path = gateway.resolve_path(idb_path)
        if gateway.create_jobs.is_pending(database_path):
            raise ValueError("Wait for ida_get_create_status to report completed before opening this database.")
        if timeout_sec <= 0:
            raise ValueError("timeout_sec must be positive.")
        for existing in gateway.sessions.values():
            if same_path(existing.idb_path, str(database_path)) and gateway._record_is_live(existing):
                raise ValueError("This database already has a live session. Select it with ida_use_session.")
        resolved_host = host or config.default_host
        first_port = port_start if port_start is not None else config.default_port
        span = port_span if port_span is not None else config.default_port_span
        launch = await anyio.to_thread.run_sync(
            partial(launch_ida, config, idb_path=database_path, host=resolved_host,
                    port=first_port, port_span=span)
        )
        record = await gateway.wait_for_session(
            idb_path=str(database_path),
            timeout_sec=timeout_sec,
            port_start=first_port,
            port_end=first_port + span,
            host=resolved_host,
            pid=launch["pid"],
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
            if save_result["is_error"] or (save_result.get("structured_content") or {}).get("ok") is False:
                raise RuntimeError("IDA could not save the database; the session remains open.")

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
                graceful_result = {
                    "tool": "py_eval",
                    "tool_result": tool_call,
                    "code": code,
                    "exited": not is_pid_running(pid),
                }
            except Exception as exc:
                graceful_result = {"tool": None, "exited": False, "error": str(exc)}
            deadline = anyio.current_time() + max(graceful_timeout_sec, 0.0)
            while anyio.current_time() < deadline:
                if not is_pid_running(pid):
                    break
                await anyio.sleep(0.5)
            graceful_result["exited"] = not is_pid_running(pid)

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
            terminate_result = await anyio.to_thread.run_sync(partial(terminate_process, pid, force=force))
        record.alive = not terminate_result["ok"]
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
