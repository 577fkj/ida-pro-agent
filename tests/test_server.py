from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from ida_pro_agent.config import IdaAgentConfig
from ida_pro_agent.manifests import IdaSessionRecord
from ida_pro_agent.server import IdaGateway


class GatewayTests(unittest.TestCase):
    def _build_gateway(self) -> IdaGateway:
        temp_dir = Path(tempfile.mkdtemp())
        config = IdaAgentConfig(
            ida_install_dir=temp_dir,
            ida_exe=temp_dir / "ida.exe",
            idat_exe=temp_dir / "idat.exe",
            autorun_script=temp_dir / "autorun.py",
        )
        return IdaGateway(config)

    def test_resolve_session_by_session_id(self) -> None:
        gateway = self._build_gateway()
        record = IdaSessionRecord(
            session_id="sample-1-13337",
            source="direct",
            streamable_http_url="http://127.0.0.1:13337/mcp",
            host="127.0.0.1",
            port=13337,
            pid=1,
            idb_path=r"C:\work\sample.i64",
            module="sample",
        )
        gateway.sessions[record.session_id] = record
        with patch("ida_pro_agent.server.is_pid_running", return_value=True):
            resolved = gateway.resolve_session("sample-1-13337", client_key=None)
        self.assertEqual(resolved.session_id, record.session_id)

    def test_resolve_session_by_idb_basename(self) -> None:
        gateway = self._build_gateway()
        record = IdaSessionRecord(
            session_id="sample-1-13337",
            source="direct",
            streamable_http_url="http://127.0.0.1:13337/mcp",
            host="127.0.0.1",
            port=13337,
            pid=1,
            idb_path=str(gateway.config.ida_install_dir / "sample.i64"),
            module="sample",
        )
        gateway.sessions[record.session_id] = record
        with patch("ida_pro_agent.server.is_pid_running", return_value=True):
            resolved = gateway.resolve_session("sample.i64", client_key=None)
        self.assertEqual(resolved.session_id, record.session_id)

    def test_server_resolves_relative_database_path(self) -> None:
        from dataclasses import replace

        gateway = self._build_gateway()
        root = gateway.config.ida_install_dir
        gateway.config = replace(gateway.config, server_mode=True, idb_dir=root)
        record = IdaSessionRecord(session_id="sample-1-13337", source="direct", host="127.0.0.1",
                                  streamable_http_url="http://127.0.0.1:13337/mcp",
                                  idb_path=str(root / "nested" / "sample.i64"))
        gateway.sessions[record.session_id] = record
        self.assertIs(gateway.resolve_session("nested/sample.i64", client_key=None), record)

    def test_resolve_session_rejects_ambiguous_reference(self) -> None:
        gateway = self._build_gateway()
        gateway.sessions["sample-1-13337"] = IdaSessionRecord(
            session_id="sample-1-13337",
            source="direct",
            streamable_http_url="http://127.0.0.1:13337/mcp",
            host="127.0.0.1",
            port=13337,
            pid=1,
            idb_path=r"C:\work\sample.i64",
            module="sample",
        )
        gateway.sessions["sample-2-13338"] = IdaSessionRecord(
            session_id="sample-2-13338",
            source="direct",
            streamable_http_url="http://127.0.0.1:13338/mcp",
            host="127.0.0.1",
            port=13338,
            pid=2,
            idb_path=r"C:\other\sample.i64",
            module="sample",
        )
        with patch("ida_pro_agent.server.is_pid_running", return_value=True):
            with self.assertRaises(ValueError):
                gateway.resolve_session("sample", client_key=None)


class GatewayAutoRefreshTests(unittest.IsolatedAsyncioTestCase):
    def _build_gateway(self) -> IdaGateway:
        temp_dir = Path(tempfile.mkdtemp())
        config = IdaAgentConfig(
            ida_install_dir=temp_dir,
            ida_exe=temp_dir / "ida.exe",
            idat_exe=temp_dir / "idat.exe",
            autorun_script=temp_dir / "autorun.py",
        )
        return IdaGateway(config)

    async def test_listing_without_scan_only_uses_known_sessions(self) -> None:
        gateway = self._build_gateway()
        with patch.object(Path, "rglob", side_effect=AssertionError("Unexpected filesystem scan")):
            self.assertEqual(await gateway.list_sessions(scan_ports=False), [])

    async def test_wait_uses_requested_host(self) -> None:
        gateway = self._build_gateway()
        idb_path = str(gateway.config.ida_install_dir / "sample.i64")
        record = IdaSessionRecord(
            session_id="sample", source="scan", host="127.0.0.2",
            streamable_http_url="http://127.0.0.2:14000/mcp", idb_path=idb_path,
        )
        with patch.object(gateway, "scan_port_sessions", new=AsyncMock(return_value=[record])) as scan:
            result = await gateway.wait_for_session(
                idb_path=idb_path, timeout_sec=1, port_start=14000, port_end=14000, host="127.0.0.2",
            )
        self.assertIs(result, record)
        self.assertEqual(scan.call_args.kwargs["host"], "127.0.0.2")

    async def test_wait_reports_early_process_exit(self) -> None:
        gateway = self._build_gateway()
        with patch("ida_pro_agent.server.is_pid_running", return_value=False):
            with self.assertRaisesRegex(RuntimeError, "exited"):
                await gateway.wait_for_session(
                    idb_path=str(gateway.config.ida_install_dir / "sample.i64"),
                    timeout_sec=1, port_start=14000, port_end=14000, pid=42,
                )

    async def test_resolve_session_with_refresh_scans_when_cache_is_empty(self) -> None:
        gateway = self._build_gateway()
        record = IdaSessionRecord(
            session_id="sample-1-13337",
            source="scan",
            streamable_http_url="http://127.0.0.1:13337/mcp",
            host="127.0.0.1",
            port=13337,
            pid=1,
            idb_path=r"C:\work\sample.i64",
            module="sample",
        )

        async def fake_list_sessions(
            *,
            scan_ports: bool = False,
            host: str | None = None,
            port_start: int | None = None,
            port_end: int | None = None,
        ) -> list[IdaSessionRecord]:
            self.assertTrue(scan_ports)
            gateway.sessions = {record.session_id: record}
            return [record]

        gateway.list_sessions = fake_list_sessions  # type: ignore[method-assign]

        with patch("ida_pro_agent.server.is_pid_running", return_value=True):
            resolved = await gateway.resolve_session_with_refresh(None, client_key=None)

        self.assertEqual(resolved.session_id, record.session_id)

    async def test_resolve_session_with_refresh_replaces_dead_active_session(self) -> None:
        gateway = self._build_gateway()
        stale = IdaSessionRecord(
            session_id="sample-1-13337",
            source="scan",
            streamable_http_url="http://127.0.0.1:13337/mcp",
            host="127.0.0.1",
            port=13337,
            pid=1,
            idb_path=r"C:\work\sample.i64",
            module="sample",
        )
        fresh = IdaSessionRecord(
            session_id="sample-2-13338",
            source="scan",
            streamable_http_url="http://127.0.0.1:13338/mcp",
            host="127.0.0.1",
            port=13338,
            pid=2,
            idb_path=r"C:\work\sample.i64",
            module="sample",
        )
        gateway.sessions[stale.session_id] = stale
        gateway.active_sessions_by_client[7] = stale.session_id

        async def fake_list_sessions(
            *,
            scan_ports: bool = False,
            host: str | None = None,
            port_start: int | None = None,
            port_end: int | None = None,
        ) -> list[IdaSessionRecord]:
            self.assertTrue(scan_ports)
            gateway.sessions = {fresh.session_id: fresh}
            return [fresh]

        gateway.list_sessions = fake_list_sessions  # type: ignore[method-assign]

        with patch("ida_pro_agent.server.is_pid_running", side_effect=lambda pid: pid == 2):
            resolved = await gateway.resolve_session_with_refresh(None, client_key=7)

        self.assertEqual(resolved.session_id, fresh.session_id)
        self.assertNotIn(7, gateway.active_sessions_by_client)


if __name__ == "__main__":
    unittest.main()
