from __future__ import annotations

import base64
import json
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from starlette.testclient import TestClient

from ida_pro_agent.config import IdaAgentConfig
from ida_pro_agent.server import create_server


class HttpTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.config = IdaAgentConfig(
            ida_install_dir=self.root,
            ida_exe=self.root / "ida.exe",
            idat_exe=self.root / "idat.exe",
            autorun_script=self.root / "autorun.py",
        )
        self.server = create_server(self.config, auth_token="test-token")
        self.addCleanup(self.server._ida_gateway.create_jobs.close)
        self.client = TestClient(self.server.streamable_http_app(), base_url="http://127.0.0.1:8765")
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        self.headers = {
            "Authorization": "Bearer test-token",
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }

    def tearDown(self) -> None:
        if "Mcp-Session-Id" in self.headers:
            self.client.delete("/mcp", headers=self.headers)

    def request(self, method: str, params: dict | None = None) -> dict:
        response = self.client.post("/mcp", headers=self.headers, json={
            "jsonrpc": "2.0", "id": 1, "method": method, "params": params or {},
        })
        self.assertEqual(response.status_code, 200, response.text)
        if response.headers.get("mcp-session-id"):
            self.headers["Mcp-Session-Id"] = response.headers["mcp-session-id"]
        for line in response.text.splitlines():
            if line.startswith("data:"):
                return json.loads(line[5:])
        return response.json()

    def initialize(self) -> None:
        result = self.request("initialize", {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "test", "version": "1"},
        })
        self.assertIn("result", result)
        response = self.client.post("/mcp", headers=self.headers, json={
            "jsonrpc": "2.0", "method": "notifications/initialized",
        })
        self.assertEqual(response.status_code, 202)

    def call_tool(self, name: str, arguments: dict) -> dict:
        result = self.request("tools/call", {"name": name, "arguments": arguments})["result"]
        self.assertFalse(result.get("isError", False), result)
        return result["structuredContent"]

    def test_missing_and_invalid_bearer_tokens_are_rejected(self) -> None:
        if self.server.settings.auth is None:
            return
        for authorization in (None, "Bearer wrong-token"):
            headers = {"Accept": "application/json, text/event-stream"}
            if authorization:
                headers["Authorization"] = authorization
            response = self.client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
            self.assertEqual(response.status_code, 401)

    def test_transfer_over_authenticated_mcp(self) -> None:
        self.initialize()
        tools = self.request("tools/list")["result"]["tools"]
        create_tool = next(tool for tool in tools if tool["name"] == "ida_create_idb")
        self.assertIn("input_path", create_tool["inputSchema"]["required"])
        path = str(self.root / "remote" / "sample.bin")
        for content, offset in ((b"\x00\xff", 0), (b"next", 2)):
            result = self.call_tool("ida_upload_file", {
                "path": path, "data_base64": base64.b64encode(content).decode(), "offset": offset,
            })
            self.assertEqual(result["next_offset"], offset + len(content))
        result = self.call_tool("ida_download_file", {"path": path})
        self.assertEqual(base64.b64decode(result["data_base64"]), b"\x00\xffnext")
        self.assertTrue(result["eof"])

    def test_non_loopback_bind_allows_optional_token(self) -> None:
        server = create_server(self.config, transport_host="0.0.0.0")
        self.assertIsNone(server.settings.auth)
        server = create_server(self.config, transport_host="0.0.0.0", auth_token="test-token")
        self.assertEqual(server.settings.host, "0.0.0.0")

    def test_mode_discovery_and_output_validation(self) -> None:
        self.initialize()
        config = self.call_tool("ida_get_config", {})
        self.assertEqual(config["mode"], "server" if self.config.server_mode else "local")
        self.assertEqual(config["create_output_path_required"], not self.config.server_mode)
        self.assertEqual(config["headless"], self.config.headless)
        self.assertEqual(config["create_execution"], "background")
        if self.config.server_mode:
            self.assertEqual(config["path_format"], "relative_to_idb_directory")
            return
        self.assertEqual(config["path_format"], "absolute")
        source = self.root / "source.bin"
        source.write_bytes(b"input")
        result = self.request("tools/call", {"name": "ida_create_idb", "arguments": {"input_path": str(source)}})
        self.assertTrue(result["result"]["isError"])


class ServerModeHttpTests(HttpTests):
    def setUp(self) -> None:
        super().setUp()
        self.root = self.root / "storage"
        self.root.mkdir()
        self.config = replace(self.config, server_mode=True, idb_dir=self.root, headless=True)
        self.server = create_server(self.config)
        self.addCleanup(self.server._ida_gateway.create_jobs.close)
        self.client = TestClient(self.server.streamable_http_app(), base_url="http://127.0.0.1:8765")
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        self.headers.pop("Authorization")

    def test_directory_and_file_management(self) -> None:
        self.initialize()
        self.call_tool("ida_create_directory", {"path": "samples/nested"})
        self.call_tool("ida_upload_file", {"path": "samples/nested/sample.bin", "data_base64": "AP8="})
        listing = self.call_tool("ida_list_files", {"path": "samples/nested"})
        self.assertEqual(listing["entries"][0]["path"], "samples/nested/sample.bin")
        self.assertEqual(listing["entries"][0]["size"], 2)
        self.call_tool("ida_move_file", {"path": "samples/nested/sample.bin", "destination": "samples/sample.bin"})
        result = self.call_tool("ida_download_file", {"path": "samples/sample.bin"})
        self.assertEqual(base64.b64decode(result["data_base64"]), b"\x00\xff")
        self.call_tool("ida_delete_file", {"path": "samples/nested"})
        self.call_tool("ida_delete_file", {"path": "samples/sample.bin"})
        self.call_tool("ida_delete_file", {"path": "samples"})
        self.assertEqual(self.call_tool("ida_list_files", {})["entries"], [])

    def test_background_creation_remains_queryable(self) -> None:
        self.initialize()
        self.call_tool("ida_upload_file", {"path": "samples/source.bin", "data_base64": "AP8="})
        started, release = threading.Event(), threading.Event()

        def create(config, **kwargs) -> dict:
            started.set()
            release.wait(5)
            output = kwargs["output_path"]
            output.write_bytes(b"database")
            return {"ok": True, "input_path": str(kwargs["input_path"]), "idb_path": str(output),
                    "log_path": str(output) + ".create.log"}

        with patch("ida_pro_agent.jobs.create_idb", side_effect=create):
            try:
                submitted = self.call_tool("ida_create_idb", {"input_path": "samples/source.bin"})
                self.assertEqual(submitted["idb_path"], "source.i64")
                self.assertTrue(started.wait(2))
                status = self.call_tool("ida_get_create_status", {"job_id": submitted["job_id"]})
                self.assertEqual(status["status"], "running")
                self.assertTrue(self.call_tool("ida_get_config", {})["headless"])
                for name, args in (
                    ("ida_delete_file", {"path": "samples"}),
                    ("ida_upload_file", {"path": "samples/source.bin", "data_base64": "", "overwrite": True}),
                    ("ida_open_idb", {"idb_path": "source.i64"}),
                ):
                    result = self.request("tools/call", {"name": name, "arguments": args})
                    self.assertTrue(result["result"]["isError"])
            finally:
                release.set()
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                status = self.call_tool("ida_get_create_status", {"job_id": submitted["job_id"]})
                if status["status"] == "completed":
                    break
                time.sleep(0.01)
            self.assertEqual(status["status"], "completed")
            self.assertEqual(status["result"]["idb_path"], "source.i64")

    def test_paths_cannot_escape_storage(self) -> None:
        self.initialize()
        for name, arguments in (
            ("ida_upload_file", {"path": "../outside.bin", "data_base64": "AP8="}),
            ("ida_list_files", {"path": str(self.root.parent)}),
            ("ida_delete_file", {"path": "."}),
            ("ida_move_file", {"path": ".", "destination": "new"}),
        ):
            result = self.request("tools/call", {"name": name, "arguments": arguments})
            self.assertTrue(result["result"]["isError"])
        self.assertFalse((self.root.parent / "outside.bin").exists())

    def test_move_preserves_existing_destination(self) -> None:
        self.initialize()
        for name in ("first.bin", "second.bin"):
            self.call_tool("ida_upload_file", {"path": name, "data_base64": "AP8="})
        result = self.request("tools/call", {"name": "ida_move_file", "arguments": {
            "path": "first.bin", "destination": "second.bin",
        }})
        self.assertTrue(result["result"]["isError"])
        self.assertEqual((self.root / "first.bin").read_bytes(), b"\x00\xff")
        self.assertEqual((self.root / "second.bin").read_bytes(), b"\x00\xff")


if __name__ == "__main__":
    unittest.main()
