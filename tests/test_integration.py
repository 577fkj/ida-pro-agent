from __future__ import annotations

import base64
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import anyio
import httpx
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client


REPO_ROOT = Path(__file__).resolve().parent.parent


class StdioIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_cli_stdio_handshake_and_file_transfer(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            suffix = ".exe" if os.name == "nt" else ""
            (root / f"ida{suffix}").touch()
            (root / f"idat{suffix}").touch()
            parameters = StdioServerParameters(
                command=sys.executable,
                args=["-m", "ida_pro_agent", "--ida-install-dir", str(root)],
                cwd=REPO_ROOT,
            )
            with anyio.fail_after(30):
                async with stdio_client(parameters) as (read, write):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        tools = await session.list_tools()
                        self.assertIn("ida_upload_file", {tool.name for tool in tools.tools})
                        result = await session.call_tool("ida_upload_file", {
                            "path": str(root / "sample.bin"), "data_base64": "AP8=",
                        })
                        self.assertFalse(result.isError, result)
                        result = await session.call_tool("ida_download_file", {"path": str(root / "sample.bin")})
                        self.assertFalse(result.isError, result)
                        self.assertEqual(base64.b64decode(result.structuredContent["data_base64"]), b"\x00\xff")


@unittest.skipUnless(os.getenv("IDA_PRO_AGENT_TEST_INSTALL_DIR"), "Requires IDA_PRO_AGENT_TEST_INSTALL_DIR")
class LiveIdaTests(unittest.TestCase):
    def test_authenticated_remote_ida_workflow(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ida-live-") as temp:
            root = Path(temp)
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                port = listener.getsockname()[1]
            config = root / "config.toml"
            config.write_text('[server]\nidb_dir = "./databases"\nheadless = true\n', encoding="utf-8")
            env = os.environ.copy()
            env["IDA_PRO_AGENT_TOKEN"] = "test-integration-token"
            with (root / "server.log").open("w", encoding="utf-8") as log:
                process = subprocess.Popen(
                    [sys.executable, "-m", "ida_pro_agent", "--server", "--host", "127.0.0.1",
                     "--port", str(port), "--config", str(config), "--ida-install-dir", env["IDA_PRO_AGENT_TEST_INSTALL_DIR"]],
                    cwd=REPO_ROOT, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                )
                try:
                    url = f"http://127.0.0.1:{port}/mcp"
                    deadline = time.monotonic() + 30
                    with httpx.Client(timeout=1) as client:
                        while time.monotonic() < deadline:
                            if process.poll() is not None:
                                self.fail((root / "server.log").read_text(encoding="utf-8"))
                            try:
                                if client.get(url).status_code == 401:
                                    break
                            except httpx.TransportError:
                                pass
                            time.sleep(0.1)
                        else:
                            self.fail("HTTP server did not start.")
                    anyio.run(self.remote_workflow, url, root)
                finally:
                    process.terminate()
                    process.wait(timeout=15)

    async def remote_workflow(self, url: str, root: Path) -> None:
        async with httpx.AsyncClient(headers={"Authorization": "Bearer test-integration-token"}, timeout=300) as client:
            async with streamable_http_client(url, http_client=client) as (read, write, _):
                async with ClientSession(read, write) as session:
                    await session.initialize()

                    async def call(name: str, arguments: dict) -> dict:
                        result = await session.call_tool(name, arguments)
                        self.assertFalse(result.isError, result)
                        return result.structuredContent

                    configuration = await call("ida_get_config", {})
                    self.assertEqual(configuration["mode"], "server")
                    self.assertTrue(configuration["headless"])
                    input_path = root / "databases" / "uploads" / "python.exe"
                    output_path = root / "databases" / "python.i64"
                    content = Path(sys.executable).read_bytes()
                    offset = 0
                    for start in range(0, len(content), 1024 * 1024):
                        result = await call("ida_upload_file", {
                            "path": "uploads/python.exe", "data_base64": base64.b64encode(content[start:start + 1024 * 1024]).decode(),
                            "offset": offset,
                        })
                        offset = result["next_offset"]
                    self.assertEqual(input_path.read_bytes(), content)
                    created = await call("ida_create_idb", {
                        "input_path": "uploads/python.exe", "timeout_sec": 180,
                    })
                    with anyio.fail_after(200):
                        while True:
                            status = await call("ida_get_create_status", {"job_id": created["job_id"]})
                            if status["status"] in {"completed", "failed"}:
                                break
                            await anyio.sleep(0.25)
                    self.assertEqual(status["status"], "completed", status)
                    self.assertTrue(status["result"]["ok"], status)
                    opened = await call("ida_open_idb", {"idb_path": "python.i64", "timeout_sec": 120})
                    session_id = opened["session"]["session_id"]
                    try:
                        active = await call("ida_get_active_session", {})
                        self.assertEqual(active["active_session_id"], session_id)
                        tools = await call("ida_list_remote_tools", {"session": session_id})
                        self.assertTrue(tools["tools"])
                        health = await call("ida_call_remote_tool", {
                            "session": session_id, "name": "server_health", "arguments": {},
                        })
                        self.assertFalse(health["is_error"], health)
                    finally:
                        closed = await call("ida_close_session", {"session": session_id, "save": True})
                        self.assertTrue(closed["terminate_result"]["ok"], closed)
                        self.assertFalse(closed["save_result"]["is_error"], closed)
                    downloaded = bytearray()
                    offset = 0
                    while True:
                        chunk = await call("ida_download_file", {"path": "python.i64", "offset": offset})
                        downloaded.extend(base64.b64decode(chunk["data_base64"]))
                        offset = chunk["next_offset"]
                        if chunk["eof"]:
                            break
                    self.assertEqual(bytes(downloaded), output_path.read_bytes())


if __name__ == "__main__":
    unittest.main()
