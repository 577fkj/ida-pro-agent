from __future__ import annotations

import json
import threading
from typing import Any

import httpx


def serialize_model(value: Any) -> Any:
    if isinstance(value, list):
        return [serialize_model(item) for item in value]
    if isinstance(value, dict):
        return {key: serialize_model(item) for key, item in value.items()}
    return value


def extract_structured_payload(result: dict[str, Any] | None) -> dict[str, Any] | None:
    if not result:
        return None
    structured = result.get("structuredContent")
    if isinstance(structured, dict):
        return structured
    return None


def _parse_sse_body(text: str) -> dict[str, Any] | None:
    data_lines = []
    for line in text.splitlines():
        if line.startswith("data:"):
            data_lines.append(line.removeprefix("data:").strip())
    if not data_lines:
        return None
    payload = "\n".join(data_lines)
    try:
        return json.loads(payload)
    except json.JSONDecodeError:
        return None


class RemoteMcpClient:
    def __init__(
        self,
        url: str,
        *,
        request_timeout: float,
        read_timeout: float,
    ) -> None:
        self.url = url
        self._lock = threading.Lock()
        self._session_id: str | None = None
        timeout = httpx.Timeout(
            timeout=request_timeout,
            connect=request_timeout,
            read=read_timeout,
        )
        self._client = httpx.Client(timeout=timeout)

    def _headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id
        return headers

    def _send(self, payload: dict[str, Any]) -> dict[str, Any]:
        response = self._client.post(self.url, headers=self._headers(), json=payload)
        raw_text = response.text or ""
        parsed: dict[str, Any] | None = None
        if raw_text.startswith("event:"):
            parsed = _parse_sse_body(raw_text)
        if parsed is None:
            parsed = response.json()

        if not isinstance(parsed, dict):
            raise RuntimeError(f"Invalid response from {self.url}: {raw_text[:200]}")

        if "error" in parsed and parsed["error"]:
            error = parsed["error"]
            raise RuntimeError(error.get("message") or str(error))

        return parsed

    def _initialize(self) -> None:
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "ida_pro_agent-proxy", "version": "0.1.0"},
            },
        }
        response = self._client.post(self.url, headers=self._headers(), json=payload)
        if response.headers.get("Mcp-Session-Id"):
            self._session_id = response.headers.get("Mcp-Session-Id")
        raw_text = response.text or ""
        parsed: dict[str, Any] | None = None
        if raw_text.startswith("event:"):
            parsed = _parse_sse_body(raw_text)
        if parsed is None:
            parsed = response.json()

        if not isinstance(parsed, dict) or "error" in parsed:
            raise RuntimeError(f"Failed to initialize downstream MCP: {raw_text[:200]}")

    def _call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        payload = {"jsonrpc": "2.0", "id": 2, "method": method, "params": params or {}}
        try:
            response = self._send(payload)
        except RuntimeError as exc:
            message = str(exc)
            if "Missing Mcp-Session-Id" in message or "Missing Mcp-Session-Id header" in message:
                self._initialize()
                response = self._send(payload)
            else:
                raise
        return response

    def list_tools(self) -> dict[str, Any]:
        with self._lock:
            self._initialize()
            response = self._call("tools/list")
            return response.get("result", {})

    def list_resources(self) -> dict[str, Any]:
        with self._lock:
            self._initialize()
            response = self._call("resources/list")
            return response.get("result", {})

    def list_resource_templates(self) -> dict[str, Any]:
        with self._lock:
            self._initialize()
            response = self._call("resources/templates/list")
            return response.get("result", {})

    def read_resource(self, uri: str) -> dict[str, Any]:
        with self._lock:
            self._initialize()
            response = self._call("resources/read", {"uri": uri})
            return response.get("result", {})

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._lock:
            self._initialize()
            response = self._call("tools/call", {"name": name, "arguments": arguments or {}})
            return response.get("result", {})
