from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


def normalize_path(value: str | None) -> str | None:
    if not value:
        return None
    return os.path.normcase(os.path.abspath(value))


def same_path(left: str | None, right: str | None) -> bool:
    left_norm = normalize_path(left)
    right_norm = normalize_path(right)
    return bool(left_norm and right_norm and left_norm == right_norm)


def slugify(value: str | None) -> str:
    raw = (value or "ida").strip().lower()
    raw = re.sub(r"[^a-z0-9]+", "-", raw)
    raw = raw.strip("-")
    return raw or "ida"


def build_session_id(
    *,
    module: str | None,
    idb_path: str | None,
    pid: int | None,
    port: int | None,
) -> str:
    base = module or (Path(idb_path).stem if idb_path else None) or "ida"
    pid_part = str(pid) if pid is not None else "na"
    port_part = str(port) if port is not None else "na"
    return f"{slugify(base)}-{pid_part}-{port_part}"


@dataclass(slots=True)
class IdaSessionRecord:
    session_id: str
    source: str
    streamable_http_url: str
    host: str
    port: int | None = None
    pid: int | None = None
    idb_path: str | None = None
    input_path: str | None = None
    module: str | None = None
    sse_url: str | None = None
    config_url: str | None = None
    manifest_path: str | None = None
    started_at: str | None = None
    alive: bool = True

    def to_dict(self, *, selected: bool = False) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "source": self.source,
            "alive": self.alive,
            "selected": selected,
            "pid": self.pid,
            "host": self.host,
            "port": self.port,
            "streamable_http_url": self.streamable_http_url,
            "sse_url": self.sse_url,
            "config_url": self.config_url,
            "idb_path": self.idb_path,
            "input_path": self.input_path,
            "module": self.module,
            "manifest_path": self.manifest_path,
            "started_at": self.started_at,
        }


def session_from_mapping(
    payload: dict[str, Any],
    *,
    source: str,
    manifest_path: str | None = None,
) -> IdaSessionRecord:
    url = str(payload.get("streamable_http_url") or "").strip()
    if not url:
        raise ValueError("streamable_http_url is required")

    parsed = urlparse(url)
    host = str(payload.get("host") or parsed.hostname or "127.0.0.1")
    port = payload.get("port")
    if port is None:
        port = parsed.port
    if port is not None:
        port = int(port)

    pid = payload.get("pid")
    pid = int(pid) if pid is not None else None

    record = IdaSessionRecord(
        session_id=build_session_id(
            module=payload.get("module"),
            idb_path=payload.get("idb_path"),
            pid=pid,
            port=port,
        ),
        source=source,
        streamable_http_url=url,
        host=host,
        port=port,
        pid=pid,
        idb_path=payload.get("idb_path"),
        input_path=payload.get("input_path"),
        module=payload.get("module"),
        sse_url=payload.get("sse_url"),
        config_url=payload.get("config_url"),
        manifest_path=manifest_path,
        started_at=payload.get("started_at"),
        alive=bool(payload.get("alive", True)),
    )
    return record


def load_manifest(path: Path) -> IdaSessionRecord | None:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None

    try:
        return session_from_mapping(payload, source="manifest", manifest_path=str(path))
    except (TypeError, ValueError):
        return None
