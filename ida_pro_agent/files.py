from __future__ import annotations

import base64
import binascii
import threading
from pathlib import Path
from typing import Any


MAX_CHUNK_SIZE = 1024 * 1024
_upload_lock = threading.Lock()


def resolve_file_path(value: str | Path) -> Path:
    path = Path(value).expanduser()
    if not path.is_absolute():
        raise ValueError("An absolute file path on the IDA host is required.")
    return path.resolve()


def upload_file(
    path: str,
    data_base64: str,
    *,
    offset: int = 0,
    overwrite: bool = False,
) -> dict[str, Any]:
    target = resolve_file_path(path)
    if offset < 0:
        raise ValueError("offset must be non-negative.")
    if len(data_base64) > 4 * ((MAX_CHUNK_SIZE + 2) // 3):
        raise ValueError("Upload chunks must not exceed 1 MiB.")
    try:
        data = base64.b64decode(data_base64, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("data_base64 must contain valid Base64 data.") from exc
    if len(data) > MAX_CHUNK_SIZE:
        raise ValueError("Upload chunks must not exceed 1 MiB.")
    with _upload_lock:
        if offset == 0:
            target.parent.mkdir(parents=True, exist_ok=True)
            mode = "wb" if overwrite else "xb"
        else:
            mode = "r+b"
        with target.open(mode) as stream:
            stream.seek(0, 2)
            if stream.tell() != offset:
                raise ValueError("offset must equal the current file size.")
            stream.write(data)
    return {"path": str(target), "bytes_written": len(data), "next_offset": offset + len(data)}


def download_file(path: str, *, offset: int = 0, length: int = MAX_CHUNK_SIZE) -> dict[str, Any]:
    target = resolve_file_path(path)
    if offset < 0 or not 1 <= length <= MAX_CHUNK_SIZE:
        raise ValueError("offset must be non-negative and length must be between 1 and 1048576.")
    with target.open("rb") as stream:
        stream.seek(0, 2)
        size = stream.tell()
        if offset > size:
            raise ValueError("offset exceeds the file size.")
        stream.seek(offset)
        data = stream.read(length)
    return {
        "path": str(target),
        "data_base64": base64.b64encode(data).decode("ascii"),
        "size": size,
        "next_offset": offset + len(data),
        "eof": offset + len(data) >= size,
    }
