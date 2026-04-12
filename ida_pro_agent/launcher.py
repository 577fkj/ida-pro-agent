from __future__ import annotations

import os
import re
import socket
import subprocess
import time
from pathlib import Path
from typing import Any, Iterable

from .config import IdaAgentConfig


def ensure_idb_output_path(input_path: Path, output_path: str | Path | None) -> Path:
    if output_path:
        candidate = Path(output_path).expanduser().resolve()
    else:
        candidate = input_path.with_suffix(".i64")

    if candidate.suffix.lower() not in {".i64", ".idb"}:
        candidate = candidate.with_suffix(".i64")
    return candidate


def default_manifest_path(idb_path: Path) -> Path:
    return idb_path.with_name(idb_path.name + ".mcp.json")


def default_log_path(idb_path: Path, suffix: str) -> Path:
    return idb_path.with_name(f"{idb_path.name}.{suffix}.log")


def find_created_database(expected_path: Path) -> Path | None:
    candidates = [expected_path]
    if expected_path.suffix.lower() not in {".i64", ".idb"}:
        candidates.append(expected_path.with_suffix(".i64"))
        candidates.append(expected_path.with_suffix(".idb"))
    else:
        other_suffix = ".idb" if expected_path.suffix.lower() == ".i64" else ".i64"
        candidates.append(expected_path.with_suffix(other_suffix))

    for candidate in candidates:
        if candidate.exists():
            return candidate.resolve()
    return None


def build_create_idb_commands(
    config: IdaAgentConfig,
    *,
    input_path: Path,
    output_path: Path,
    log_path: Path,
) -> list[list[str]]:
    return [
        [
            str(config.idat_exe),
            "-A",
            "-B",
            f"-L{log_path}",
            f"-o{output_path}",
            str(input_path),
        ],
        [
            str(config.ida_exe),
            "-A",
            "-B",
            f"-L{log_path}",
            f"-o{output_path}",
            str(input_path),
        ],
    ]


def create_idb(
    config: IdaAgentConfig,
    *,
    input_path: str | Path,
    output_path: str | Path | None = None,
    overwrite: bool = False,
    timeout_sec: float = 900.0,
) -> dict[str, Any]:
    binary_path = Path(input_path).expanduser().resolve()
    if not binary_path.exists():
        raise FileNotFoundError(f"Input file was not found: {binary_path}")

    idb_path = ensure_idb_output_path(binary_path, output_path)
    log_path = default_log_path(idb_path, "create")
    log_path.parent.mkdir(parents=True, exist_ok=True)

    if idb_path.exists() and not overwrite:
        return {
            "ok": True,
            "created": False,
            "reused_existing": True,
            "input_path": str(binary_path),
            "idb_path": str(idb_path),
            "log_path": str(log_path),
            "attempts": [],
        }

    attempts: list[dict[str, Any]] = []
    if overwrite:
        for candidate in {idb_path, idb_path.with_suffix(".idb"), idb_path.with_suffix(".i64")}:
            if candidate.exists():
                candidate.unlink()

    for command in build_create_idb_commands(
        config,
        input_path=binary_path,
        output_path=idb_path,
        log_path=log_path,
    ):
        started_at = time.time()
        try:
            result = subprocess.run(
                command,
                cwd=str(config.ida_install_dir),
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                check=False,
            )
            created_path = find_created_database(idb_path)
            attempts.append(
                {
                    "command": command,
                    "returncode": result.returncode,
                    "stdout": result.stdout,
                    "stderr": result.stderr,
                    "duration_sec": round(time.time() - started_at, 3),
                    "created_path": str(created_path) if created_path else None,
                }
            )
            if created_path is not None:
                return {
                    "ok": True,
                    "created": True,
                    "reused_existing": False,
                    "input_path": str(binary_path),
                    "idb_path": str(created_path),
                    "log_path": str(log_path),
                    "attempts": attempts,
                }
        except subprocess.TimeoutExpired as exc:
            attempts.append(
                {
                    "command": command,
                    "returncode": None,
                    "stdout": exc.stdout,
                    "stderr": exc.stderr,
                    "duration_sec": round(time.time() - started_at, 3),
                    "created_path": None,
                    "error": f"Timed out after {timeout_sec} seconds",
                }
            )

    return {
        "ok": False,
        "created": False,
        "reused_existing": False,
        "input_path": str(binary_path),
        "idb_path": str(idb_path),
        "log_path": str(log_path),
        "attempts": attempts,
    }


def launch_ida(
    config: IdaAgentConfig,
    *,
    idb_path: str | Path,
    host: str,
    port: int,
    port_span: int,
) -> dict[str, Any]:
    database_path = Path(idb_path).expanduser().resolve()
    if not database_path.exists():
        raise FileNotFoundError(f"IDB file was not found: {database_path}")

    manifest_path = default_manifest_path(database_path)
    log_path = default_log_path(database_path, "launch")
    env = os.environ.copy()
    env["IDA_PRO_AGENT_HOST"] = host
    env["IDA_PRO_AGENT_PORT"] = str(port)
    env["IDA_PRO_AGENT_PORT_SPAN"] = str(port_span)
    env["IDA_PRO_AGENT_MANIFEST_PATH"] = str(manifest_path)

    command = [
        str(config.ida_exe),
        f"-L{log_path}",
        f"-S{config.autorun_script}",
        str(database_path),
    ]
    creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    process = subprocess.Popen(
        command,
        cwd=str(config.ida_install_dir),
        env=env,
        creationflags=creationflags,
    )
    return {
        "pid": process.pid,
        "command": command,
        "idb_path": str(database_path),
        "manifest_path": str(manifest_path),
        "log_path": str(log_path),
    }


def is_pid_running(pid: int | None) -> bool:
    if pid is None or pid <= 0:
        return False
    try:
        if os.name == "nt":
            import ctypes

            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(0x1000, 0, pid)
            if not handle:
                return False
            kernel32.CloseHandle(handle)
            return True
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def terminate_process(pid: int, *, force: bool = False) -> dict[str, Any]:
    graceful = subprocess.run(
        ["taskkill", "/PID", str(pid), "/T"],
        capture_output=True,
        text=True,
        check=False,
    )
    time.sleep(0.5)
    if not force and not is_pid_running(pid):
        return {
            "ok": True,
            "pid": pid,
            "force": False,
            "returncode": graceful.returncode,
            "stdout": graceful.stdout,
            "stderr": graceful.stderr,
        }

    if not is_pid_running(pid):
        return {
            "ok": graceful.returncode == 0,
            "pid": pid,
            "force": False,
            "returncode": graceful.returncode,
            "stdout": graceful.stdout,
            "stderr": graceful.stderr,
        }

    forced = subprocess.run(
        ["taskkill", "/PID", str(pid), "/T", "/F"],
        capture_output=True,
        text=True,
        check=False,
    )
    time.sleep(0.5)
    return {
        "ok": forced.returncode == 0 and not is_pid_running(pid),
        "pid": pid,
        "force": True,
        "returncode": forced.returncode,
        "stdout": forced.stdout,
        "stderr": forced.stderr,
    }


def scan_open_ports(
    host: str,
    *,
    port_start: int,
    port_end: int,
    timeout_sec: float,
) -> list[int]:
    open_ports: list[int] = []
    for port in range(port_start, port_end + 1):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout_sec)
        try:
            if sock.connect_ex((host, port)) == 0:
                open_ports.append(port)
        finally:
            sock.close()
    return open_ports


def listening_pids_by_ports(ports: Iterable[int]) -> dict[int, int]:
    target_ports = {int(port) for port in ports}
    if not target_ports:
        return {}

    if os.name != "nt":
        return {}

    result = subprocess.run(
        ["netstat", "-ano", "-p", "TCP"],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return {}

    mappings: dict[int, int] = {}
    pattern = re.compile(r"^\s*TCP\s+(\S+):(\d+)\s+\S+\s+LISTENING\s+(\d+)\s*$", re.IGNORECASE)
    for line in result.stdout.splitlines():
        match = pattern.match(line)
        if not match:
            continue
        port = int(match.group(2))
        if port not in target_ports:
            continue
        pid = int(match.group(3))
        mappings[port] = pid
    return mappings
