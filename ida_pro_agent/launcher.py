from __future__ import annotations

import os
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Iterable

from .config import IdaAgentConfig
from .files import resolve_file_path


def ensure_idb_output_path(output_path: str | Path) -> Path:
    candidate = resolve_file_path(output_path)
    if candidate.suffix.lower() not in {".i64", ".idb"}:
        raise ValueError("output_path must end in .i64 or .idb.")
    return candidate


def default_manifest_path(idb_path: Path) -> Path:
    return idb_path.with_name(idb_path.name + ".mcp.json")


def default_log_path(idb_path: Path, suffix: str) -> Path:
    return idb_path.with_name(f"{idb_path.name}.{suffix}.log")


def build_create_idb_commands(
    config: IdaAgentConfig,
    *,
    input_path: Path,
    output_path: Path,
    log_path: Path,
) -> list[list[str]]:
    commands = [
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
    return commands[:1] if config.headless else commands


def create_idb(
    config: IdaAgentConfig,
    *,
    input_path: str | Path,
    output_path: str | Path,
    overwrite: bool = False,
    timeout_sec: float | None = None,
) -> dict[str, Any]:
    binary_path = resolve_file_path(input_path)
    if not binary_path.is_file():
        raise FileNotFoundError(f"Input file was not found: {binary_path}")

    idb_path = ensure_idb_output_path(output_path)
    if idb_path == binary_path or (idb_path.exists() and idb_path.samefile(binary_path)):
        raise ValueError("input_path and output_path must refer to different files.")
    if timeout_sec is not None and timeout_sec <= 0:
        raise ValueError("timeout_sec must be positive.")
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
    with tempfile.TemporaryDirectory(prefix=".ida-create-", dir=idb_path.parent) as staging:
        staged_path = Path(staging) / idb_path.name
        for command in build_create_idb_commands(
            config,
            input_path=binary_path,
            output_path=staged_path,
            log_path=log_path,
        ):
            if staged_path.exists():
                staged_path.unlink()
            started_at = time.time()
            try:
                result = subprocess.run(
                    command,
                    cwd=str(config.ida_install_dir),
                    capture_output=True,
                    text=True,
                    timeout=timeout_sec,
                    check=False,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                created = result.returncode == 0 and staged_path.is_file()
                attempts.append(
                    {
                        "command": command,
                        "returncode": result.returncode,
                        "stdout": result.stdout,
                        "stderr": result.stderr,
                        "duration_sec": round(time.time() - started_at, 3),
                        "created_path": str(idb_path) if created else None,
                    }
                )
                if created:
                    if overwrite:
                        staged_path.replace(idb_path)
                    else:
                        os.link(staged_path, idb_path)
                    return {
                        "ok": True,
                        "created": True,
                        "reused_existing": False,
                        "input_path": str(binary_path),
                        "idb_path": str(idb_path),
                        "log_path": str(log_path),
                        "attempts": attempts,
                    }
            except subprocess.TimeoutExpired as exc:
                attempts.append(
                    {
                        "command": command,
                        "returncode": None,
                        "stdout": exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else exc.stdout,
                        "stderr": exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else exc.stderr,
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
    database_path = resolve_file_path(idb_path)
    if not database_path.is_file():
        raise FileNotFoundError(f"IDB file was not found: {database_path}")
    if database_path.suffix.lower() not in {".i64", ".idb"}:
        raise ValueError("idb_path must end in .i64 or .idb.")
    if not 1 <= port <= port + port_span <= 65535:
        raise ValueError("The IDA port range must be between 1 and 65535.")

    components = [
        path for suffix in (".id0", ".id1", ".id2", ".nam", ".til")
        if (path := database_path.with_suffix(suffix)).is_file()
    ]
    recovery_backup_path = None
    if components:
        recovery_backup_path = Path(tempfile.mkdtemp(
            prefix=f"{database_path.name}.recovery-", dir=database_path.parent,
        ))
        # Autonomous startup restores the packed database and discards unpacked changes.
        for path in (database_path, *components):
            shutil.copy2(path, recovery_backup_path / path.name)

    manifest_path = default_manifest_path(database_path)
    log_path = default_log_path(database_path, "launch")
    env = os.environ.copy()
    env["IDA_PRO_AGENT_HOST"] = host
    env["IDA_PRO_AGENT_PORT"] = str(port)
    env["IDA_PRO_AGENT_PORT_SPAN"] = str(port_span)
    env["IDA_PRO_AGENT_MANIFEST_PATH"] = str(manifest_path)
    env["IDA_PRO_AGENT_HEADLESS"] = "1" if config.headless else "0"

    command = [
        str(config.idat_exe if config.headless else config.ida_exe),
        *(["-A"] if config.headless or components else []),
        f"-L{log_path}",
        f"-S{config.autorun_script}",
        str(database_path),
    ]
    popen_kwargs: dict[str, Any] = {
        "cwd": str(config.ida_install_dir),
        "env": env,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
    }
    if os.name == "nt":
        creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        if config.headless:
            creationflags |= getattr(subprocess, "CREATE_NO_WINDOW", 0)
        popen_kwargs["creationflags"] = creationflags
    else:
        popen_kwargs["start_new_session"] = True
    process = subprocess.Popen(command, **popen_kwargs)
    return {
        "pid": process.pid,
        "command": command,
        "idb_path": str(database_path),
        "manifest_path": str(manifest_path),
        "log_path": str(log_path),
        "recovery_backup_path": str(recovery_backup_path) if recovery_backup_path else None,
    }


def is_pid_running(pid: int | None) -> bool:
    if pid is None or pid <= 0:
        return False
    try:
        if os.name == "nt":
            import ctypes
            from ctypes import wintypes

            kernel32 = ctypes.windll.kernel32
            kernel32.OpenProcess.restype = wintypes.HANDLE
            kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            handle = kernel32.OpenProcess(0x00100000, False, pid)
            if not handle:
                return False
            try:
                return kernel32.WaitForSingleObject(handle, 0) == 0x102
            finally:
                kernel32.CloseHandle(handle)
        try:
            exited, _ = os.waitpid(pid, os.WNOHANG)
            if exited:
                return False
        except ChildProcessError:
            pass
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def terminate_process(pid: int, *, force: bool = False) -> dict[str, Any]:
    if os.name != "nt":
        def send(sig: int) -> None:
            try:
                os.killpg(pid, sig)
            except (AttributeError, ProcessLookupError):
                try:
                    os.kill(pid, sig)
                except ProcessLookupError:
                    pass

        send(signal.SIGTERM)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and is_pid_running(pid):
            time.sleep(0.1)
        if is_pid_running(pid) and force:
            send(signal.SIGKILL)
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and is_pid_running(pid):
                time.sleep(0.1)
        return {"ok": not is_pid_running(pid), "pid": pid, "force": force}

    graceful = subprocess.run(
        ["taskkill", "/PID", str(pid), "/T"],
        capture_output=True,
        text=True,
        check=False,
    )
    time.sleep(0.5)
    running = is_pid_running(pid)
    if not running or not force:
        return {
            "ok": not running,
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
        "ok": not is_pid_running(pid),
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
