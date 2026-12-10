from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any


def load_settings(path: str | Path | None, *, server_mode: bool) -> tuple[dict[str, Any], Path]:
    selected = Path(path or "ida-pro-agent.toml").expanduser().resolve()
    if path is None and not server_mode:
        return {}, selected.parent
    with selected.open("rb") as stream:
        settings = tomllib.load(stream)
    return settings, selected.parent


DEFAULT_IDA_INSTALL_CANDIDATES = (
    Path(os.getenv("IDA_INSTALL_DIR", "")).expanduser()
    if os.getenv("IDA_INSTALL_DIR")
    else None,
    Path(r"E:\IDA_Pro\IDA9.3"),
)


def _first_existing(paths: tuple[Path | None, ...]) -> Path | None:
    for path in paths:
        if path and path.exists():
            return path
    return None


def _ida_executable(install_dir: Path, name: str) -> Path:
    return install_dir / f"{name}{'.exe' if os.name == 'nt' else ''}"


@dataclass(frozen=True, slots=True)
class IdaAgentConfig:
    ida_install_dir: Path
    ida_exe: Path
    idat_exe: Path
    autorun_script: Path
    server_mode: bool = False
    idb_dir: Path | None = None
    headless: bool = False
    default_host: str = "127.0.0.1"
    default_port: int = 13337
    default_port_span: int = 100
    scan_connect_timeout: float = 0.1
    request_timeout: float = 30.0
    read_timeout: float = 180.0

    @classmethod
    def from_inputs(
        cls,
        *,
        ida_install_dir: str | Path | None = None,
        autorun_script: str | Path | None = None,
        default_host: str = "127.0.0.1",
        default_port: int = 13337,
        default_port_span: int = 100,
        server_mode: bool = False,
        idb_dir: str | Path | None = None,
        headless: bool | None = None,
    ) -> "IdaAgentConfig":
        package_dir = Path(__file__).resolve().parent
        install_dir = Path(ida_install_dir).expanduser().resolve() if ida_install_dir else None
        if install_dir is None:
            install_dir = _first_existing(DEFAULT_IDA_INSTALL_CANDIDATES)
        if install_dir is None:
            raise FileNotFoundError(
                "IDA install directory was not found. "
                "Pass --ida-install-dir or set IDA_INSTALL_DIR."
            )

        ida_exe = _ida_executable(install_dir, "ida")
        idat_exe = _ida_executable(install_dir, "idat")
        package_autorun = package_dir / "autorun.py"
        selected_autorun = Path(autorun_script).expanduser().resolve() if autorun_script else package_autorun.resolve()

        missing = [str(path) for path in (ida_exe, idat_exe, selected_autorun) if not path.exists()]
        if missing:
            raise FileNotFoundError(f"Required files are missing: {', '.join(missing)}")

        storage = Path(idb_dir).expanduser().resolve() if idb_dir else None
        if server_mode:
            if storage is None:
                raise ValueError("Set server.idb_dir in the configuration file.")
            storage.mkdir(parents=True, exist_ok=True)
        if headless is not None and not isinstance(headless, bool):
            raise ValueError("server.headless must be true or false.")

        return cls(
            ida_install_dir=install_dir,
            ida_exe=ida_exe,
            idat_exe=idat_exe,
            autorun_script=selected_autorun,
            server_mode=server_mode,
            idb_dir=storage,
            headless=server_mode if headless is None else headless,
            default_host=default_host,
            default_port=default_port,
            default_port_span=default_port_span,
        )
