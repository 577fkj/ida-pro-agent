from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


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


@dataclass(frozen=True, slots=True)
class IdaAgentConfig:
    workspace_root: Path
    ida_install_dir: Path
    ida_exe: Path
    idat_exe: Path
    autorun_script: Path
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
        workspace_root: str | Path | None = None,
        ida_install_dir: str | Path | None = None,
        autorun_script: str | Path | None = None,
        default_host: str = "127.0.0.1",
        default_port: int = 13337,
        default_port_span: int = 100,
    ) -> "IdaAgentConfig":
        package_dir = Path(__file__).resolve().parent
        root = Path(workspace_root or package_dir.parent).resolve()
        install_dir = Path(ida_install_dir).resolve() if ida_install_dir else None
        if install_dir is None:
            install_dir = _first_existing(DEFAULT_IDA_INSTALL_CANDIDATES)
        if install_dir is None:
            raise FileNotFoundError(
                "IDA install directory was not found. "
                "Pass --ida-install-dir or set IDA_INSTALL_DIR."
            )

        ida_exe = install_dir / "ida.exe"
        idat_exe = install_dir / "idat.exe"
        package_autorun = package_dir / "autorun.py"
        selected_autorun = Path(autorun_script).expanduser().resolve() if autorun_script else package_autorun.resolve()

        missing = [str(path) for path in (ida_exe, idat_exe, selected_autorun) if not path.exists()]
        if missing:
            raise FileNotFoundError(f"Required files are missing: {', '.join(missing)}")

        return cls(
            workspace_root=root,
            ida_install_dir=install_dir,
            ida_exe=ida_exe,
            idat_exe=idat_exe,
            autorun_script=selected_autorun,
            default_host=default_host,
            default_port=default_port,
            default_port_span=default_port_span,
        )
