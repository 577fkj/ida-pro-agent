from __future__ import annotations

import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from .config import IdaAgentConfig
from .launcher import create_idb, default_log_path


class IdaCreateJobs:
    def __init__(self, config: IdaAgentConfig) -> None:
        self.config = config
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="ida-create")
        self._lock = threading.Lock()
        # shortcut: task history is in memory; persist it when restart recovery is required.
        self._jobs: dict[str, dict[str, Any]] = {}

    def submit(self, *, input_path: Path, output_path: Path, overwrite: bool, timeout_sec: float | None) -> dict[str, Any]:
        job_id = uuid.uuid4().hex
        with self._lock:
            if any(job["idb_path"] == str(output_path) and job["status"] in {"queued", "running"}
                   for job in self._jobs.values()):
                raise ValueError("A database creation task already exists for this output path.")
            job = {
                "job_id": job_id, "status": "queued", "input_path": str(input_path),
                "idb_path": str(output_path), "log_path": str(default_log_path(output_path, "create")),
                "created_at": time.time(), "started_at": None, "finished_at": None,
                "result": None, "error": None,
            }
            self._jobs[job_id] = job
            response = dict(job)
        self._executor.submit(self._run, job_id, input_path, output_path, overwrite, timeout_sec)
        return response

    def _run(self, job_id: str, input_path: Path, output_path: Path, overwrite: bool, timeout_sec: float | None) -> None:
        with self._lock:
            self._jobs[job_id].update(status="running", started_at=time.time())
        try:
            result = create_idb(self.config, input_path=input_path, output_path=output_path,
                                overwrite=overwrite, timeout_sec=timeout_sec)
            update = {"status": "completed" if result["ok"] else "failed", "result": result}
        except Exception as exc:
            update = {"status": "failed", "error": str(exc)}
        with self._lock:
            self._jobs[job_id].update(**update, finished_at=time.time())

    def get(self, job_id: str) -> dict[str, Any]:
        with self._lock:
            if job_id not in self._jobs:
                raise ValueError(f"Unknown database creation task: {job_id}")
            job = dict(self._jobs[job_id])
        started = job["started_at"] or job["created_at"]
        job["elapsed_sec"] = round((job["finished_at"] or time.time()) - started, 3)
        job["log_tail"] = ""
        if job["started_at"] is not None:
            try:
                with Path(job["log_path"]).open("rb") as stream:
                    stream.seek(0, 2)
                    stream.seek(max(0, stream.tell() - 8192))
                    job["log_tail"] = stream.read().decode("utf-8", errors="replace")
            except FileNotFoundError:
                pass
            except OSError as exc:
                job["log_error"] = str(exc)
        return job

    def is_pending(self, path: Path) -> bool:
        with self._lock:
            return any(job["status"] in {"queued", "running"} and (
                Path(job["idb_path"]).is_relative_to(path) or Path(job["input_path"]).is_relative_to(path)
            ) for job in self._jobs.values())

    def close(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)
