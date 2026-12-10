from __future__ import annotations

import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from ida_pro_agent.config import IdaAgentConfig
from ida_pro_agent.jobs import IdaCreateJobs


class CreateJobTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        config = IdaAgentConfig(
            ida_install_dir=self.root, ida_exe=self.root / "ida.exe",
            idat_exe=self.root / "idat.exe", autorun_script=self.root / "autorun.py",
        )
        self.jobs = IdaCreateJobs(config)
        self.addCleanup(self.jobs.close)

    def submit(self, name: str = "sample") -> dict:
        return self.jobs.submit(input_path=self.root / f"{name}.bin", output_path=self.root / f"{name}.i64",
                                overwrite=False, timeout_sec=None)

    def wait_finished(self, job_id: str) -> dict:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            job = self.jobs.get(job_id)
            if job["status"] in {"completed", "failed"}:
                return job
            time.sleep(0.01)
        self.fail("Creation task did not finish.")

    def test_submission_returns_while_analysis_is_running(self) -> None:
        started, release = threading.Event(), threading.Event()

        def create(*args, **kwargs) -> dict:
            Path(str(kwargs["output_path"]) + ".create.log").write_text("Analyzing functions", encoding="utf-8")
            started.set()
            release.wait(5)
            return {"ok": True, "idb_path": str(kwargs["output_path"])}

        with patch("ida_pro_agent.jobs.create_idb", side_effect=create):
            try:
                submitted = self.submit()
                self.assertEqual(submitted["status"], "queued")
                self.assertTrue(started.wait(2))
                status = self.jobs.get(submitted["job_id"])
                self.assertEqual(status["status"], "running")
                self.assertEqual(status["log_tail"], "Analyzing functions")
                self.assertTrue(self.jobs.is_pending(self.root))
                with self.assertRaisesRegex(ValueError, "already exists"):
                    self.submit()
                queued = self.submit("second")
                self.assertEqual(self.jobs.get(queued["job_id"])["status"], "queued")
            finally:
                release.set()
            completed = self.wait_finished(submitted["job_id"])
            self.assertEqual(completed["status"], "completed")
            self.assertTrue(completed["result"]["ok"])
            self.assertIsNotNone(completed["finished_at"])
            self.wait_finished(queued["job_id"])
        self.assertFalse(self.jobs.is_pending(self.root))

    def test_creation_error_is_reported(self) -> None:
        with patch("ida_pro_agent.jobs.create_idb", side_effect=OSError("IDA could not start")):
            job = self.submit()
            status = self.wait_finished(job["job_id"])
        self.assertEqual(status["status"], "failed")
        self.assertEqual(status["error"], "IDA could not start")

    def test_unsuccessful_result_is_reported(self) -> None:
        with patch("ida_pro_agent.jobs.create_idb", return_value={"ok": False, "attempts": []}):
            job = self.submit()
            status = self.wait_finished(job["job_id"])
        self.assertEqual(status["status"], "failed")
        self.assertFalse(status["result"]["ok"])

    def test_unknown_job_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.jobs.get("unknown")

    def test_progress_log_is_bounded(self) -> None:
        with patch("ida_pro_agent.jobs.create_idb", return_value={"ok": True}):
            job = self.submit()
            self.wait_finished(job["job_id"])
        Path(job["log_path"]).write_bytes(b"a" * 9000 + b"latest")
        status = self.jobs.get(job["job_id"])
        self.assertEqual(len(status["log_tail"]), 8192)
        self.assertTrue(status["log_tail"].endswith("latest"))


if __name__ == "__main__":
    unittest.main()
