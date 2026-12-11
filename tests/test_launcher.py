from __future__ import annotations

import os
import signal
import sys
import time
import uuid
import unittest
import subprocess
import tempfile
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

from ida_pro_agent.config import IdaAgentConfig
from ida_pro_agent.launcher import build_create_idb_commands, create_idb, ensure_idb_output_path, is_pid_running, launch_ida, terminate_process


TEST_TEMP_ROOT = Path(__file__).resolve().parent.parent / ".tmp-tests"
TEST_TEMP_ROOT.mkdir(parents=True, exist_ok=True)


class LauncherTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.config = IdaAgentConfig(
            ida_install_dir=self.root,
            ida_exe=self.root / "ida.exe",
            idat_exe=self.root / "idat.exe",
            autorun_script=self.root / "autorun.py",
        )
        self.binary = self.root / "input.bin"
        self.binary.write_bytes(b"input")
        self.output = self.root / "数据库 files" / "sample.i64"

    def test_ensure_idb_output_path_preserves_explicit_path(self) -> None:
        temp_dir = TEST_TEMP_ROOT / f"launcher-{uuid.uuid4().hex}"
        temp_dir.mkdir(parents=True, exist_ok=True)
        input_path = temp_dir / "sample.bin"
        input_path.write_bytes(b"test")
        output = ensure_idb_output_path(temp_dir / "sample.i64")
        self.assertEqual(output.suffix.lower(), ".i64")
        self.assertEqual(output.name, "sample.i64")

    def test_build_create_idb_commands_uses_expected_switches(self) -> None:
        root = TEST_TEMP_ROOT / f"launcher-{uuid.uuid4().hex}"
        root.mkdir(parents=True, exist_ok=True)
        config = IdaAgentConfig(
            ida_install_dir=root,
            ida_exe=root / "ida.exe",
            idat_exe=root / "idat.exe",
            autorun_script=root / "autorun.py",
        )
        commands = build_create_idb_commands(
            config,
            input_path=root / "input.bin",
            output_path=root / "output.i64",
            log_path=root / "create.log",
        )
        self.assertEqual(len(commands), 2)
        for command in commands:
            self.assertIn("-A", command)
            self.assertIn("-B", command)
            self.assertTrue(any(item.startswith("-o") for item in command))
            self.assertTrue(any(item.startswith("-L") for item in command))

    def test_output_path_requires_absolute_path_and_database_suffix(self) -> None:
        for path in ("relative.i64", str(self.root / "sample.bin")):
            with self.subTest(path=path), self.assertRaises(ValueError):
                ensure_idb_output_path(path)

    def test_headless_creation_only_uses_idat(self) -> None:
        commands = build_create_idb_commands(replace(self.config, headless=True), input_path=self.binary,
                                             output_path=self.output, log_path=self.root / "create.log")
        self.assertEqual(len(commands), 1)
        self.assertEqual(commands[0][0], str(self.config.idat_exe))

    def test_creation_saves_to_requested_path(self) -> None:
        def run(command: list[str], **kwargs) -> subprocess.CompletedProcess:
            self.assertIsNone(kwargs["timeout"])
            path = Path(next(item[2:] for item in command if item.startswith("-o")))
            path.write_bytes(b"database")
            return subprocess.CompletedProcess(command, 0, "", "")

        with patch("ida_pro_agent.launcher.subprocess.run", side_effect=run):
            result = create_idb(self.config, input_path=self.binary, output_path=self.output)
        self.assertTrue(result["created"])
        self.assertEqual(result["idb_path"], str(self.output))
        self.assertEqual(self.output.read_bytes(), b"database")
        self.assertEqual(self.binary.read_bytes(), b"input")

    def test_failed_overwrite_preserves_existing_database(self) -> None:
        self.output.parent.mkdir()
        self.output.write_bytes(b"original")
        failed = subprocess.CompletedProcess([], 1, "", "failed")
        with patch("ida_pro_agent.launcher.subprocess.run", return_value=failed):
            result = create_idb(self.config, input_path=self.binary, output_path=self.output, overwrite=True)
        self.assertFalse(result["ok"])
        self.assertEqual(self.output.read_bytes(), b"original")

    def test_successful_overwrite_preserves_other_database_extension(self) -> None:
        self.output.parent.mkdir()
        self.output.write_bytes(b"original")
        other = self.output.with_suffix(".idb")
        other.write_bytes(b"other database")

        def run(command: list[str], **kwargs) -> subprocess.CompletedProcess:
            Path(next(item[2:] for item in command if item.startswith("-o"))).write_bytes(b"new")
            return subprocess.CompletedProcess(command, 0, "", "")

        with patch("ida_pro_agent.launcher.subprocess.run", side_effect=run):
            result = create_idb(self.config, input_path=self.binary, output_path=self.output, overwrite=True)
        self.assertTrue(result["ok"])
        self.assertEqual(self.output.read_bytes(), b"new")
        self.assertEqual(other.read_bytes(), b"other database")

    def test_failed_process_cannot_publish_partial_database(self) -> None:
        def run(command: list[str], **kwargs) -> subprocess.CompletedProcess:
            Path(next(item[2:] for item in command if item.startswith("-o"))).write_bytes(b"partial")
            return subprocess.CompletedProcess(command, 1, "", "failed")

        with patch("ida_pro_agent.launcher.subprocess.run", side_effect=run):
            result = create_idb(self.config, input_path=self.binary, output_path=self.output)
        self.assertFalse(result["ok"])
        self.assertFalse(self.output.exists())

    def test_timeout_preserves_existing_database_and_returns_text(self) -> None:
        self.output.parent.mkdir()
        self.output.write_bytes(b"original")
        timeout = subprocess.TimeoutExpired([], 1, output=b"progress", stderr=b"timeout")
        with patch("ida_pro_agent.launcher.subprocess.run", side_effect=timeout):
            result = create_idb(self.config, input_path=self.binary, output_path=self.output,
                                overwrite=True, timeout_sec=1)
        self.assertFalse(result["ok"])
        self.assertEqual(result["attempts"][0]["stdout"], "progress")
        self.assertEqual(self.output.read_bytes(), b"original")

    def test_input_cannot_be_overwritten(self) -> None:
        source = self.root / "source.i64"
        source.write_bytes(b"original")
        with self.assertRaises(ValueError):
            create_idb(self.config, input_path=source, output_path=source, overwrite=True)
        self.assertEqual(source.read_bytes(), b"original")

    def test_launch_uses_explicit_path_and_separate_standard_streams(self) -> None:
        self.output.parent.mkdir()
        self.output.write_bytes(b"database")
        with patch("ida_pro_agent.launcher.subprocess.Popen", return_value=Mock(pid=42)) as popen:
            result = launch_ida(self.config, idb_path=self.output, host="127.0.0.1", port=14000, port_span=10)
        self.assertEqual(result["idb_path"], str(self.output))
        self.assertEqual(popen.call_args.args[0][-1], str(self.output))
        self.assertNotIn("-A", popen.call_args.args[0])
        self.assertIsNone(result["recovery_backup_path"])
        for stream in ("stdin", "stdout", "stderr"):
            self.assertEqual(popen.call_args.kwargs[stream], subprocess.DEVNULL)
        self.assertEqual(popen.call_args.kwargs["env"]["IDA_PRO_AGENT_PORT"], "14000")

    def test_launch_preserves_unpacked_database_before_autonomous_startup(self) -> None:
        self.output.parent.mkdir()
        for extension in (".i64", ".idb"):
            for headless in (False, True):
                with self.subTest(extension=extension, headless=headless):
                    database = self.output.with_name(f"sample-{headless}{extension}")
                    database.write_bytes(b"saved database")
                    components = [database.with_suffix(suffix) for suffix in
                                  (".id0", ".id1", ".id2", ".nam", ".til")]
                    for path in components:
                        path.write_bytes(path.suffix.encode())
                    unrelated = database.parent / "other.id0"
                    unrelated.write_bytes(b"unrelated")

                    def start(command, **kwargs):
                        self.assertIn("-A", command)
                        backups = list(database.parent.glob(f"{database.name}.recovery-*"))
                        self.assertEqual(len(backups), 1)
                        backup = backups[0]
                        for path in (database, *components):
                            self.assertEqual((backup / path.name).read_bytes(), path.read_bytes())
                        self.assertFalse((backup / unrelated.name).exists())
                        return Mock(pid=42)

                    with patch("ida_pro_agent.launcher.subprocess.Popen", side_effect=start):
                        result = launch_ida(replace(self.config, headless=headless), idb_path=database,
                                            host="127.0.0.1", port=14000, port_span=0)
                    self.assertTrue(Path(result["recovery_backup_path"]).is_dir())
                    self.assertEqual(unrelated.read_bytes(), b"unrelated")

    def test_failed_recovery_backup_prevents_launch_and_preserves_files(self) -> None:
        self.output.parent.mkdir()
        self.output.write_bytes(b"saved database")
        component = self.output.with_suffix(".id0")
        component.write_bytes(b"unsaved changes")
        with (patch("ida_pro_agent.launcher.shutil.copy2", side_effect=PermissionError("backup failed")),
              patch("ida_pro_agent.launcher.subprocess.Popen") as popen):
            with self.assertRaises(PermissionError):
                launch_ida(self.config, idb_path=self.output, host="127.0.0.1", port=14000, port_span=0)
        popen.assert_not_called()
        self.assertEqual(self.output.read_bytes(), b"saved database")
        self.assertEqual(component.read_bytes(), b"unsaved changes")

    def test_headless_launch_uses_idat(self) -> None:
        self.output.parent.mkdir()
        self.output.write_bytes(b"database")
        with patch("ida_pro_agent.launcher.subprocess.Popen", return_value=Mock(pid=42)) as popen:
            launch_ida(replace(self.config, headless=True), idb_path=self.output,
                       host="127.0.0.1", port=14000, port_span=0)
        self.assertEqual(popen.call_args.args[0][0], str(self.config.idat_exe))
        self.assertIn("-A", popen.call_args.args[0])
        if os.name == "nt":
            self.assertEqual(popen.call_args.kwargs["creationflags"] & subprocess.CREATE_NO_WINDOW,
                             subprocess.CREATE_NO_WINDOW)
        else:
            self.assertTrue(popen.call_args.kwargs["start_new_session"])
            self.assertNotIn("creationflags", popen.call_args.kwargs)
        self.assertEqual(popen.call_args.kwargs["env"]["IDA_PRO_AGENT_HEADLESS"], "1")

    def test_exited_process_is_not_running_while_handle_is_retained(self) -> None:
        import sys

        process = subprocess.Popen([sys.executable, "-c", "pass"])
        process.wait(timeout=10)
        self.assertFalse(is_pid_running(process.pid))

    @unittest.skipUnless(os.name == "nt", "Windows process termination")
    def test_termination_respects_force_false(self) -> None:
        with (patch("ida_pro_agent.launcher.subprocess.run") as run,
              patch("ida_pro_agent.launcher.time.sleep"),
              patch("ida_pro_agent.launcher.is_pid_running", return_value=True)):
            result = terminate_process(42, force=False)
        self.assertFalse(result["ok"])
        self.assertEqual(run.call_count, 1)

    @unittest.skipUnless(os.name == "posix", "POSIX process lifecycle")
    def test_exited_child_is_reaped_without_wait(self) -> None:
        process = subprocess.Popen([sys.executable, "-c", "pass"])
        self.addCleanup(process.wait, timeout=10)
        deadline = time.monotonic() + 10
        while is_pid_running(process.pid) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertFalse(is_pid_running(process.pid))

    @unittest.skipUnless(os.name == "posix", "POSIX process termination")
    def test_terminates_posix_process_group(self) -> None:
        process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True)
        self.addCleanup(process.wait, timeout=10)
        self.addCleanup(lambda: os.killpg(process.pid, signal.SIGKILL) if is_pid_running(process.pid) else None)
        self.assertTrue(is_pid_running(process.pid))
        result = terminate_process(process.pid)
        self.assertTrue(result["ok"], result)
        self.assertFalse(is_pid_running(process.pid))

    @unittest.skipUnless(os.name == "posix", "POSIX process termination")
    def test_posix_force_false_does_not_send_sigkill(self) -> None:
        with (patch("ida_pro_agent.launcher.os.killpg") as killpg,
              patch("ida_pro_agent.launcher.time.monotonic", side_effect=[0, 6]),
              patch("ida_pro_agent.launcher.is_pid_running", return_value=True)):
            result = terminate_process(42, force=False)
        killpg.assert_called_once_with(42, signal.SIGTERM)
        self.assertFalse(result["ok"])


if __name__ == "__main__":
    unittest.main()
