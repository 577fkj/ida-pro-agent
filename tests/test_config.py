from __future__ import annotations

import os
import unittest
import uuid
from pathlib import Path

from ida_pro_agent.config import IdaAgentConfig, load_settings


TEST_TEMP_ROOT = Path(__file__).resolve().parent.parent / ".tmp-tests"
TEST_TEMP_ROOT.mkdir(parents=True, exist_ok=True)


class ConfigTests(unittest.TestCase):
    def _create_install_dir(self) -> Path:
        install_dir = TEST_TEMP_ROOT / f"config-install-{uuid.uuid4().hex}"
        install_dir.mkdir(parents=True, exist_ok=True)
        suffix = ".exe" if os.name == "nt" else ""
        (install_dir / f"ida{suffix}").touch()
        (install_dir / f"idat{suffix}").touch()
        return install_dir

    def test_executable_names_match_platform(self) -> None:
        install = self._create_install_dir()
        config = IdaAgentConfig.from_inputs(ida_install_dir=install)
        suffix = ".exe" if os.name == "nt" else ""
        self.assertEqual(config.ida_exe, install / f"ida{suffix}")
        self.assertEqual(config.idat_exe, install / f"idat{suffix}")

    def test_from_inputs_uses_project_autorun_by_default(self) -> None:
        install_dir = self._create_install_dir()
        workspace_root = TEST_TEMP_ROOT / f"config-workspace-{uuid.uuid4().hex}"
        workspace_root.mkdir(parents=True, exist_ok=True)
        config = IdaAgentConfig.from_inputs(
            ida_install_dir=install_dir,
        )
        expected = (Path(__file__).resolve().parent.parent / "ida_pro_agent" / "autorun.py").resolve()
        self.assertEqual(config.autorun_script, expected)

    def test_from_inputs_prefers_explicit_autorun_script(self) -> None:
        install_dir = self._create_install_dir()
        workspace_root = TEST_TEMP_ROOT / f"config-workspace-{uuid.uuid4().hex}"
        workspace_root.mkdir(parents=True, exist_ok=True)
        custom_autorun = workspace_root / "custom_autorun.py"
        custom_autorun.write_text("print('custom')\n", encoding="utf-8")
        config = IdaAgentConfig.from_inputs(
            ida_install_dir=install_dir,
            autorun_script=custom_autorun,
        )
        self.assertEqual(config.autorun_script, custom_autorun.resolve())

    def test_server_defaults_to_headless_and_creates_storage_directory(self) -> None:
        install = self._create_install_dir()
        config = IdaAgentConfig.from_inputs(ida_install_dir=install, server_mode=True, idb_dir=install / "db")
        self.assertTrue(config.headless)
        self.assertTrue(config.idb_dir.is_dir())

    def test_server_can_use_gui(self) -> None:
        install = self._create_install_dir()
        config = IdaAgentConfig.from_inputs(ida_install_dir=install, server_mode=True,
                                           idb_dir=install / "db", headless=False)
        self.assertFalse(config.headless)

    def test_server_requires_storage_configuration(self) -> None:
        with self.assertRaisesRegex(ValueError, "idb_dir"):
            IdaAgentConfig.from_inputs(ida_install_dir=self._create_install_dir(), server_mode=True)

    def test_load_toml(self) -> None:
        directory = self._create_install_dir()
        path = directory / "config.toml"
        path.write_text('[server]\nidb_dir = "./databases"\nheadless = false\n', encoding="utf-8")
        settings, base = load_settings(path, server_mode=True)
        self.assertEqual(base, directory)
        self.assertEqual(settings["server"]["idb_dir"], "./databases")
        self.assertFalse(settings["server"]["headless"])


if __name__ == "__main__":
    unittest.main()
