from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock, patch


class DockerTests(unittest.TestCase):
    def test_initialization_uses_installed_ida_version(self) -> None:
        script = Path(__file__).resolve().parent.parent / "docker" / "initialize.py"
        for version, key in (("9.5", "EULA 95"), ("10.0", "EULA 100")):
            with self.subTest(version=version):
                registry, ida_pro = Mock(), Mock()
                modules = {
                    "ida_kernwin": Mock(get_kernel_version=Mock(return_value=version)),
                    "ida_registry": registry,
                    "ida_pro": ida_pro,
                }
                with patch.dict("sys.modules", modules):
                    runpy.run_path(str(script))
                registry.reg_write_int.assert_called_once_with(key, 1)
                ida_pro.qexit.assert_called_once_with(0)
