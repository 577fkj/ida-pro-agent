import ctypes
import os
from pathlib import Path
import runpy
import sys
import unittest
from unittest.mock import Mock, patch


class DockerTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "linux" and os.getenv("IDA_PRO_AGENT_TEST_INSTALL_DIR"),
                         "Requires a Linux IDA installation")
    def test_ida_http_library_is_available(self) -> None:
        library = ctypes.CDLL("libcurl.so.4")
        self.assertIsNotNone(library.curl_easy_init)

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
