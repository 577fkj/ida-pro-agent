from __future__ import annotations

import json
import os
import uuid
import unittest
from pathlib import Path

from ida_pro_agent.manifests import build_session_id, load_manifest, same_path


TEST_TEMP_ROOT = Path(__file__).resolve().parent.parent / ".tmp-tests"
TEST_TEMP_ROOT.mkdir(parents=True, exist_ok=True)


class ManifestTests(unittest.TestCase):
    def test_build_session_id_uses_module_pid_and_port(self) -> None:
        session_id = build_session_id(
            module="APSSupport",
            idb_path=r"C:\work\APSSupport.i64",
            pid=123,
            port=13337,
        )
        self.assertEqual(session_id, "apssupport-123-13337")

    def test_load_manifest_reads_expected_fields(self) -> None:
        temp_dir = TEST_TEMP_ROOT / f"manifest-{uuid.uuid4().hex}"
        temp_dir.mkdir(parents=True, exist_ok=True)
        manifest_path = temp_dir / "sample.i64.mcp.json"
        manifest_path.write_text(
            json.dumps(
                {
                    "pid": 42,
                    "host": "127.0.0.1",
                    "port": 13337,
                    "streamable_http_url": "http://127.0.0.1:13337/mcp",
                    "idb_path": r"C:\work\sample.i64",
                    "input_path": r"C:\work\sample.bin",
                    "module": "sample",
                }
            ),
            encoding="utf-8",
        )
        manifest = load_manifest(manifest_path)
        assert manifest is not None
        self.assertEqual(manifest.pid, 42)
        self.assertEqual(manifest.port, 13337)
        self.assertEqual(manifest.module, "sample")

    def test_same_path_handles_case_differences(self) -> None:
        self.assertEqual(same_path("/Work/A.i64", "/work/a.i64"), os.name == "nt")


if __name__ == "__main__":
    unittest.main()
