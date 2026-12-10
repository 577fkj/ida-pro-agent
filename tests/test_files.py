from __future__ import annotations

import base64
import tempfile
import unittest
from pathlib import Path

from ida_pro_agent.files import MAX_CHUNK_SIZE, download_file, upload_file


class FileTransferTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = str(Path(self.temp.name) / "uploads" / "样本.bin")

    def test_upload_and_download_multiple_chunks(self) -> None:
        chunks = [b"\x00\xff\x01" * 200000, b"second chunk"]
        offset = 0
        for chunk in chunks:
            result = upload_file(self.path, base64.b64encode(chunk).decode(), offset=offset)
            offset = result["next_offset"]
        content = bytearray()
        offset = 0
        while True:
            result = download_file(self.path, offset=offset, length=100000)
            content.extend(base64.b64decode(result["data_base64"]))
            offset = result["next_offset"]
            if result["eof"]:
                break
        self.assertEqual(bytes(content), b"".join(chunks))
        self.assertEqual(result["size"], len(content))

    def test_existing_file_requires_overwrite(self) -> None:
        upload_file(self.path, "b2xk")
        with self.assertRaises(FileExistsError):
            upload_file(self.path, "bmV3")
        self.assertEqual(Path(self.path).read_bytes(), b"old")
        upload_file(self.path, "bmV3", overwrite=True)
        self.assertEqual(Path(self.path).read_bytes(), b"new")

    def test_invalid_chunk_does_not_change_existing_file(self) -> None:
        upload_file(self.path, "b2xk")
        for data in ("%%%", "é", base64.b64encode(b"x" * (MAX_CHUNK_SIZE + 1)).decode()):
            with self.subTest(data_length=len(data)), self.assertRaises(ValueError):
                upload_file(self.path, data, overwrite=True)
        self.assertEqual(Path(self.path).read_bytes(), b"old")

    def test_wrong_offset_does_not_change_existing_file(self) -> None:
        upload_file(self.path, "b2xk")
        for offset in (-1, 1, 4):
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                upload_file(self.path, "bmV3", offset=offset)
        self.assertEqual(Path(self.path).read_bytes(), b"old")

    def test_append_requires_existing_file(self) -> None:
        with self.assertRaises(FileNotFoundError):
            upload_file(self.path, "YQ==", offset=1)

    def test_empty_file(self) -> None:
        upload_file(self.path, "")
        result = download_file(self.path)
        self.assertEqual(result["data_base64"], "")
        self.assertEqual(result["size"], 0)
        self.assertTrue(result["eof"])

    def test_maximum_chunk_size(self) -> None:
        content = b"x" * MAX_CHUNK_SIZE
        upload_file(self.path, base64.b64encode(content).decode())
        self.assertEqual(base64.b64decode(download_file(self.path)["data_base64"]), content)

    def test_download_rejects_invalid_ranges(self) -> None:
        upload_file(self.path, "YQ==")
        for arguments in ({"offset": -1}, {"offset": 2}, {"length": 0}, {"length": MAX_CHUNK_SIZE + 1}):
            with self.subTest(arguments=arguments), self.assertRaises(ValueError):
                download_file(self.path, **arguments)

    def test_relative_paths_are_rejected(self) -> None:
        with self.assertRaises(ValueError):
            upload_file("sample.bin", "YQ==")
        with self.assertRaises(ValueError):
            download_file("sample.bin")


if __name__ == "__main__":
    unittest.main()
