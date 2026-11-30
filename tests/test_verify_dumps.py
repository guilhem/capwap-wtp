import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "verify_dumps.py"


class DumpVerification(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.first = Path(scratch.name) / "read-1.bin"
        self.second = self.first.with_name("read-2.bin")
        self.data = bytes(65536) + b"end"
        self.first.write_bytes(self.data)
        self.second.write_bytes(self.data)

    def run_tool(self, second=None):
        return subprocess.run(
            [sys.executable, str(TOOL), "--capacity", str(len(self.data)),
             str(self.first), str(second or self.second)],
            capture_output=True, text=True,
        )

    def test_complete_matching_reads(self):
        result = self.run_tool()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertTrue(report["verified"])
        for index, path in enumerate((self.first, self.second)):
            self.assertEqual(report["reads"][index], {
                "file": str(path), "bytes": len(self.data),
                "sha256": hashlib.sha256(self.data).hexdigest(),
            })

    def test_mismatch_truncation_and_uniform_reads(self):
        for first, second in (
            (self.data, self.data[:-1] + b"x"),
            (self.data[:-1], self.data[:-1]),
            (b"\xff" * len(self.data), b"\xff" * len(self.data)),
        ):
            with self.subTest():
                self.first.write_bytes(first)
                self.second.write_bytes(second)
                result = self.run_tool()
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertFalse(json.loads(result.stdout)["verified"])

    def test_alias_of_first_read(self):
        alias = self.first.with_name("alias")
        os.link(self.first, alias)
        result = self.run_tool(alias)
        self.assertEqual(result.returncode, 1)
        self.assertFalse(json.loads(result.stdout)["verified"])

    def test_missing_or_nonregular_input(self):
        for second in (self.first.with_name("absent"), self.first.parent):
            with self.subTest(second=second):
                result = self.run_tool(second)
                self.assertEqual(result.returncode, 2)
                self.assertFalse(result.stdout)


if __name__ == "__main__":
    unittest.main()
