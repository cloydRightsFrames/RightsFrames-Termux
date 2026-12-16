import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

class GoldenVectorTests(unittest.TestCase):
    def run_verifier(self, bundle):
        return subprocess.run(
            [sys.executable, "-m", "verifier.rf_verify", str(bundle)],
            cwd=ROOT, capture_output=True, text=True, timeout=15
        )

    def test_rejects_non_zip_input(self):
        with tempfile.TemporaryDirectory() as directory:
            bad = Path(directory) / "not-a-bundle.zip"
            bad.write_text('{"schema_version":"invalid"}', encoding="utf-8")
            result = self.run_verifier(bad)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("cannot read bundle", result.stdout + result.stderr)

    def test_rejects_tampered_input(self):
        with tempfile.TemporaryDirectory() as directory:
            bad = Path(directory) / "tampered.zip"
            bad.write_bytes(b"PK\\x03\\x04CORRUPTED")
            result = self.run_verifier(bad)
            self.assertNotEqual(result.returncode, 0)

if __name__ == "__main__":
    unittest.main()
