import json
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from blastradius import analyze_diff, build_receipt  # noqa: E402

HERE = os.path.dirname(__file__)
SAFE = os.path.abspath(os.path.join(HERE, "..", "examples", "safe.diff"))
RISKY = os.path.abspath(os.path.join(HERE, "..", "examples", "risky.diff"))


def read(p):
    with open(p, "r", encoding="utf-8") as fh:
        return fh.read()


class TestRisky(unittest.TestCase):
    def setUp(self):
        self.r = analyze_diff(read(RISKY))
        self.factors = " ".join(self.r["factors"])

    def test_severity_critical(self):
        self.assertEqual(self.r["severity"], "critical")

    def test_three_files(self):
        self.assertEqual(self.r["stats"]["files_changed"], 3)

    def test_auth_flagged(self):
        self.assertIn("authentication", self.factors)

    def test_secret_flagged(self):
        self.assertIn("secret committed", self.factors)

    def test_test_deletion_flagged(self):
        self.assertIn("deletes a test file", self.factors)

    def test_dependency_flagged(self):
        self.assertIn("dependency manifest", self.factors)

    def test_receipt_quarantine(self):
        rec = build_receipt(self.r)
        self.assertFalse(rec["verification"]["passed"])
        self.assertTrue(rec["identity"])
        self.assertEqual(rec["blast_radius"]["severity"], "critical")


class TestSafe(unittest.TestCase):
    def setUp(self):
        self.r = analyze_diff(read(SAFE))

    def test_no_signals(self):
        self.assertEqual(self.r["severity"], "info")
        self.assertEqual(self.r["factors"], [])

    def test_local_scope(self):
        self.assertEqual(self.r["scope"], "local")
        self.assertEqual(self.r["stats"]["files_changed"], 1)

    def test_receipt_trustworthy(self):
        rec = build_receipt(self.r)
        self.assertTrue(rec["verification"]["passed"])


class TestSignals(unittest.TestCase):
    def test_inline_secret(self):
        diff = (
            "diff --git a/config.py b/config.py\n"
            "--- a/config.py\n+++ b/config.py\n"
            "@@ -1 +1,2 @@\n key = 1\n+token = \"ghp_abcdefghijklmnopqrstuvwxyz0123\"\n"
        )
        r = analyze_diff(diff)
        self.assertEqual(r["severity"], "critical")

    def test_large_change_raises_scope(self):
        lines = ["diff --git a/f%d.py b/f%d.py\n--- a/f%d.py\n+++ b/f%d.py\n@@ -0,0 +1 @@\n+x=1\n" % (i, i, i, i) for i in range(25)]
        r = analyze_diff("".join(lines))
        self.assertEqual(r["scope"], "global")


class TestCli(unittest.TestCase):
    def _run(self, path, *extra):
        repo = os.path.abspath(os.path.join(HERE, ".."))
        return subprocess.run(
            [sys.executable, "-m", "blastradius", "score", path, *extra],
            capture_output=True, text=True, cwd=repo,
        )

    def test_risky_exit_one(self):
        self.assertEqual(self._run(RISKY).returncode, 1)

    def test_safe_exit_zero(self):
        self.assertEqual(self._run(SAFE).returncode, 0)

    def test_stdin(self):
        repo = os.path.abspath(os.path.join(HERE, ".."))
        proc = subprocess.run(
            [sys.executable, "-m", "blastradius", "score"],
            input=read(RISKY), capture_output=True, text=True, cwd=repo,
        )
        self.assertEqual(proc.returncode, 1)

    def test_receipt_json(self):
        proc = self._run(RISKY, "--receipt")
        data = json.loads(proc.stdout)
        self.assertEqual(data["domain"], "code")


if __name__ == "__main__":
    unittest.main()
