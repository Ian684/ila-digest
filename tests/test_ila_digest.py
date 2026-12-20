"""Unit tests for ila-digest."""

from __future__ import annotations

import unittest
from pathlib import Path

from ila_digest.cli import main
from ila_digest.decoder import analyze_ila_csv

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


class TestIlaDigest(unittest.TestCase):
    def test_clean_capture_passes_strict(self) -> None:
        res = analyze_ila_csv(EXAMPLES / "clean_axis.csv")
        self.assertEqual(res["status"], "pass")
        self.assertEqual(res["metrics"]["beats"], 6)
        self.assertEqual(res["metrics"]["packets"], 2)
        self.assertEqual(main(["decode", str(EXAMPLES / "clean_axis.csv"), "--strict"]), 0)

    def test_buggy_capture_detects_violations_and_stall(self) -> None:
        res = analyze_ila_csv(EXAMPLES / "buggy_stall_axis.csv", max_stall_cycles=4)
        codes = {f["code"] for f in res["findings"]}
        self.assertIn("ILA_TVALID_DROP", codes)
        self.assertIn("ILA_TDATA_MUTATED", codes)
        self.assertIn("ILA_BACKPRESSURE_STALL", codes)
        self.assertIn("ILA_MISSING_TLAST", codes)
        self.assertEqual(main(["decode", str(EXAMPLES / "buggy_stall_axis.csv"), "--strict"]), 1)


if __name__ == "__main__":
    unittest.main()
