# ---------------------------------------------------------------------------
#  Copyright © Kaique Almeida <kaiquedev@outlook.com.br>
#  All rights reserved.
#  Licensed under the Apache License, Version 2.0.
# ---------------------------------------------------------------------------
"""Tests for the decision ledger. Run with: python -m unittest -v"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from vgate.cli import main as cli_main
from vgate.core import Gate
from vgate.ledger import Ledger, load_ledger
from vgate.core import VGateError


class LedgerTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.ledger_path = self.root / "decisions.jsonl"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def write(self, rel: str, content: str) -> Path:
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, "utf-8")
        return p

    def ledger(self, gate=None) -> Ledger:
        return Ledger(self.ledger_path, gate=gate, root=self.root)

    def gate(self) -> Gate:
        return Gate("task", evidence_path=self.root / ".vgate" / "task.json", root=self.root)

    # -- append-only + chain ------------------------------------------------ #
    def test_record_and_verify_standalone(self):
        self.write("a.py", "code\n")
        led = self.ledger()
        led.record(goal="g1", uncertainty="u", check="c", evidence=["a.py"], next="n")
        led.record(goal="g2", uncertainty="u", check="c", evidence=["a.py"])
        report = led.verify()
        self.assertTrue(report.ok, report.summary())
        self.assertEqual(report.entries_checked, 2)

    def test_file_is_append_only_jsonl(self):
        self.write("a", "x")
        led = self.ledger()
        led.record(goal="g1", uncertainty="u", check="c", evidence=["a"])
        led.record(goal="g2", uncertainty="u", check="c", evidence=["a"])
        lines = self.ledger_path.read_text("utf-8").splitlines()
        self.assertEqual(len(lines), 2)
        self.assertEqual(json.loads(lines[0])["seq"], 0)
        self.assertEqual(json.loads(lines[1])["prev_hash"], json.loads(lines[0])["hash"])

    def test_chain_persists_across_instances(self):
        self.write("a", "x")
        self.ledger().record(goal="g1", uncertainty="u", check="c", evidence=["a"])
        led2 = load_ledger(self.ledger_path, root=self.root)
        led2.record(goal="g2", uncertainty="u", check="c", evidence=["a"])
        self.assertEqual(led2.entries[1].prev_hash, led2.entries[0].hash)
        self.assertTrue(led2.verify().ok)

    # -- tamper detection --------------------------------------------------- #
    def test_altered_entry_is_detected(self):
        self.write("a", "x")
        led = self.ledger()
        led.record(goal="original goal", uncertainty="u", check="c", evidence=["a"])
        led.record(goal="g2", uncertainty="u", check="c", evidence=["a"])
        # tamper: rewrite the first entry's goal, keep its old hash
        lines = self.ledger_path.read_text("utf-8").splitlines()
        first = json.loads(lines[0])
        first["goal"] = "forged goal"
        lines[0] = json.dumps(first, sort_keys=True)
        self.ledger_path.write_text("\n".join(lines) + "\n", "utf-8")

        report = load_ledger(self.ledger_path, root=self.root).verify()
        self.assertFalse(report.ok)
        self.assertIn("tampered_entry", {v.kind for v in report.violations})

    def test_removed_entry_breaks_chain(self):
        self.write("a", "x")
        led = self.ledger()
        led.record(goal="g0", uncertainty="u", check="c", evidence=["a"])
        led.record(goal="g1", uncertainty="u", check="c", evidence=["a"])
        led.record(goal="g2", uncertainty="u", check="c", evidence=["a"])
        # drop the middle entry
        lines = self.ledger_path.read_text("utf-8").splitlines()
        del lines[1]
        self.ledger_path.write_text("\n".join(lines) + "\n", "utf-8")

        report = load_ledger(self.ledger_path, root=self.root).verify()
        self.assertFalse(report.ok)
        self.assertIn("broken_chain", {v.kind for v in report.violations})

    # -- evidence liveness -------------------------------------------------- #
    def test_recording_nonexistent_evidence_raises_standalone(self):
        led = self.ledger()
        with self.assertRaises(VGateError):
            led.record(goal="g", uncertainty="u", check="c", evidence=["ghost.py"])

    def test_evidence_deleted_after_record_is_caught(self):
        p = self.write("a", "x")
        led = self.ledger()
        led.record(goal="g", uncertainty="u", check="c", evidence=["a"])
        p.unlink()
        report = led.verify()
        self.assertFalse(report.ok)
        self.assertEqual(report.violations[0].kind, "missing_evidence")

    def test_empty_goal_rejected(self):
        led = self.ledger()
        with self.assertRaises(VGateError):
            led.record(goal="", uncertainty="u", check="c")

    # -- gate integration --------------------------------------------------- #
    def test_gate_requires_evidence_to_be_read(self):
        self.write("a.py", "code\n")
        gate = self.gate()  # a.py NOT read through the gate yet
        led = self.ledger(gate=gate)
        with self.assertRaises(VGateError):
            led.record(goal="g", uncertainty="u", check="c", evidence=["a.py"])
        # once the gate has read it, recording succeeds
        gate.read("a.py")
        led.record(goal="g", uncertainty="u", check="c", evidence=["a.py"])
        self.assertTrue(led.verify().ok)

    def test_gate_staleness_folds_into_ledger_verify(self):
        self.write("a.py", "v1\n")
        gate = self.gate()
        gate.read("a.py")
        led = self.ledger(gate=gate)
        led.record(goal="g", uncertainty="u", check="c", evidence=["a.py"])
        self.assertTrue(led.verify().ok)
        # change the file the decision rests on -> gate audit flags it
        self.write("a.py", "v2 changed\n")
        report = led.verify()
        self.assertFalse(report.ok)
        self.assertIn("stale_source", {v.kind for v in report.violations})


class LedgerCliTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.ledger_path = self.root / "d.jsonl"
        (self.root / "a.py").write_text("code\n", "utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_ledger_verify_clean_exits_zero(self):
        Ledger(self.ledger_path, root=self.root).record(
            goal="g", uncertainty="u", check="c", evidence=["a.py"]
        )
        rc = cli_main(["ledger", str(self.ledger_path), "--root", str(self.root)])
        self.assertEqual(rc, 0)

    def test_ledger_verify_with_gate_catches_stale(self):
        gate = Gate("t", evidence_path=self.root / "ev.json", root=self.root)
        gate.read("a.py")
        Ledger(self.ledger_path, gate=gate, root=self.root).record(
            goal="g", uncertainty="u", check="c", evidence=["a.py"]
        )
        (self.root / "a.py").write_text("tampered\n", "utf-8")
        rc = cli_main(
            ["ledger", str(self.ledger_path), "--root", str(self.root),
             "--gate", str(self.root / "ev.json")]
        )
        self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
