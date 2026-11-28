# ---------------------------------------------------------------------------
#  Copyright © Kaique Almeida <kaiquedev@outlook.com.br>
#  All rights reserved.
#  Licensed under the Apache License, Version 2.0.
# ---------------------------------------------------------------------------
"""Tests for the verification gate. Run with: python -m unittest -v"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from vgate.cli import main as cli_main
from vgate.core import (
    Evidence,
    Fingerprint,
    Gate,
    ShipBlocked,
    VGateError,
    audit_evidence,
    load_evidence,
)


class GateTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.evidence_path = self.root / ".vgate" / "task.json"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def write(self, rel: str, content: str) -> Path:
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, "utf-8")
        return p

    def gate(self) -> Gate:
        return Gate("task", evidence_path=self.evidence_path, root=self.root)

    # -- fingerprints ------------------------------------------------------- #
    def test_fingerprint_is_content_identity(self):
        a = Fingerprint.of(b"hello")
        b = Fingerprint.of(b"hello")
        c = Fingerprint.of(b"world")
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertEqual(a.size, 5)

    # -- happy path --------------------------------------------------------- #
    def test_ship_passes_when_nothing_changed(self):
        self.write("src/api.py", "print('ok')\n")
        gate = self.gate()
        text = gate.read_text("src/api.py")
        self.assertIn("ok", text)
        gate.check("tests", passed=True, detail="42 passed", sources=["src/api.py"])
        report = gate.ship(require=["tests"])
        self.assertTrue(report.ok)
        self.assertEqual(report.sources_checked, 1)
        self.assertEqual(report.checks_checked, 1)

    # -- staleness ---------------------------------------------------------- #
    def test_ship_blocked_when_verified_file_changes(self):
        self.write("src/api.py", "v1\n")
        gate = self.gate()
        gate.read("src/api.py")
        self.write("src/api.py", "v2 — changed after verification\n")
        with self.assertRaises(ShipBlocked) as ctx:
            gate.ship()
        kinds = {v.kind for v in ctx.exception.violations}
        self.assertEqual(kinds, {"stale_source"})

    def test_ship_blocked_when_verified_file_removed(self):
        p = self.write("gone.txt", "data\n")
        gate = self.gate()
        gate.verify("gone.txt")
        p.unlink()
        report = gate.audit()
        self.assertFalse(report.ok)
        self.assertEqual(report.violations[0].kind, "missing_source")

    # -- checks ------------------------------------------------------------- #
    def test_failed_check_blocks(self):
        gate = self.gate()
        gate.check("lint", passed=False, detail="3 errors")
        report = gate.audit()
        self.assertFalse(report.ok)
        self.assertEqual(report.violations[0].kind, "failed_check")

    def test_required_check_absent_blocks(self):
        self.write("f", "x")
        gate = self.gate()
        gate.verify("f")
        with self.assertRaises(ShipBlocked) as ctx:
            gate.ship(require=["security-scan"])
        self.assertEqual(ctx.exception.violations[0].kind, "missing_check")

    def test_check_referencing_unread_source_blocks(self):
        gate = self.gate()
        # claim a check depends on a file we never read/verified
        gate.check("integration", passed=True, sources=["never/read.py"])
        report = gate.audit()
        self.assertFalse(report.ok)
        self.assertEqual(report.violations[0].kind, "unbacked_check")

    # -- persistence -------------------------------------------------------- #
    def test_evidence_persists_across_gate_instances(self):
        self.write("a.py", "content\n")
        g1 = self.gate()
        g1.read("a.py")
        g1.check("build", passed=True)
        # a fresh process re-opening the same evidence file sees it all
        g2 = self.gate()
        self.assertIn("a.py", g2.evidence.sources)
        self.assertIn("build", g2.evidence.checks)
        self.assertTrue(g2.ship().ok)

    def test_evidence_file_is_valid_json_after_each_write(self):
        self.write("a", "1")
        gate = self.gate()
        gate.verify("a")
        loaded = load_evidence(self.evidence_path)
        self.assertEqual(loaded.task, "task")
        self.assertEqual(len(loaded.sources), 1)

    def test_reopening_with_wrong_task_name_raises(self):
        self.write("a", "1")
        self.gate().verify("a")
        with self.assertRaises(VGateError):
            Gate("other-task", evidence_path=self.evidence_path, root=self.root)

    def test_unsupported_schema_version_raises(self):
        self.evidence_path.parent.mkdir(parents=True, exist_ok=True)
        self.evidence_path.write_text(
            json.dumps({"schema_version": 999, "task": "t", "created_at": 0}), "utf-8"
        )
        with self.assertRaises(VGateError):
            load_evidence(self.evidence_path)

    # -- path handling ------------------------------------------------------ #
    def test_absolute_and_relative_paths_name_the_same_source(self):
        self.write("pkg/mod.py", "code\n")
        gate = self.gate()
        gate.read("pkg/mod.py")
        gate.read(str(self.root / "pkg" / "mod.py"))  # absolute form
        self.assertEqual(len(gate.evidence.sources), 1)  # not double-counted

    def test_audit_is_portable_to_a_fresh_root(self):
        # record against one root, replay against a copy -> same relative paths
        self.write("x/y.txt", "same\n")
        gate = self.gate()
        gate.read("x/y.txt")
        evidence = load_evidence(self.evidence_path)

        other = Path(self._tmp.name) / "copy"
        (other / "x").mkdir(parents=True)
        (other / "x" / "y.txt").write_text("same\n", "utf-8")
        self.assertTrue(audit_evidence(evidence, root=other).ok)
        # a divergent copy is caught
        (other / "x" / "y.txt").write_text("different\n", "utf-8")
        self.assertFalse(audit_evidence(evidence, root=other).ok)


class CliTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.evidence_path = self.root / "ev.json"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_evidence(self) -> Gate:
        (self.root / "a.py").write_text("hello\n", "utf-8")
        gate = Gate("task", evidence_path=self.evidence_path, root=self.root)
        gate.read("a.py")
        gate.check("tests", passed=True)
        return gate

    def test_verify_exits_zero_when_clean(self):
        self._make_evidence()
        rc = cli_main(["verify", str(self.evidence_path), "--root", str(self.root)])
        self.assertEqual(rc, 0)

    def test_verify_exits_one_when_stale(self):
        self._make_evidence()
        (self.root / "a.py").write_text("changed\n", "utf-8")
        rc = cli_main(["verify", str(self.evidence_path), "--root", str(self.root)])
        self.assertEqual(rc, 1)

    def test_verify_require_missing_check_exits_one(self):
        self._make_evidence()
        rc = cli_main(
            ["verify", str(self.evidence_path), "--root", str(self.root),
             "--require", "nonexistent"]
        )
        self.assertEqual(rc, 1)

    def test_show_exits_zero(self):
        self._make_evidence()
        rc = cli_main(["show", str(self.evidence_path)])
        self.assertEqual(rc, 0)

    def test_bad_evidence_path_exits_two(self):
        rc = cli_main(["verify", str(self.root / "nope.json")])
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
