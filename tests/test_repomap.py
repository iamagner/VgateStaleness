# ---------------------------------------------------------------------------
#  Copyright © Kaique Almeida <kaiquedev@outlook.com.br>
#  All rights reserved.
#  Licensed under the Apache License, Version 2.0.
# ---------------------------------------------------------------------------
"""Testes do repo-map. Rode com: python -m unittest -v"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from vgate.cli import main as cli_main
from vgate.repomap import RepoMap


class RepoMapTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def write(self, rel: str, content: str) -> Path:
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, "utf-8")
        return p

    def test_build_extracts_contracts_deps_and_entry(self):
        self.write(
            "src/api.py",
            "import os\n"
            "from pkg.sub import thing\n"
            "def add(a, b):\n    return a + b\n"
            "class Service:\n    pass\n"
            "def _private():\n    pass\n"
            "if __name__ == '__main__':\n    add(1, 2)\n",
        )
        rm = RepoMap.build(["src"], root=self.root)
        entry = rm.files["src/api.py"]
        self.assertEqual(entry.contracts, ["Service", "add"])   # _private fora
        self.assertEqual(entry.deps, ["os", "pkg"])
        self.assertTrue(entry.entry_point)

    def test_check_fresh_when_unchanged(self):
        self.write("a.py", "def f():\n    return 1\n")
        rm = RepoMap.build(["a.py"], root=self.root)
        report = rm.check()
        self.assertTrue(report.ok)
        self.assertEqual(report.fresh, 1)

    def test_check_detects_changed_file(self):
        self.write("a.py", "def f():\n    return 1\n")
        rm = RepoMap.build(["a.py"], root=self.root)
        self.write("a.py", "def f():\n    return 2\n")   # muda conteúdo
        report = rm.check()
        self.assertFalse(report.ok)
        self.assertEqual(report.changed, ["a.py"])

    def test_check_detects_missing_file(self):
        p = self.write("a.py", "x = 1\n")
        rm = RepoMap.build(["a.py"], root=self.root)
        p.unlink()
        report = rm.check()
        self.assertEqual(report.missing, ["a.py"])

    def test_save_and_load_roundtrip(self):
        self.write("a.py", "def f():\n    pass\n")
        rm = RepoMap.build(["a.py"], root=self.root)
        mp = self.root / "repo-map.json"
        rm.save(mp)
        loaded = RepoMap.load(mp, root=self.root)
        self.assertEqual(loaded.files["a.py"].contracts, ["f"])
        self.assertTrue(loaded.check().ok)
        # e a staleness sobrevive ao round-trip
        self.write("a.py", "def g():\n    pass\n")
        self.assertFalse(RepoMap.load(mp, root=self.root).check().ok)

    def test_syntax_error_file_still_fingerprinted(self):
        self.write("broken.py", "def (:: not python\n")
        rm = RepoMap.build(["broken.py"], root=self.root)
        entry = rm.files["broken.py"]
        self.assertEqual(entry.contracts, [])     # sem semântica
        self.assertTrue(rm.check().ok)            # mas fingerprint vale


class RepoMapCliTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        (self.root / "a.py").write_text("def f():\n    return 1\n", "utf-8")
        self.mapfile = self.root / "repo-map.json"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _build(self):
        return cli_main(
            ["map", "build", "a.py", "--root", str(self.root), "--out", str(self.mapfile)]
        )

    def test_build_then_check_clean(self):
        self.assertEqual(self._build(), 0)
        rc = cli_main(["map", "check", str(self.mapfile), "--root", str(self.root)])
        self.assertEqual(rc, 0)

    def test_check_exits_one_when_stale(self):
        self._build()
        (self.root / "a.py").write_text("def f():\n    return 999\n", "utf-8")
        rc = cli_main(["map", "check", str(self.mapfile), "--root", str(self.root)])
        self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
