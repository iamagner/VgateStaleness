# ---------------------------------------------------------------------------
#  Copyright © Kaique Almeida <kaiquedev@outlook.com.br>
#  All rights reserved.
#  Licensed under the Apache License, Version 2.0.
# ---------------------------------------------------------------------------
"""Mapa semântico do repo com detecção de staleness.

Pra cada arquivo .py a gente guarda: um fingerprint do conteúdo, os contratos
(defs/classes de topo), as deps (imports) e se é entry point. Quando o código
muda, o fingerprint não bate mais e o mapa fica "stale" -- é só isso.
"""

from __future__ import annotations

import ast
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from .core import Fingerprint, VGateError


@dataclass
class FileEntry:
    path: str                       # relativo à raiz, posix
    fingerprint: Fingerprint
    contracts: list[str] = field(default_factory=list)   # defs/classes de topo
    deps: list[str] = field(default_factory=list)        # módulos importados
    entry_point: bool = False

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "fingerprint": self.fingerprint.to_dict(),
            "contracts": self.contracts,
            "deps": self.deps,
            "entry_point": self.entry_point,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "FileEntry":
        return cls(
            path=str(d["path"]),
            fingerprint=Fingerprint.from_dict(d["fingerprint"]),
            contracts=[str(c) for c in d.get("contracts", [])],
            deps=[str(x) for x in d.get("deps", [])],
            entry_point=bool(d.get("entry_point", False)),
        )


@dataclass
class StaleReport:
    changed: list[str] = field(default_factory=list)   # conteúdo mudou
    missing: list[str] = field(default_factory=list)   # sumiu do disco
    fresh: int = 0

    @property
    def ok(self) -> bool:
        return not self.changed and not self.missing

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "fresh": self.fresh,
            "changed": self.changed,
            "missing": self.missing,
        }

    def summary(self) -> str:
        if self.ok:
            return f"OK  mapa fresco  {self.fresh} arquivo(s)"
        lines = ["STALE  o mapa não bate mais com o disco:"]
        lines += [f"  - mudou:  {p}" for p in self.changed]
        lines += [f"  - sumiu:  {p}" for p in self.missing]
        return "\n".join(lines)


def _analyze_python(source: bytes) -> tuple[list[str], list[str], bool]:
    """Tira contratos, deps e flag de entry point de um fonte Python."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        # se não parseia, não dá pra extrair semântica -- fica só o fingerprint
        return [], [], False

    contracts, deps = [], []
    entry_point = False

    for node in tree.body:  # só o topo, sem recursão
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if not node.name.startswith("_"):   # privado não é contrato
                contracts.append(node.name)
        elif isinstance(node, ast.Import):
            deps += [a.name.split(".")[0] for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module:
            deps.append(node.module.split(".")[0])
        elif isinstance(node, ast.If) and _is_main_guard(node):
            entry_point = True

    return sorted(set(contracts)), sorted(set(deps)), entry_point


def _is_main_guard(node: ast.If) -> bool:
    # casa com: if __name__ == "__main__":
    test = node.test
    return (
        isinstance(test, ast.Compare)
        and isinstance(test.left, ast.Name)
        and test.left.id == "__name__"
    )


class RepoMap:
    def __init__(self, root: os.PathLike | str = ".", files: Optional[dict] = None):
        self.root = Path(root).resolve()
        self.files: dict[str, FileEntry] = files or {}

    def _rel(self, p: Path) -> str:
        p = p.resolve()
        try:
            return p.relative_to(self.root).as_posix()
        except ValueError:
            return p.as_posix()

    @classmethod
    def build(
        cls,
        paths: Iterable[os.PathLike | str],
        root: os.PathLike | str = ".",
    ) -> "RepoMap":
        """Varre os caminhos (arquivos ou pastas) e monta o mapa só com .py."""
        rm = cls(root=root)
        for raw in paths:
            base = Path(raw)
            if not base.is_absolute():
                base = rm.root / base
            targets = base.rglob("*.py") if base.is_dir() else [base]
            for f in targets:
                if f.is_file() and f.suffix == ".py":
                    rm._add(f)
        return rm

    def _add(self, f: Path) -> None:
        data = f.read_bytes()
        contracts, deps, entry = _analyze_python(data)
        rel = self._rel(f)
        self.files[rel] = FileEntry(
            path=rel,
            fingerprint=Fingerprint.of(data),
            contracts=contracts,
            deps=deps,
            entry_point=entry,
        )

    def check(self) -> StaleReport:
        """Compara o mapa com o disco e diz o que mudou ou sumiu."""
        report = StaleReport()
        for rel, entry in self.files.items():
            ap = self.root / rel
            if not ap.exists():
                report.missing.append(rel)
                continue
            if Fingerprint.of(ap.read_bytes()) != entry.fingerprint:
                report.changed.append(rel)
            else:
                report.fresh += 1
        report.changed.sort()
        report.missing.sort()
        return report

    # -- persistência ------------------------------------------------------- #
    def to_dict(self) -> dict:
        return {
            "root_hint": self.root.name,  # só informativo, não usado pra resolver
            "files": {k: v.to_dict() for k, v in sorted(self.files.items())},
        }

    def save(self, path: os.PathLike | str) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_name(p.name + ".tmp")
        tmp.write_text(json.dumps(self.to_dict(), indent=2, sort_keys=True), "utf-8")
        os.replace(tmp, p)

    @classmethod
    def load(
        cls, path: os.PathLike | str, root: os.PathLike | str = "."
    ) -> "RepoMap":
        d = json.loads(Path(path).read_text("utf-8"))
        if "files" not in d:
            raise VGateError(f"{path} não parece um repo-map")
        files = {k: FileEntry.from_dict(v) for k, v in d["files"].items()}
        return cls(root=root, files=files)
