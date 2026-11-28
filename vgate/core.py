# ---------------------------------------------------------------------------
#  Copyright © Kaique Almeida <kaiquedev@outlook.com.br>
#  All rights reserved.
#  Licensed under the Apache License, Version 2.0.
# ---------------------------------------------------------------------------
"""Core of the verification gate.

The idea: while you work on a task you *record evidence* of what you actually
looked at and what checks you ran. Recording a source reads its bytes and stores
a content fingerprint (sha256 + size). At ship time the gate re-reads every
recorded source from disk and refuses to ship if any of them vanished or changed
since you verified it, or if any recorded check failed.

Nothing here trusts an assertion on its own: a claim like "I verified api.py"
only survives shipping if api.py on disk still hashes to what it hashed to when
you read it. The evidence is persisted as JSON so a *separate* process -- a CI
step -- can replay the gate against the current tree and reach the same verdict.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

SCHEMA_VERSION = 1


class VGateError(Exception):
    """Base class for every error this package raises."""


class ShipBlocked(VGateError):
    """Raised by :meth:`Gate.ship` when the evidence does not hold up."""

    def __init__(self, violations: "list[Violation]"):
        self.violations = list(violations)
        body = "\n".join(f"  - {v}" for v in self.violations)
        super().__init__(
            f"ship blocked by {len(self.violations)} violation(s):\n{body}"
        )


# --------------------------------------------------------------------------- #
# Value types
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Fingerprint:
    """A content identity: sha256 of the bytes plus their length."""

    sha256: str
    size: int

    @classmethod
    def of(cls, data: bytes) -> "Fingerprint":
        return cls(sha256=hashlib.sha256(data).hexdigest(), size=len(data))

    def to_dict(self) -> dict:
        return {"sha256": self.sha256, "size": self.size}

    @classmethod
    def from_dict(cls, d: dict) -> "Fingerprint":
        return cls(sha256=str(d["sha256"]), size=int(d["size"]))

    def short(self) -> str:
        return self.sha256[:12]


@dataclass
class Source:
    """A file that was read/verified, with the fingerprint seen at that moment."""

    path: str  # normalized, relative to the gate root when possible
    fingerprint: Fingerprint
    recorded_at: float

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "fingerprint": self.fingerprint.to_dict(),
            "recorded_at": self.recorded_at,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Source":
        return cls(
            path=str(d["path"]),
            fingerprint=Fingerprint.from_dict(d["fingerprint"]),
            recorded_at=float(d["recorded_at"]),
        )


@dataclass
class Check:
    """A named check that was run, and whether it passed."""

    name: str
    passed: bool
    detail: str = ""
    recorded_at: float = field(default_factory=time.time)
    sources: list[str] = field(default_factory=list)  # sources this check relied on

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "passed": self.passed,
            "detail": self.detail,
            "recorded_at": self.recorded_at,
            "sources": list(self.sources),
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Check":
        return cls(
            name=str(d["name"]),
            passed=bool(d["passed"]),
            detail=str(d.get("detail", "")),
            recorded_at=float(d.get("recorded_at", 0.0)),
            sources=[str(s) for s in d.get("sources", [])],
        )


@dataclass
class Evidence:
    """The full record for one task."""

    task: str
    created_at: float
    sources: dict[str, Source] = field(default_factory=dict)
    checks: dict[str, Check] = field(default_factory=dict)
    schema_version: int = SCHEMA_VERSION

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "task": self.task,
            "created_at": self.created_at,
            "sources": {k: v.to_dict() for k, v in self.sources.items()},
            "checks": {k: v.to_dict() for k, v in self.checks.items()},
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Evidence":
        version = int(d.get("schema_version", 0))
        if version != SCHEMA_VERSION:
            raise VGateError(
                f"evidence schema version {version} is not supported "
                f"(this build understands {SCHEMA_VERSION})"
            )
        ev = cls(task=str(d["task"]), created_at=float(d["created_at"]))
        ev.sources = {
            k: Source.from_dict(v) for k, v in d.get("sources", {}).items()
        }
        ev.checks = {k: Check.from_dict(v) for k, v in d.get("checks", {}).items()}
        return ev


@dataclass(frozen=True)
class Violation:
    """One reason a ship was blocked."""

    kind: str  # missing_source | stale_source | failed_check | unbacked_check | missing_check
    subject: str  # the path or check name
    detail: str

    def __str__(self) -> str:
        return f"[{self.kind}] {self.subject}: {self.detail}"

    def to_dict(self) -> dict:
        return {"kind": self.kind, "subject": self.subject, "detail": self.detail}


@dataclass
class AuditReport:
    """The verdict of replaying evidence against a tree."""

    task: str
    violations: list[Violation] = field(default_factory=list)
    sources_checked: int = 0
    checks_checked: int = 0

    @property
    def ok(self) -> bool:
        return not self.violations

    def to_dict(self) -> dict:
        return {
            "task": self.task,
            "ok": self.ok,
            "sources_checked": self.sources_checked,
            "checks_checked": self.checks_checked,
            "violations": [v.to_dict() for v in self.violations],
        }

    def summary(self) -> str:
        if self.ok:
            return (
                f"OK  task={self.task!r}  "
                f"{self.sources_checked} source(s), "
                f"{self.checks_checked} check(s) verified"
            )
        lines = [f"BLOCKED  task={self.task!r}  {len(self.violations)} violation(s):"]
        lines += [f"  - {v}" for v in self.violations]
        return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Auditing (pure: evidence + tree -> verdict)
# --------------------------------------------------------------------------- #
def _resolve(root: Path, stored_path: str) -> Path:
    p = Path(stored_path)
    return p if p.is_absolute() else root / p


def audit_evidence(
    evidence: Evidence,
    root: os.PathLike | str = ".",
    require: Optional[Iterable[str]] = None,
) -> AuditReport:
    """Replay ``evidence`` against the tree at ``root`` and return the verdict.

    This is the whole gate. It is deliberately a free function with no state so
    a CI step can call it on a checked-out tree and reach the same answer the
    author's process would.
    """
    root_path = Path(root).resolve()
    report = AuditReport(task=evidence.task)

    for rel, src in evidence.sources.items():
        report.sources_checked += 1
        ap = _resolve(root_path, rel)
        if not ap.exists():
            report.violations.append(
                Violation(
                    "missing_source",
                    rel,
                    "recorded as verified but no longer exists on disk",
                )
            )
            continue
        try:
            data = ap.read_bytes()
        except OSError as exc:
            report.violations.append(
                Violation("missing_source", rel, f"cannot be read: {exc}")
            )
            continue
        current = Fingerprint.of(data)
        if current != src.fingerprint:
            report.violations.append(
                Violation(
                    "stale_source",
                    rel,
                    f"content changed since verification "
                    f"(recorded {src.fingerprint.short()}, now {current.short()})",
                )
            )

    for name, chk in evidence.checks.items():
        report.checks_checked += 1
        if not chk.passed:
            report.violations.append(
                Violation(
                    "failed_check", name, chk.detail or "recorded as failed"
                )
            )
        for dep in chk.sources:
            if dep not in evidence.sources:
                report.violations.append(
                    Violation(
                        "unbacked_check",
                        name,
                        f"relies on source {dep!r} that was never read or verified",
                    )
                )

    for name in require or ():
        if name not in evidence.checks:
            report.violations.append(
                Violation("missing_check", name, "required check was never recorded")
            )

    return report


# --------------------------------------------------------------------------- #
# The author-side handle
# --------------------------------------------------------------------------- #
class Gate:
    """Records evidence while you work, then gates shipping on it.

    >>> gate = Gate("deploy-api", evidence_path="/tmp/deploy-api.json")
    >>> text = gate.read_text("some/file.py")      # reads AND fingerprints
    >>> gate.check("tests", passed=True, detail="pytest: 42 passed")
    >>> gate.ship()                                # raises ShipBlocked if stale
    """

    def __init__(
        self,
        task: str,
        evidence_path: os.PathLike | str | None = None,
        root: os.PathLike | str = ".",
    ):
        if not task:
            raise VGateError("task name must be non-empty")
        self.task = task
        self.root = Path(root).resolve()
        if evidence_path is None:
            evidence_path = self.root / ".vgate" / f"{task}.json"
        self.evidence_path = Path(evidence_path)
        self.evidence = self._load_or_init()

    # -- recording ---------------------------------------------------------- #
    def read(self, path: os.PathLike | str) -> bytes:
        """Read a file's bytes and record its fingerprint. Returns the bytes."""
        data = self._abs(path).read_bytes()
        self._put_source(path, Fingerprint.of(data))
        return data

    def read_text(self, path: os.PathLike | str, encoding: str = "utf-8") -> str:
        """Like :meth:`read` but decodes and returns text."""
        return self.read(path).decode(encoding)

    def verify(self, path: os.PathLike | str) -> Fingerprint:
        """Record a file's fingerprint without returning its contents."""
        data = self._abs(path).read_bytes()
        fp = Fingerprint.of(data)
        self._put_source(path, fp)
        return fp

    def check(
        self,
        name: str,
        passed: bool,
        detail: str = "",
        sources: Optional[Iterable[os.PathLike | str]] = None,
    ) -> None:
        """Record the outcome of a named check.

        ``sources`` names files this check depended on; ship is blocked if a
        check claims a source that was never read or verified.
        """
        if not name:
            raise VGateError("check name must be non-empty")
        deps = [self._rel(s) for s in (sources or ())]
        self.evidence.checks[name] = Check(
            name=name, passed=bool(passed), detail=detail, sources=deps
        )
        self._save()

    # -- verdict ------------------------------------------------------------ #
    def audit(self, require: Optional[Iterable[str]] = None) -> AuditReport:
        """Return the current verdict without raising."""
        return audit_evidence(self.evidence, self.root, require=require)

    def ship(self, require: Optional[Iterable[str]] = None) -> AuditReport:
        """Return the report if evidence holds, else raise :class:`ShipBlocked`."""
        report = self.audit(require=require)
        if not report.ok:
            raise ShipBlocked(report.violations)
        return report

    def relpath(self, path: os.PathLike | str) -> str:
        """Normalize ``path`` to the key form used in the evidence record."""
        return self._rel(path)

    def is_recorded(self, path: os.PathLike | str) -> bool:
        """True if ``path`` was read or verified through this gate."""
        return self._rel(path) in self.evidence.sources

    # -- internals ---------------------------------------------------------- #
    def _abs(self, path: os.PathLike | str) -> Path:
        p = Path(path)
        return p if p.is_absolute() else self.root / p

    def _rel(self, path: os.PathLike | str) -> str:
        ap = self._abs(path).resolve()
        try:
            return ap.relative_to(self.root).as_posix()
        except ValueError:
            return ap.as_posix()  # outside root: keep absolute

    def _put_source(self, path: os.PathLike | str, fp: Fingerprint) -> None:
        rel = self._rel(path)
        self.evidence.sources[rel] = Source(
            path=rel, fingerprint=fp, recorded_at=time.time()
        )
        self._save()

    def _load_or_init(self) -> Evidence:
        if self.evidence_path.exists():
            ev = Evidence.from_dict(
                json.loads(self.evidence_path.read_text("utf-8"))
            )
            if ev.task != self.task:
                raise VGateError(
                    f"evidence file {self.evidence_path} is for task {ev.task!r}, "
                    f"not {self.task!r}"
                )
            return ev
        return Evidence(task=self.task, created_at=time.time())

    def _save(self) -> None:
        self.evidence_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.evidence_path.with_name(self.evidence_path.name + ".tmp")
        tmp.write_text(
            json.dumps(self.evidence.to_dict(), indent=2, sort_keys=True), "utf-8"
        )
        os.replace(tmp, self.evidence_path)  # atomic on POSIX and Windows


def load_evidence(path: os.PathLike | str) -> Evidence:
    """Load an evidence file from disk."""
    return Evidence.from_dict(json.loads(Path(path).read_text("utf-8")))
