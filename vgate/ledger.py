# ---------------------------------------------------------------------------
#  Copyright © Kaique Almeida <kaiquedev@outlook.com.br>
#  All rights reserved.
#  Licensed under the Apache License, Version 2.0.
# ---------------------------------------------------------------------------
"""An append-only decision ledger with a tamper-evident hash chain.

Each entry is a single decision in the shape goal / uncertainty / check /
evidence / next. The file is JSONL and is only ever appended to; entries are
never rewritten in place. Every entry carries the hash of the entry before it,
so removing or altering any earlier entry is detectable at verify time.

The ``evidence`` of an entry is a list of files that back the ``check``. On its
own the ledger requires each evidence path to exist on disk. Paired with a
:class:`vgate.core.Gate`, it is stricter: an evidence path is rejected at record
time unless it was actually read or verified through the gate, and verify folds
in the gate's own staleness audit. That is the point -- a decision cannot cite a
file nobody looked at.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from .core import Gate, Violation, VGateError


@dataclass
class Entry:
    """One append-only decision record."""

    seq: int
    ts: float
    goal: str
    uncertainty: str
    check: str
    evidence: list[str]
    next: str
    prev_hash: str
    hash: str = ""

    def _payload(self) -> dict:
        # everything the hash commits to -- i.e. the entry minus its own hash
        return {
            "seq": self.seq,
            "ts": self.ts,
            "goal": self.goal,
            "uncertainty": self.uncertainty,
            "check": self.check,
            "evidence": list(self.evidence),
            "next": self.next,
            "prev_hash": self.prev_hash,
        }

    def compute_hash(self) -> str:
        canonical = json.dumps(self._payload(), sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict:
        d = self._payload()
        d["hash"] = self.hash
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Entry":
        return cls(
            seq=int(d["seq"]),
            ts=float(d["ts"]),
            goal=str(d["goal"]),
            uncertainty=str(d["uncertainty"]),
            check=str(d["check"]),
            evidence=[str(e) for e in d.get("evidence", [])],
            next=str(d.get("next", "")),
            prev_hash=str(d.get("prev_hash", "")),
            hash=str(d.get("hash", "")),
        )


@dataclass
class LedgerReport:
    """Verdict of verifying a ledger."""

    path: str
    violations: list[Violation] = field(default_factory=list)
    entries_checked: int = 0

    @property
    def ok(self) -> bool:
        return not self.violations

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "ok": self.ok,
            "entries_checked": self.entries_checked,
            "violations": [v.to_dict() for v in self.violations],
        }

    def summary(self) -> str:
        if self.ok:
            return f"OK  ledger={self.path!r}  {self.entries_checked} entr(y/ies) intact"
        lines = [
            f"BROKEN  ledger={self.path!r}  {len(self.violations)} violation(s):"
        ]
        lines += [f"  - {v}" for v in self.violations]
        return "\n".join(lines)


class Ledger:
    """Append-only decision ledger.

    >>> led = Ledger("decisions.jsonl", gate=gate)
    >>> led.record(
    ...     goal="serve config from disk",
    ...     uncertainty="is the yaml schema what the loader expects?",
    ...     check="read config.yaml and loader.py, compared keys",
    ...     evidence=["config.yaml", "src/loader.py"],
    ...     next="wire loader into api startup",
    ... )
    >>> led.verify().ok
    True
    """

    def __init__(
        self,
        path: os.PathLike | str,
        gate: Optional[Gate] = None,
        root: os.PathLike | str = ".",
    ):
        self.path = Path(path)
        self.gate = gate
        self.root = Path(gate.root if gate is not None else root).resolve()
        self._entries: list[Entry] = self._load()

    @property
    def entries(self) -> list[Entry]:
        return list(self._entries)

    # -- recording ---------------------------------------------------------- #
    def record(
        self,
        goal: str,
        uncertainty: str,
        check: str,
        evidence: Optional[Iterable[os.PathLike | str]] = None,
        next: str = "",
    ) -> Entry:
        """Append a decision. Raises if evidence is not backed by a real file.

        With a gate, each evidence path must already have been read or verified
        through it; without a gate, each must exist on disk. Either way the path
        is stored normalized relative to the root.
        """
        if not goal:
            raise VGateError("goal must be non-empty")
        norm = [self._check_and_normalize(e) for e in (evidence or ())]

        seq = len(self._entries)
        prev_hash = self._entries[-1].hash if self._entries else ""
        entry = Entry(
            seq=seq,
            ts=time.time(),
            goal=goal,
            uncertainty=uncertainty,
            check=check,
            evidence=norm,
            next=next,
            prev_hash=prev_hash,
        )
        entry.hash = entry.compute_hash()
        self._append(entry)
        self._entries.append(entry)
        return entry

    def _check_and_normalize(self, evidence: os.PathLike | str) -> str:
        if self.gate is not None:
            if not self.gate.is_recorded(evidence):
                raise VGateError(
                    f"evidence {str(evidence)!r} was never read or verified by the "
                    f"gate; a decision cannot cite a file nobody looked at"
                )
            return self.gate.relpath(evidence)
        p = Path(evidence)
        ap = p if p.is_absolute() else self.root / p
        if not ap.exists():
            raise VGateError(f"evidence {str(evidence)!r} does not exist on disk")
        ap = ap.resolve()
        try:
            return ap.relative_to(self.root).as_posix()
        except ValueError:
            return ap.as_posix()

    # -- verdict ------------------------------------------------------------ #
    def verify(self) -> LedgerReport:
        """Check chain integrity and that every cited file still backs its claim."""
        report = LedgerReport(path=str(self.path))
        prev_hash = ""
        for i, entry in enumerate(self._entries):
            report.entries_checked += 1
            subject = f"#{entry.seq}"
            if entry.seq != i:
                report.violations.append(
                    Violation("broken_chain", f"#{i}", f"seq is {entry.seq}, expected {i}")
                )
            if entry.compute_hash() != entry.hash:
                report.violations.append(
                    Violation(
                        "tampered_entry",
                        subject,
                        "content does not match its stored hash",
                    )
                )
            if entry.prev_hash != prev_hash:
                report.violations.append(
                    Violation(
                        "broken_chain",
                        subject,
                        "prev_hash does not match the previous entry "
                        "(an entry was altered or removed)",
                    )
                )
            prev_hash = entry.hash

            for ev in entry.evidence:
                p = Path(ev)
                ap = p if p.is_absolute() else self.root / p
                if not ap.exists():
                    report.violations.append(
                        Violation(
                            "missing_evidence",
                            ev,
                            f"cited by entry {subject} but no longer on disk",
                        )
                    )
                elif self.gate is not None and not self.gate.is_recorded(ev):
                    report.violations.append(
                        Violation(
                            "unread_evidence",
                            ev,
                            f"cited by entry {subject} but not in the gate's evidence",
                        )
                    )

        if self.gate is not None:
            # a cited file that is present but has changed since it was read
            # shows up here as a stale_source from the gate's own audit.
            report.violations.extend(self.gate.audit().violations)

        return report

    # -- internals ---------------------------------------------------------- #
    def _load(self) -> list[Entry]:
        entries: list[Entry] = []
        if self.path.exists():
            for line in self.path.read_text("utf-8").splitlines():
                line = line.strip()
                if line:
                    entries.append(Entry.from_dict(json.loads(line)))
        return entries

    def _append(self, entry: Entry) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(entry.to_dict(), sort_keys=True, ensure_ascii=False)
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
            fh.flush()
            os.fsync(fh.fileno())


def load_ledger(
    path: os.PathLike | str,
    gate: Optional[Gate] = None,
    root: os.PathLike | str = ".",
) -> Ledger:
    """Open an existing ledger file."""
    return Ledger(path, gate=gate, root=root)
