# ---------------------------------------------------------------------------
#  Copyright © Kaique Almeida <kaiquedev@outlook.com.br>
#  All rights reserved.
#  Licensed under the Apache License, Version 2.0.
# ---------------------------------------------------------------------------
"""vgate -- a verification gate that refuses to ship on unverified evidence.

Record what you actually read and which checks ran; the gate re-reads every
recorded source at ship time and blocks if anything vanished, changed, or
failed. The evidence is plain JSON, so a separate CI process can reach the same
verdict against a fresh checkout.
"""

from .core import (
    AuditReport,
    Check,
    Evidence,
    Fingerprint,
    Gate,
    ShipBlocked,
    Source,
    VGateError,
    Violation,
    audit_evidence,
    load_evidence,
)
from .ledger import Entry, Ledger, LedgerReport, load_ledger
from .repomap import FileEntry, RepoMap, StaleReport

__version__ = "0.1.0"

__all__ = [
    "AuditReport",
    "Check",
    "Entry",
    "Evidence",
    "FileEntry",
    "Fingerprint",
    "Gate",
    "Ledger",
    "LedgerReport",
    "RepoMap",
    "ShipBlocked",
    "Source",
    "StaleReport",
    "VGateError",
    "Violation",
    "audit_evidence",
    "load_evidence",
    "load_ledger",
    "__version__",
]
