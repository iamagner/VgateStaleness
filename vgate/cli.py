# ---------------------------------------------------------------------------
#  Copyright © Kaique Almeida <kaiquedev@outlook.com.br>
#  All rights reserved.
#  Licensed under the Apache License, Version 2.0.
# ---------------------------------------------------------------------------
"""Command-line gate, for running the verdict in CI as a standalone step.

    python -m vgate verify .vgate/deploy-api.json --root . --require tests
    python -m vgate show   .vgate/deploy-api.json

``verify`` exits 0 when the evidence holds against the tree and 1 (with the
violations on stderr) when it does not, so it drops straight into a build.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import audit_evidence, load_evidence, Gate, VGateError
from .ledger import load_ledger
from .repomap import RepoMap


def _cmd_verify(args: argparse.Namespace) -> int:
    evidence = load_evidence(args.evidence)
    report = audit_evidence(evidence, root=args.root, require=args.require or None)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    else:
        print(report.summary(), file=sys.stderr if not report.ok else sys.stdout)
    return 0 if report.ok else 1


def _cmd_show(args: argparse.Namespace) -> int:
    evidence = load_evidence(args.evidence)
    if args.json:
        print(json.dumps(evidence.to_dict(), indent=2, sort_keys=True))
        return 0
    print(f"task: {evidence.task}")
    print(f"sources ({len(evidence.sources)}):")
    for rel, src in sorted(evidence.sources.items()):
        print(f"  {src.fingerprint.short()}  {rel}")
    print(f"checks ({len(evidence.checks)}):")
    for name, chk in sorted(evidence.checks.items()):
        mark = "pass" if chk.passed else "FAIL"
        extra = f" -- {chk.detail}" if chk.detail else ""
        print(f"  [{mark}] {name}{extra}")
    return 0


def _cmd_ledger(args: argparse.Namespace) -> int:
    gate = None
    if args.gate:
        evidence = load_evidence(args.gate)
        gate = Gate(evidence.task, evidence_path=args.gate, root=args.root)
    ledger = load_ledger(args.ledger, gate=gate, root=args.root)
    report = ledger.verify()
    if args.json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    else:
        print(report.summary(), file=sys.stderr if not report.ok else sys.stdout)
    return 0 if report.ok else 1


def _cmd_map_build(args: argparse.Namespace) -> int:
    rm = RepoMap.build(args.paths, root=args.root)
    rm.save(args.out)
    print(f"mapa salvo em {args.out} ({len(rm.files)} arquivo(s))")
    return 0


def _cmd_map_check(args: argparse.Namespace) -> int:
    rm = RepoMap.load(args.map, root=args.root)
    report = rm.check()
    if args.json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    else:
        print(report.summary(), file=sys.stderr if not report.ok else sys.stdout)
    return 0 if report.ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vgate", description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)

    v = sub.add_parser("verify", help="replay evidence against a tree; exit 1 if stale")
    v.add_argument("evidence", help="path to the evidence JSON file")
    v.add_argument("--root", default=".", help="tree to verify against (default: cwd)")
    v.add_argument(
        "--require",
        action="append",
        metavar="CHECK",
        help="a check that must be present (repeatable)",
    )
    v.add_argument("--json", action="store_true", help="emit the report as JSON")
    v.set_defaults(func=_cmd_verify)

    s = sub.add_parser("show", help="print the contents of an evidence file")
    s.add_argument("evidence", help="path to the evidence JSON file")
    s.add_argument("--json", action="store_true", help="emit the evidence as JSON")
    s.set_defaults(func=_cmd_show)

    l = sub.add_parser(
        "ledger", help="verify a decision ledger's hash chain and its evidence"
    )
    l.add_argument("ledger", help="path to the ledger JSONL file")
    l.add_argument("--root", default=".", help="tree to verify against (default: cwd)")
    l.add_argument(
        "--gate",
        metavar="EVIDENCE",
        help="an evidence file; also require each citation to be gate-read and fresh",
    )
    l.add_argument("--json", action="store_true", help="emit the report as JSON")
    l.set_defaults(func=_cmd_ledger)

    m = sub.add_parser("map", help="repo-map semântico com detecção de staleness")
    msub = m.add_subparsers(dest="map_command", required=True)

    mb = msub.add_parser("build", help="varre caminhos e grava o mapa")
    mb.add_argument("paths", nargs="+", help="arquivos ou pastas a mapear")
    mb.add_argument("--root", default=".", help="raiz do repo (default: cwd)")
    mb.add_argument("--out", default="repo-map.json", help="arquivo de saída")
    mb.set_defaults(func=_cmd_map_build)

    mc = msub.add_parser("check", help="compara o mapa com o disco; exit 1 se stale")
    mc.add_argument("map", help="arquivo do mapa")
    mc.add_argument("--root", default=".", help="raiz do repo (default: cwd)")
    mc.add_argument("--json", action="store_true", help="relatório em JSON")
    mc.set_defaults(func=_cmd_map_check)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (VGateError, OSError, json.JSONDecodeError) as exc:
        print(f"vgate: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
