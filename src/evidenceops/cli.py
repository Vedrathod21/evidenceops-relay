#!/usr/bin/env python3
"""
EvidenceOps Relay CLI
Cloud Dynasty — Beyond Boundaries. Beyond Time.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import EvidenceStore
from .collectors import FileCollector, MetadataCollector
from .controls import ControlRegistry


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="evidenceops",
        description="EvidenceOps Relay — Immutable audit evidence for SOC 2 / ISO 27001",
    )
    parser.add_argument("--store", default="./evidence_store", help="Path to evidence store")
    sub = parser.add_subparsers(dest="command", required=True)

    # init
    sub.add_parser("init", help="Initialize a new evidence store")

    # ingest
    p_ingest = sub.add_parser("ingest", help="Ingest a file as evidence")
    p_ingest.add_argument("file", type=Path)
    p_ingest.add_argument("--controls", required=True, help="Comma-separated control IDs")
    p_ingest.add_argument("--type", required=True, dest="evidence_type")
    p_ingest.add_argument("--title", required=True)
    p_ingest.add_argument("--description", default="")

    # list
    p_list = sub.add_parser("list", help="List evidence")
    p_list.add_argument("--control", default=None)

    # verify
    sub.add_parser("verify", help="Verify integrity of the entire store")

    # export
    p_export = sub.add_parser("export", help="Export auditor package")
    p_export.add_argument("--out", type=Path, default=Path("./audit_package"))

    # controls
    sub.add_parser("controls", help="List available controls")

    args = parser.parse_args(argv)
    store_path = Path(args.store)

    if args.command == "init":
        store_path.mkdir(parents=True, exist_ok=True)
        store = EvidenceStore(store_path)
        print(f"Initialized EvidenceOps store at {store_path.resolve()}")
        print(f"Public key: {store.signer.public_key_hex()}")
        return 0

    if args.command == "controls":
        reg = ControlRegistry()
        for c in reg.list_all():
            print(f"{c.id:10} [{c.framework:8}] {c.title}")
        return 0

    if not store_path.exists():
        print(f"Store not found: {store_path}. Run 'evidenceops init' first.", file=sys.stderr)
        return 1

    store = EvidenceStore(store_path)

    if args.command == "ingest":
        controls = [c.strip() for c in args.controls.split(",")]
        obj = FileCollector(store).collect(
            path=args.file,
            control_ids=controls,
            evidence_type=args.evidence_type,
            title=args.title,
            description=args.description,
        )
        print(json.dumps({
            "evidence_id": obj.evidence_id,
            "content_hash": obj.content_hash,
            "chain_hash": obj.chain_hash,
            "controls": obj.control_ids,
        }, indent=2))
        return 0

    if args.command == "list":
        objs = store.list_evidence(control_id=args.control)
        for o in objs:
            print(f"{o.evidence_id}  {o.collected_at}  {o.control_ids}  {o.title}")
        return 0

    if args.command == "verify":
        result = store.verify_all()
        print(json.dumps(result, indent=2))
        return 0 if result["overall"] else 2

    if args.command == "export":
        out = store.export_audit_package(args.out)
        print(f"Audit package written to {out.resolve()}")
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
