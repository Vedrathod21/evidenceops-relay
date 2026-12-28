"""
Standalone verification helpers for auditors.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict

from .core import EvidenceStore
from .crypto import HashChain, Signer


def verify_chain(store_path: Path) -> Dict[str, Any]:
    store = EvidenceStore(store_path)
    return store.verify_all()


def verify_evidence(store_path: Path, evidence_id: str) -> Dict[str, Any]:
    store = EvidenceStore(store_path)
    obj = store.get(evidence_id)
    if not obj:
        return {"found": False}
    content_path = store.content_dir / evidence_id
    content_ok = False
    if content_path.exists():
        from .crypto import sha256_file
        content_ok = sha256_file(content_path) == obj.content_hash
    to_sign = f"{obj.chain_hash}|{obj.compute_payload_hash()}".encode("utf-8")
    sig_ok = store.signer.verify(to_sign, obj.signature or "", obj.public_key)
    return {
        "found": True,
        "evidence_id": evidence_id,
        "content_integrity": content_ok,
        "signature_valid": sig_ok,
        "chain_hash": obj.chain_hash,
        "controls": obj.control_ids,
    }
