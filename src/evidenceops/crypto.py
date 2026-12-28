"""
Cryptographic primitives for immutable evidence chains.
SHA-256 content hashing + hash chaining + optional Ed25519 signatures.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical_json(obj: Any) -> bytes:
    """Deterministic JSON for hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


@dataclass
class HashChain:
    """
    Simple append-only hash chain.
    Each entry = H( previous_hash || current_payload_hash || timestamp )
    """

    entries: List[Dict[str, str]]

    def __init__(self) -> None:
        self.entries = []

    def append(self, payload_hash: str, timestamp: Optional[str] = None) -> str:
        ts = timestamp or utc_now_iso()
        prev = self.entries[-1]["chain_hash"] if self.entries else "0" * 64
        material = f"{prev}|{payload_hash}|{ts}".encode("utf-8")
        chain_hash = sha256_bytes(material)
        entry = {
            "index": str(len(self.entries)),
            "prev_hash": prev,
            "payload_hash": payload_hash,
            "timestamp": ts,
            "chain_hash": chain_hash,
        }
        self.entries.append(entry)
        return chain_hash

    def verify(self) -> bool:
        if not self.entries:
            return True
        for i, entry in enumerate(self.entries):
            expected_prev = self.entries[i - 1]["chain_hash"] if i > 0 else "0" * 64
            if entry["prev_hash"] != expected_prev:
                return False
            material = f"{entry['prev_hash']}|{entry['payload_hash']}|{entry['timestamp']}".encode("utf-8")
            if sha256_bytes(material) != entry["chain_hash"]:
                return False
        return True

    def tip(self) -> Optional[str]:
        return self.entries[-1]["chain_hash"] if self.entries else None

    def to_dict(self) -> List[Dict[str, str]]:
        return list(self.entries)

    @classmethod
    def from_dict(cls, data: List[Dict[str, str]]) -> "HashChain":
        hc = cls()
        hc.entries = data
        return hc


class Signer:
    """Ed25519 signer for evidence attestation."""

    def __init__(self, private_key: Optional[Ed25519PrivateKey] = None) -> None:
        self._private = private_key or Ed25519PrivateKey.generate()
        self._public = self._private.public_key()

    @property
    def public_key_bytes(self) -> bytes:
        return self._public.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def public_key_hex(self) -> str:
        return self.public_key_bytes.hex()

    def sign(self, data: bytes) -> str:
        return self._private.sign(data).hex()

    def verify(self, data: bytes, signature_hex: str, public_key_hex: Optional[str] = None) -> bool:
        try:
            sig = bytes.fromhex(signature_hex)
            if public_key_hex:
                pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
            else:
                pub = self._public
            pub.verify(sig, data)
            return True
        except (InvalidSignature, ValueError):
            return False

    def export_private_pem(self) -> bytes:
        return self._private.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

    @classmethod
    def from_private_pem(cls, pem: bytes) -> "Signer":
        key = serialization.load_pem_private_key(pem, password=None)
        return cls(private_key=key)  # type: ignore
