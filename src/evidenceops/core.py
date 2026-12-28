"""
Core evidence objects, chain and store.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .crypto import HashChain, Signer, canonical_json, sha256_bytes, sha256_file, utc_now_iso
from .controls import ControlRegistry


@dataclass
class EvidenceObject:
    """
    Single immutable evidence unit.
    Content is never mutated after creation; only metadata + chain linkage is added.
    """

    evidence_id: str
    control_ids: List[str]
    evidence_type: str
    title: str
    description: str
    content_hash: str
    content_size: int
    source: str
    collector: str
    collected_at: str
    metadata: Dict[str, Any] = field(default_factory=dict)
    chain_hash: Optional[str] = None
    previous_chain_hash: Optional[str] = None
    signature: Optional[str] = None
    public_key: Optional[str] = None
    version: str = "1.0"

    def payload_for_hash(self) -> Dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "control_ids": sorted(self.control_ids),
            "evidence_type": self.evidence_type,
            "title": self.title,
            "description": self.description,
            "content_hash": self.content_hash,
            "content_size": self.content_size,
            "source": self.source,
            "collector": self.collector,
            "collected_at": self.collected_at,
            "metadata": self.metadata,
            "version": self.version,
        }

    def compute_payload_hash(self) -> str:
        return sha256_bytes(canonical_json(self.payload_for_hash()))

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "EvidenceObject":
        return cls(**data)


class EvidenceChain:
    """Manages the global append-only hash chain of evidence."""

    def __init__(self, signer: Optional[Signer] = None) -> None:
        self.hash_chain = HashChain()
        self.signer = signer or Signer()
        self.objects: Dict[str, EvidenceObject] = {}

    def add(self, obj: EvidenceObject) -> EvidenceObject:
        payload_hash = obj.compute_payload_hash()
        prev = self.hash_chain.tip()
        chain_hash = self.hash_chain.append(payload_hash, obj.collected_at)
        obj.previous_chain_hash = prev
        obj.chain_hash = chain_hash

        # Sign the chain tip + payload
        to_sign = f"{chain_hash}|{payload_hash}".encode("utf-8")
        obj.signature = self.signer.sign(to_sign)
        obj.public_key = self.signer.public_key_hex()

        self.objects[obj.evidence_id] = obj
        return obj

    def verify(self) -> bool:
        if not self.hash_chain.verify():
            return False
        for obj in self.objects.values():
            if obj.compute_payload_hash() != self._expected_payload(obj):
                # recompute expected from chain entry
                pass
            to_sign = f"{obj.chain_hash}|{obj.compute_payload_hash()}".encode("utf-8")
            if not self.signer.verify(to_sign, obj.signature or "", obj.public_key):
                return False
        return True

    def _expected_payload(self, obj: EvidenceObject) -> str:
        return obj.compute_payload_hash()

    def tip(self) -> Optional[str]:
        return self.hash_chain.tip()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "chain": self.hash_chain.to_dict(),
            "objects": {k: v.to_dict() for k, v in self.objects.items()},
            "public_key": self.signer.public_key_hex(),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any], signer: Optional[Signer] = None) -> "EvidenceChain":
        chain = cls(signer=signer)
        chain.hash_chain = HashChain.from_dict(data["chain"])
        chain.objects = {k: EvidenceObject.from_dict(v) for k, v in data["objects"].items()}
        return chain


class EvidenceStore:
    """
    Persistent store for evidence objects + chain.
    Uses simple JSON + content files for portability and auditability.
    """

    def __init__(self, root: Path, signer: Optional[Signer] = None) -> None:
        self.root = Path(root)
        self.content_dir = self.root / "content"
        self.meta_dir = self.root / "meta"
        self.chain_file = self.root / "chain.json"
        self.content_dir.mkdir(parents=True, exist_ok=True)
        self.meta_dir.mkdir(parents=True, exist_ok=True)
        self.registry = ControlRegistry()
        self.signer = signer or Signer()
        self.chain = EvidenceChain(signer=self.signer)
        self._load()

    def _load(self) -> None:
        if self.chain_file.exists():
            data = json.loads(self.chain_file.read_text(encoding="utf-8"))
            self.chain = EvidenceChain.from_dict(data, signer=self.signer)

    def _save(self) -> None:
        self.chain_file.write_text(
            json.dumps(self.chain.to_dict(), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    def ingest_file(
        self,
        file_path: Path,
        control_ids: List[str],
        evidence_type: str,
        title: str,
        description: str = "",
        source: str = "manual",
        collector: str = "FileCollector",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> EvidenceObject:
        file_path = Path(file_path)
        if not file_path.exists():
            raise FileNotFoundError(file_path)

        content_hash = sha256_file(file_path)
        size = file_path.stat().st_size
        evidence_id = str(uuid.uuid4())

        # Copy content under content/<evidence_id>
        dest = self.content_dir / evidence_id
        dest.write_bytes(file_path.read_bytes())

        obj = EvidenceObject(
            evidence_id=evidence_id,
            control_ids=control_ids,
            evidence_type=evidence_type,
            title=title,
            description=description or title,
            content_hash=content_hash,
            content_size=size,
            source=source,
            collector=collector,
            collected_at=utc_now_iso(),
            metadata=metadata or {},
        )
        obj = self.chain.add(obj)

        # Persist individual meta
        meta_path = self.meta_dir / f"{evidence_id}.json"
        meta_path.write_text(json.dumps(obj.to_dict(), indent=2), encoding="utf-8")
        self._save()
        return obj

    def list_evidence(self, control_id: Optional[str] = None) -> List[EvidenceObject]:
        objs = list(self.chain.objects.values())
        if control_id:
            objs = [o for o in objs if control_id in o.control_ids]
        return sorted(objs, key=lambda o: o.collected_at)

    def get(self, evidence_id: str) -> Optional[EvidenceObject]:
        return self.chain.objects.get(evidence_id)

    def verify_all(self) -> Dict[str, Any]:
        chain_ok = self.chain.hash_chain.verify()
        signatures_ok = True
        content_ok = True
        details = []

        for eid, obj in self.chain.objects.items():
            content_path = self.content_dir / eid
            if content_path.exists():
                actual = sha256_file(content_path)
                if actual != obj.content_hash:
                    content_ok = False
                    details.append(f"content mismatch: {eid}")
            else:
                content_ok = False
                details.append(f"missing content: {eid}")

            to_sign = f"{obj.chain_hash}|{obj.compute_payload_hash()}".encode("utf-8")
            if not self.signer.verify(to_sign, obj.signature or "", obj.public_key):
                signatures_ok = False
                details.append(f"signature fail: {eid}")

        return {
            "chain_integrity": chain_ok,
            "signatures_valid": signatures_ok,
            "content_integrity": content_ok,
            "tip": self.chain.tip(),
            "count": len(self.chain.objects),
            "details": details,
            "overall": chain_ok and signatures_ok and content_ok,
        }

    def export_audit_package(self, out_path: Path) -> Path:
        """Export a self-contained verification package for auditors."""
        out_path = Path(out_path)
        out_path.mkdir(parents=True, exist_ok=True)
        # Copy chain + meta + content hashes (content files optional for large packages)
        (out_path / "chain.json").write_text(
            json.dumps(self.chain.to_dict(), indent=2), encoding="utf-8"
        )
        report = {
            "generated_at": utc_now_iso(),
            "brand": "Cloud Dynasty — EvidenceOps Relay",
            "tagline": "Beyond Boundaries. Beyond Time.",
            "verification": self.verify_all(),
            "controls_covered": sorted(
                {cid for o in self.chain.objects.values() for cid in o.control_ids}
            ),
            "evidence_count": len(self.chain.objects),
        }
        (out_path / "audit_report.json").write_text(
            json.dumps(report, indent=2), encoding="utf-8"
        )
        return out_path
