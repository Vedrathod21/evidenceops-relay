"""
EvidenceOps Relay — Unit & Integration Tests
All tests must pass for the package to be considered verified.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest

from evidenceops.crypto import HashChain, Signer, sha256_bytes, canonical_json
from evidenceops.core import EvidenceObject, EvidenceChain, EvidenceStore
from evidenceops.controls import ControlRegistry
from evidenceops.collectors import FileCollector, MetadataCollector
from evidenceops.verify import verify_chain, verify_evidence


def test_hash_chain_append_and_verify():
    hc = HashChain()
    h1 = hc.append("aaa111")
    h2 = hc.append("bbb222")
    assert hc.verify() is True
    assert hc.tip() == h2
    assert len(hc.entries) == 2
    # Tamper
    hc.entries[0]["payload_hash"] = "tampered"
    assert hc.verify() is False


def test_signer_roundtrip():
    s = Signer()
    data = b"evidence payload"
    sig = s.sign(data)
    assert s.verify(data, sig) is True
    assert s.verify(b"other", sig) is False
    # Export / import
    pem = s.export_private_pem()
    s2 = Signer.from_private_pem(pem)
    assert s2.verify(data, sig) is True


def test_control_registry():
    reg = ControlRegistry()
    assert reg.get("CC6.1") is not None
    assert reg.get("A.8.15") is not None
    soc = reg.by_framework("SOC2")
    assert len(soc) >= 4
    mapped = reg.map_evidence_type("access_log")
    assert any(c.id == "CC6.1" for c in mapped)


def test_evidence_object_payload_hash_stable():
    obj = EvidenceObject(
        evidence_id="test-id",
        control_ids=["CC6.1", "A.8.15"],
        evidence_type="log",
        title="Test",
        description="desc",
        content_hash="abc",
        content_size=10,
        source="test",
        collector="test",
        collected_at="2026-01-01T00:00:00+00:00",
        metadata={"k": "v"},
    )
    h1 = obj.compute_payload_hash()
    h2 = obj.compute_payload_hash()
    assert h1 == h2
    # Order of control_ids must not affect hash (we sort)
    obj2 = EvidenceObject(
        evidence_id="test-id",
        control_ids=["A.8.15", "CC6.1"],
        evidence_type="log",
        title="Test",
        description="desc",
        content_hash="abc",
        content_size=10,
        source="test",
        collector="test",
        collected_at="2026-01-01T00:00:00+00:00",
        metadata={"k": "v"},
    )
    assert obj2.compute_payload_hash() == h1


def test_evidence_chain_add_and_verify():
    chain = EvidenceChain()
    obj = EvidenceObject(
        evidence_id="e1",
        control_ids=["CC6.1"],
        evidence_type="policy",
        title="Access Policy",
        description="",
        content_hash="deadbeef",
        content_size=100,
        source="manual",
        collector="test",
        collected_at="2026-01-01T00:00:00+00:00",
    )
    chain.add(obj)
    assert obj.chain_hash is not None
    assert obj.signature is not None
    assert chain.verify() is True
    assert chain.tip() == obj.chain_hash


def test_store_ingest_verify_export(tmp_path: Path):
    store = EvidenceStore(tmp_path / "store")
    # Create a sample file
    sample = tmp_path / "sample_policy.txt"
    sample.write_text("This is the Information Security Policy v1.0\nApproved by CISO.\n")

    collector = FileCollector(store)
    obj = collector.collect(
        path=sample,
        control_ids=["A.5.1", "CC6.1"],
        evidence_type="policy",
        title="Information Security Policy",
        description="Approved policy document",
    )
    assert obj.evidence_id
    assert obj.content_hash
    assert obj.chain_hash

    # Second evidence
    meta = MetadataCollector(store)
    obj2 = meta.collect(
        data={"users": 42, "mfa_enabled": True, "last_review": "2026-12-01"},
        control_ids=["CC6.2", "A.8.2"],
        evidence_type="access_review",
        title="Quarterly Access Review Snapshot",
    )
    assert len(store.list_evidence()) == 2

    result = store.verify_all()
    assert result["overall"] is True
    assert result["chain_integrity"] is True
    assert result["signatures_valid"] is True
    assert result["content_integrity"] is True
    assert result["count"] == 2

    # Export
    export_dir = tmp_path / "audit_pkg"
    store.export_audit_package(export_dir)
    assert (export_dir / "chain.json").exists()
    assert (export_dir / "audit_report.json").exists()
    report = json.loads((export_dir / "audit_report.json").read_text())
    assert report["verification"]["overall"] is True
    assert "A.5.1" in report["controls_covered"]


def test_tamper_detection(tmp_path: Path):
    store = EvidenceStore(tmp_path / "store")
    sample = tmp_path / "log.txt"
    sample.write_text("login success user=admin\n")
    FileCollector(store).collect(
        path=sample,
        control_ids=["A.8.15"],
        evidence_type="log",
        title="Auth Log Sample",
    )
    assert store.verify_all()["overall"] is True

    # Tamper content
    content_files = list((tmp_path / "store" / "content").iterdir())
    assert content_files
    content_files[0].write_text("TAMPERED")
    result = store.verify_all()
    assert result["content_integrity"] is False
    assert result["overall"] is False


def test_verify_helpers(tmp_path: Path):
    store = EvidenceStore(tmp_path / "store")
    sample = tmp_path / "cfg.json"
    sample.write_text('{"mfa": true}')
    obj = FileCollector(store).collect(
        path=sample,
        control_ids=["CC6.1"],
        evidence_type="config",
        title="MFA Config",
    )
    res = verify_chain(tmp_path / "store")
    assert res["overall"] is True
    res2 = verify_evidence(tmp_path / "store", obj.evidence_id)
    assert res2["found"] is True
    assert res2["content_integrity"] is True
    assert res2["signature_valid"] is True
