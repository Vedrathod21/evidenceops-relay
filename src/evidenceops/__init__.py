"""
EvidenceOps Relay
Cloud Dynasty × Infinity Dynasty
Immutable, auditor-grade evidence collection & verification
"""

__version__ = "1.0.0"
__brand__ = "Cloud Dynasty"
__tagline__ = "Beyond Boundaries. Beyond Time."

from .core import EvidenceObject, EvidenceChain, EvidenceStore
from .crypto import HashChain, Signer
from .controls import ControlRegistry
from .collectors import FileCollector, MetadataCollector
from .verify import verify_chain, verify_evidence

__all__ = [
    "EvidenceObject",
    "EvidenceChain",
    "EvidenceStore",
    "HashChain",
    "Signer",
    "ControlRegistry",
    "FileCollector",
    "MetadataCollector",
    "verify_chain",
    "verify_evidence",
]
