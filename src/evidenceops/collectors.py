"""
Evidence collectors.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import EvidenceStore


class FileCollector:
    """Collect a local file as evidence."""

    def __init__(self, store: EvidenceStore) -> None:
        self.store = store

    def collect(
        self,
        path: Path,
        control_ids: List[str],
        evidence_type: str,
        title: str,
        description: str = "",
        metadata: Optional[Dict[str, Any]] = None,
    ):
        return self.store.ingest_file(
            file_path=path,
            control_ids=control_ids,
            evidence_type=evidence_type,
            title=title,
            description=description,
            source=str(path),
            collector="FileCollector",
            metadata=metadata or {},
        )


class MetadataCollector:
    """Collect structured metadata / configuration snapshots as evidence."""

    def __init__(self, store: EvidenceStore) -> None:
        self.store = store

    def collect(
        self,
        data: Dict[str, Any],
        control_ids: List[str],
        evidence_type: str,
        title: str,
        description: str = "",
        source: str = "metadata",
    ):
        import json
        import tempfile

        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False, encoding="utf-8") as f:
            json.dump(data, f, indent=2, sort_keys=True)
            tmp = Path(f.name)

        try:
            return self.store.ingest_file(
                file_path=tmp,
                control_ids=control_ids,
                evidence_type=evidence_type,
                title=title,
                description=description,
                source=source,
                collector="MetadataCollector",
                metadata={"keys": list(data.keys())},
            )
        finally:
            tmp.unlink(missing_ok=True)
