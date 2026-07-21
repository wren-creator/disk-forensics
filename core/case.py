"""Case model: the root object every other action in the tool hangs off of.

Nothing else in the app (disk select, imaging, analysis, restore) runs
without an open Case. Every action gets appended to a hash-chained audit
log so tampering after the fact is detectable.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class WorkflowError(PermissionError):
    """Raised when an action is attempted out of the required order."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _hash_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hash_file(path: Path, chunk_size: int = 4 * 1024 * 1024) -> str:
    hasher = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(chunk_size), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def _hash_tree(root: Path, exclude: set[str]) -> str:
    """Deterministic hash of every file under root, excluding named entries
    at the top level (e.g. the case manifest itself)."""
    hasher = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if path.relative_to(root).parts[0] in exclude:
            continue
        rel = str(path.relative_to(root))
        hasher.update(rel.encode("utf-8"))
        hasher.update(_hash_file(path).encode("utf-8"))
    return hasher.hexdigest()


@dataclass
class Case:
    case_dir: Path
    data: dict[str, Any]

    MANIFEST_NAME = "case.json"
    # case.json itself changes on every write (it holds the audit log), and
    # reports/ references the seal after the fact, so both must stay out of
    # the tree hash or sealing becomes self-referential.
    SEALED_TREE_EXCLUDE = {"case.json", "reports"}

    # ---------- construction ----------

    @classmethod
    def create_new(cls, base_dir: Path, case_name: str, investigator: str) -> "Case":
        case_id = f"CASE-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
        case_dir = Path(base_dir) / case_id
        for sub in ("evidence", "analysis", "restored", "reports"):
            (case_dir / sub).mkdir(parents=True, exist_ok=True)

        data = {
            "case_id": case_id,
            "case_name": case_name,
            "investigator": investigator,
            "created_at": _now(),
            "closed_at": None,
            "evidence_items": [],
            "audit_log": [],
        }
        case = cls(case_dir=case_dir, data=data)
        case._append_audit("CASE_CREATED", f"case_name={case_name}, investigator={investigator}")
        case._save()
        return case

    @classmethod
    def load(cls, case_dir: Path) -> "Case":
        case_dir = Path(case_dir)
        manifest = case_dir / cls.MANIFEST_NAME
        data = json.loads(manifest.read_text())
        case = cls(case_dir=case_dir, data=data)
        if not case.verify_audit_chain():
            raise ValueError(f"Audit log hash chain is broken for {case_dir}")
        return case

    # ---------- audit log ----------

    def _append_audit(self, action: str, detail: str) -> None:
        prev_hash = self.data["audit_log"][-1]["entry_hash"] if self.data["audit_log"] else "0" * 64
        entry = {
            "timestamp": _now(),
            "action": action,
            "detail": detail,
            "prev_hash": prev_hash,
        }
        entry_hash = _hash_bytes(json.dumps(entry, sort_keys=True).encode("utf-8"))
        entry["entry_hash"] = entry_hash
        self.data["audit_log"].append(entry)

    def verify_audit_chain(self) -> bool:
        prev_hash = "0" * 64
        for entry in self.data["audit_log"]:
            claimed_hash = entry["entry_hash"]
            check = {k: v for k, v in entry.items() if k != "entry_hash"}
            recomputed = _hash_bytes(json.dumps(check, sort_keys=True).encode("utf-8"))
            if recomputed != claimed_hash or entry["prev_hash"] != prev_hash:
                return False
            prev_hash = claimed_hash
        return True

    def _save(self) -> None:
        manifest = self.case_dir / self.MANIFEST_NAME
        manifest.write_text(json.dumps(self.data, indent=2))

    # ---------- evidence lifecycle (gated) ----------

    def _find_evidence(self, evidence_id: str) -> dict[str, Any]:
        for item in self.data["evidence_items"]:
            if item["evidence_id"] == evidence_id:
                return item
        raise KeyError(f"No evidence item {evidence_id} in this case")

    def add_evidence(self, source_description: str, connector_used: str) -> str:
        evidence_id = f"EV{len(self.data['evidence_items']) + 1:03d}"
        self.data["evidence_items"].append({
            "evidence_id": evidence_id,
            "source_description": source_description,
            "connector_used": connector_used,
            "write_block_confirmed_at": None,
            "write_block_confirmed_by": None,
            "image_path": None,
            "image_sha256": None,
            "imaging_started_at": None,
            "imaging_completed_at": None,
            "bad_sectors": [],
        })
        self._append_audit("EVIDENCE_ADDED", f"{evidence_id}: {source_description}")
        self._save()
        return evidence_id

    def confirm_read_only(self, evidence_id: str, confirmed_by: str) -> None:
        item = self._find_evidence(evidence_id)
        item["write_block_confirmed_at"] = _now()
        item["write_block_confirmed_by"] = confirmed_by
        self._append_audit("READONLY_CONFIRMED", f"{evidence_id}, by={confirmed_by}")
        self._save()

    def record_imaging_start(self, evidence_id: str) -> None:
        item = self._find_evidence(evidence_id)
        if not item["write_block_confirmed_at"]:
            raise WorkflowError(f"{evidence_id}: cannot start imaging before confirm_read_only()")
        item["imaging_started_at"] = _now()
        self._append_audit("IMAGING_STARTED", evidence_id)
        self._save()

    def record_imaging_complete(self, evidence_id: str, image_path: str, sha256: str,
                                 bad_sectors: list[int] | None = None) -> None:
        item = self._find_evidence(evidence_id)
        if not item["imaging_started_at"]:
            raise WorkflowError(f"{evidence_id}: cannot complete imaging before record_imaging_start()")
        item["imaging_completed_at"] = _now()
        item["image_path"] = image_path
        item["image_sha256"] = sha256
        item["bad_sectors"] = bad_sectors or []
        self._append_audit("IMAGE_CREATED", f"{evidence_id}, sha256={sha256}, bad_sectors={len(item['bad_sectors'])}")
        self._save()

    def record_analysis(self, evidence_id: str, file_count: int) -> None:
        item = self._find_evidence(evidence_id)
        if not item["imaging_completed_at"]:
            raise WorkflowError(f"{evidence_id}: cannot analyze before imaging is complete")
        self._append_audit("ANALYSIS_RUN", f"{evidence_id}, {file_count} files found")
        self._save()

    def record_restore(self, evidence_id: str, filename: str, dest: str, restored_by: str,
                        bytes_recovered: int | None = None, bytes_expected: int | None = None) -> None:
        item = self._find_evidence(evidence_id)
        if not item["imaging_completed_at"]:
            raise WorkflowError(f"{evidence_id}: cannot restore before imaging is complete")
        detail = f"{evidence_id}, {filename} -> {dest}, by={restored_by}"
        if bytes_recovered is not None and bytes_expected is not None:
            detail += f", bytes_recovered={bytes_recovered}/{bytes_expected}"
        self._append_audit("FILE_RESTORED", detail)
        self._save()

    # ---------- seal / close ----------

    def close_case(self, seal_dir: Path) -> Path:
        """Hash the evidence/analysis/restored tree (never the manifest itself
        or reports/, which references the seal and would be circular), and
        write the seal OUTSIDE the case folder so it can't be silently
        recomputed by whoever has write access to the case."""
        tree_hash = _hash_tree(self.case_dir, exclude=self.SEALED_TREE_EXCLUDE)
        self.data["closed_at"] = _now()
        self._append_audit("CASE_CLOSED", f"tree_sha256={tree_hash}")
        self._save()

        seal_path = Path(seal_dir) / f"{self.data['case_id']}.seal.sha256"
        seal_path.parent.mkdir(parents=True, exist_ok=True)
        seal_path.write_text(tree_hash)
        return seal_path

    def verify_seal(self, seal_path: Path) -> bool:
        expected = Path(seal_path).read_text().strip()
        actual = _hash_tree(self.case_dir, exclude=self.SEALED_TREE_EXCLUDE)
        return expected == actual
