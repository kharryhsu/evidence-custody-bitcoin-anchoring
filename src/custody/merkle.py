"""Domain-separated SHA-256 Merkle tree (RFC 6962 style) for case evidence files."""

from __future__ import annotations

from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any

from . import canonical_json_bytes, sha256_bytes, sha256_file, utc_now_iso

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


@dataclass(frozen=True)
class FileLeafRecord:
    path: str
    size: int
    sha256: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def hash_leaf(record: FileLeafRecord) -> bytes:
    """Compute RFC 6962-style domain-separated leaf hash: SHA256(0x00 || canonical_record)."""
    return sha256_bytes(LEAF_PREFIX + canonical_json_bytes(record.to_dict()))


def hash_node(left: bytes, right: bytes) -> bytes:
    """Compute RFC 6962-style domain-separated internal node hash: SHA256(0x01 || left || right)."""
    return sha256_bytes(NODE_PREFIX + left + right)


class CaseMerkleTree:
    """Deterministic binary Merkle tree without odd-leaf duplication (avoids CVE-2012-2459)."""

    def __init__(self, records: list[FileLeafRecord]) -> None:
        if not records:
            raise ValueError("Cannot build Merkle tree for an empty case.")
        self.records: list[FileLeafRecord] = sorted(records, key=lambda r: r.path)
        self._index_by_path: dict[str, int] = {r.path: i for i, r in enumerate(self.records)}
        if len(self._index_by_path) != len(self.records):
            raise ValueError("Duplicate file paths in case records.")

        self.levels: list[list[bytes]] = []
        current = [hash_leaf(r) for r in self.records]
        self.levels.append(current)
        while len(current) > 1:
            next_level: list[bytes] = []
            for i in range(0, len(current), 2):
                if i + 1 < len(current):
                    next_level.append(hash_node(current[i], current[i + 1]))
                else:
                    # Promote unpaired tail node without duplicating it.
                    next_level.append(current[i])
            self.levels.append(next_level)
            current = next_level

    @property
    def root_bytes(self) -> bytes:
        return self.levels[-1][0]

    @property
    def root_hex(self) -> str:
        return self.root_bytes.hex()

    def inclusion_proof(self, rel_path: str) -> list[dict[str, str]]:
        """Generate Merkle inclusion proof for rel_path."""
        if rel_path not in self._index_by_path:
            raise KeyError(f"File not in tree: {rel_path}")
        idx = self._index_by_path[rel_path]
        proof: list[dict[str, str]] = []
        for level in self.levels[:-1]:
            if idx % 2 == 0:
                if idx + 1 < len(level):
                    proof.append({"side": "right", "hash": level[idx + 1].hex()})
            else:
                proof.append({"side": "left", "hash": level[idx - 1].hex()})
            idx //= 2
        return proof

    def build_manifest(self, case_id: str, created_utc: str | None = None) -> dict[str, Any]:
        return {
            "version": 1,
            "case_id": case_id,
            "created_utc": created_utc or utc_now_iso(),
            "leaf_count": len(self.records),
            "merkle_root": self.root_hex,
            "files": [r.to_dict() for r in self.records],
        }


def scan_case_directory(case_dir: Path) -> list[FileLeafRecord]:
    """Scan all regular files under case_dir deterministically."""
    if not case_dir.is_dir():
        raise FileNotFoundError(f"Case directory does not exist: {case_dir}")
    records: list[FileLeafRecord] = []
    for file_path in sorted(p for p in case_dir.rglob("*") if p.is_file()):
        rel = file_path.relative_to(case_dir).as_posix()
        records.append(
            FileLeafRecord(
                path=rel,
                size=file_path.stat().st_size,
                sha256=sha256_file(file_path),
            )
        )
    return records


def build_case_tree(case_dir: Path) -> CaseMerkleTree:
    return CaseMerkleTree(scan_case_directory(case_dir))


def verify_inclusion_proof(
    record: FileLeafRecord,
    proof: list[dict[str, str]],
    expected_root_hex: str,
) -> tuple[bool, str]:
    """Verify a single file's Merkle inclusion proof against an expected root."""
    current = hash_leaf(record)
    for step in proof:
        sibling = bytes.fromhex(step["hash"])
        side = step["side"]
        if side == "left":
            current = hash_node(sibling, current)
        elif side == "right":
            current = hash_node(current, sibling)
        else:
            return False, f"Invalid proof step side: {side}"
    if current.hex() != expected_root_hex:
        return False, f"Merkle root mismatch: computed {current.hex()} != expected {expected_root_hex}"
    return True, "OK"


def verify_case_directory(
    case_dir: Path,
    expected_root_hex: str,
    manifest: dict[str, Any] | None = None,
) -> tuple[bool, list[str]]:
    """Verify that every file in case_dir matches expected_root_hex (and manifest if supplied)."""
    errors: list[str] = []
    if not case_dir.is_dir():
        return False, [f"Case directory missing: {case_dir}"]

    actual_records = scan_case_directory(case_dir)
    if not actual_records:
        return False, ["Case directory is empty."]

    actual_by_path = {r.path: r for r in actual_records}
    if manifest is not None:
        expected_files = manifest.get("files", [])
        expected_by_path = {f["path"]: f for f in expected_files}
        for path, exp in expected_by_path.items():
            if path not in actual_by_path:
                errors.append(f"Missing file: {path}")
            else:
                act = actual_by_path[path]
                if act.sha256 != exp["sha256"] or act.size != exp["size"]:
                    errors.append(f"Modified file: {path}")
        for path in actual_by_path:
            if path not in expected_by_path:
                errors.append(f"Unexpected/substituted file: {path}")

    tree = CaseMerkleTree(actual_records)
    if tree.root_hex != expected_root_hex:
        errors.append(f"Case Merkle root mismatch: {tree.root_hex} != {expected_root_hex}")

    return len(errors) == 0, errors
