"""Ed25519-signed hash-chained custody log and anchor manifest builder."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import canonical_json_bytes, sha256_hex, utc_now_iso

GENESIS_PREV_HASH = "0" * 64


def generate_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    priv = Ed25519PrivateKey.generate()
    return priv, priv.public_key()


def save_keypair(priv: Ed25519PrivateKey, priv_path: Path, pub_path: Path) -> None:
    priv_path.parent.mkdir(parents=True, exist_ok=True)
    priv_bytes = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    priv_path.write_bytes(priv_bytes)
    pub_path.write_bytes(pub_bytes)


def load_private_key(path: Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("Expected Ed25519 private key")
    return key


def load_public_key(path: Path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError("Expected Ed25519 public key")
    return key


def _entry_payload(entry: dict[str, Any]) -> dict[str, Any]:
    return {
        "seq": entry["seq"],
        "prev_hash": entry["prev_hash"],
        "case_id": entry["case_id"],
        "event_type": entry["event_type"],
        "target_file": entry["target_file"],
        "file_sha256": entry["file_sha256"],
        "case_merkle_root": entry["case_merkle_root"],
        "claimed_utc": entry["claimed_utc"],
        "actor": entry["actor"],
    }


class CustodyLog:
    """Single-writer Ed25519-signed hash-chained custody log."""

    def __init__(self, case_id: str, entries: list[dict[str, Any]] | None = None) -> None:
        self.case_id = case_id
        self.entries: list[dict[str, Any]] = list(entries) if entries else []

    @property
    def head_hash(self) -> str:
        if not self.entries:
            return GENESIS_PREV_HASH
        return self.entries[-1]["entry_hash"]

    @property
    def head_seq(self) -> int:
        if not self.entries:
            return -1
        return self.entries[-1]["seq"]

    def append(
        self,
        private_key: Ed25519PrivateKey,
        event_type: str,
        target_file: str,
        file_sha256: str | None,
        case_merkle_root: str,
        actor: str = "custodian-primary",
        claimed_utc: str | None = None,
    ) -> dict[str, Any]:
        seq = len(self.entries)
        prev_hash = self.head_hash
        payload = {
            "seq": seq,
            "prev_hash": prev_hash,
            "case_id": self.case_id,
            "event_type": event_type,
            "target_file": target_file,
            "file_sha256": file_sha256,
            "case_merkle_root": case_merkle_root,
            "claimed_utc": claimed_utc or utc_now_iso(),
            "actor": actor,
        }
        payload_bytes = canonical_json_bytes(payload)
        entry_hash = sha256_hex(payload_bytes)
        signature = private_key.sign(payload_bytes).hex()
        entry = {
            **payload,
            "entry_hash": entry_hash,
            "signature": signature,
        }
        self.entries.append(entry)
        return entry

    def save_jsonl(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        lines = [json.dumps(e, sort_keys=True, separators=(",", ":")) for e in self.entries]
        path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")

    @classmethod
    def load_jsonl(cls, path: Path) -> "CustodyLog":
        raw_lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        entries = [json.loads(ln) for ln in raw_lines]
        case_id = entries[0]["case_id"] if entries else ""
        return cls(case_id=case_id, entries=entries)


def build_anchor_manifest(
    case_id: str,
    case_merkle_root: str,
    log: CustodyLog,
    created_utc: str | None = None,
) -> dict[str, Any]:
    """Create the compact commitment manifest anchored via OTS or RFC 3161 TSA."""
    if not log.entries:
        raise ValueError("Cannot anchor an empty custody log.")
    core = {
        "version": 1,
        "case_id": case_id,
        "case_merkle_root": case_merkle_root,
        "log_head": log.head_hash,
        "log_seq": log.head_seq,
        "created_utc": created_utc or utc_now_iso(),
    }
    anchor_digest = sha256_hex(b"CUSTODY_ANCHOR_V1:" + canonical_json_bytes(core))
    return {**core, "anchor_digest": anchor_digest}


def save_anchor_manifest(manifest: dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(canonical_json_bytes(manifest))


def load_anchor_manifest(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def verify_custody_log(
    entries: list[dict[str, Any]],
    public_key: Ed25519PublicKey,
    expected_anchor_manifest: dict[str, Any] | None = None,
) -> tuple[bool, list[str]]:
    """Verify custody log chain linkage, hashes, Ed25519 signatures, and anchor binding."""
    errors: list[str] = []
    if not entries:
        return False, ["Custody log is empty."]

    expected_prev = GENESIS_PREV_HASH
    for idx, entry in enumerate(entries):
        if entry.get("seq") != idx:
            errors.append(f"Sequence gap/mismatch at index {idx}: got seq={entry.get('seq')}")
        if entry.get("prev_hash") != expected_prev:
            errors.append(
                f"Hash chain broken at seq {idx}: prev_hash={entry.get('prev_hash')} != expected {expected_prev}"
            )
        try:
            payload = _entry_payload(entry)
        except KeyError as exc:
            errors.append(f"Missing required field at seq {idx}: {exc}")
            continue

        payload_bytes = canonical_json_bytes(payload)
        computed_hash = sha256_hex(payload_bytes)
        if computed_hash != entry.get("entry_hash"):
            errors.append(
                f"Entry hash mismatch at seq {idx}: computed {computed_hash} != stored {entry.get('entry_hash')}"
            )
        try:
            sig_bytes = bytes.fromhex(entry["signature"])
            public_key.verify(sig_bytes, payload_bytes)
        except (KeyError, ValueError, InvalidSignature):
            errors.append(f"Invalid Ed25519 signature at seq {idx}")

        expected_prev = entry.get("entry_hash", "")

    if expected_anchor_manifest is not None:
        # Verify internal anchor_digest consistency first.
        core = {
            "version": expected_anchor_manifest["version"],
            "case_id": expected_anchor_manifest["case_id"],
            "case_merkle_root": expected_anchor_manifest["case_merkle_root"],
            "log_head": expected_anchor_manifest["log_head"],
            "log_seq": expected_anchor_manifest["log_seq"],
            "created_utc": expected_anchor_manifest["created_utc"],
        }
        expected_digest = sha256_hex(b"CUSTODY_ANCHOR_V1:" + canonical_json_bytes(core))
        if expected_digest != expected_anchor_manifest.get("anchor_digest"):
            errors.append("Anchor manifest internal anchor_digest mismatch.")

        anchor_seq = expected_anchor_manifest["log_seq"]
        if anchor_seq >= len(entries):
            errors.append(
                f"Custody log truncated: expected at least seq {anchor_seq}, found {len(entries) - 1}"
            )
        else:
            anchored_entry = entries[anchor_seq]
            if anchored_entry.get("entry_hash") != expected_anchor_manifest["log_head"]:
                errors.append(
                    f"Log head mismatch at anchored seq {anchor_seq}: "
                    f"{anchored_entry.get('entry_hash')} != {expected_anchor_manifest['log_head']}"
                )
            if anchored_entry.get("case_merkle_root") != expected_anchor_manifest["case_merkle_root"]:
                errors.append(
                    f"Case Merkle root mismatch at anchored seq {anchor_seq}: "
                    f"{anchored_entry.get('case_merkle_root')} != {expected_anchor_manifest['case_merkle_root']}"
                )
            if anchored_entry.get("case_id") != expected_anchor_manifest["case_id"]:
                errors.append(
                    f"Case ID mismatch at anchored seq {anchor_seq}: "
                    f"{anchored_entry.get('case_id')} != {expected_anchor_manifest['case_id']}"
                )

    return len(errors) == 0, errors
