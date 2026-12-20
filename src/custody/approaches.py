"""Unified implementation of Approaches A, B (proposed), C (unanchored), and D (RFC 3161 TSA)."""

from __future__ import annotations

import json
import random
import shutil
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import canonical_json_bytes, sha256_file, utc_now_iso
from .log import (
    CustodyLog,
    build_anchor_manifest,
    load_anchor_manifest,
    save_anchor_manifest,
    verify_custody_log,
)
from .merkle import CaseMerkleTree, build_case_tree, scan_case_directory, verify_case_directory
from .ots_anchor import BlockExplorer, inspect_ots_file, ots_stamp, verify_ots_proof
from .tsa_anchor import FREETSA_URL, LocalOpenSSLTSA, tsa_stamp_public, tsa_verify


def generate_synthetic_case(case_dir: Path, num_files: int = 10, seed: int = 42) -> list[Path]:
    """Generate a deterministic synthetic forensic evidence case with varied file types/sizes."""
    if case_dir.exists():
        shutil.rmtree(case_dir)
    case_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    categories = [
        ("emails", "eml", 512, 4096),
        ("logs", "log", 1024, 8192),
        ("images", "bin", 2048, 16384),
        ("reports", "json", 400, 2048),
    ]
    created: list[Path] = []
    for i in range(num_files):
        subdir, ext, lo, hi = categories[i % len(categories)]
        folder = case_dir / subdir
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"evidence_{i:04d}.{ext}"
        size = rng.randint(lo, hi)
        if ext == "bin":
            path.write_bytes(rng.randbytes(size))
        elif ext == "json":
            payload = {
                "evidence_id": f"EV-{i:04d}",
                "case_seed": seed,
                "notes": "synthetic forensic artifact " + ("x" * max(1, size - 90)),
            }
            path.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
        else:
            header = f"Evidence-ID: EV-{i:04d}\nSeed: {seed}\nContent: "
            body = "".join(rng.choices("abcdefghijklmnopqrstuvwxyz0123456789 \n", k=max(1, size - len(header))))
            path.write_text(header + body, encoding="utf-8")
        created.append(path)
    return sorted(created)


def _build_shared_tree_and_log(
    case_id: str,
    case_dir: Path,
    out_dir: Path,
    private_key: Ed25519PrivateKey,
    actor: str = "custodian-primary",
) -> dict[str, Any]:
    """Shared Merkle tree + signed Ed25519 custody log used identically by Approaches B, C, and D."""
    out_dir.mkdir(parents=True, exist_ok=True)
    tree = build_case_tree(case_dir)
    manifest = tree.build_manifest(case_id=case_id)
    manifest_path = out_dir / "case_manifest.json"
    manifest_path.write_bytes(canonical_json_bytes(manifest))

    # Save per-file Merkle inclusion proofs for auditability & proof-size accounting.
    proofs = {r.path: tree.inclusion_proof(r.path) for r in tree.records}
    proofs_path = out_dir / "inclusion_proofs.json"
    proofs_path.write_bytes(canonical_json_bytes(proofs))

    log = CustodyLog(case_id=case_id)
    log.append(
        private_key=private_key,
        event_type="CASE_INGEST",
        target_file="*",
        file_sha256=None,
        case_merkle_root=tree.root_hex,
        actor=actor,
    )
    # Log sample file-level custody actions (first 3 files or all if <=3) + seal + anchor prep.
    for rec in tree.records[: min(3, len(tree.records))]:
        log.append(
            private_key=private_key,
            event_type="FILE_VERIFIED",
            target_file=rec.path,
            file_sha256=rec.sha256,
            case_merkle_root=tree.root_hex,
            actor=actor,
        )
    log.append(
        private_key=private_key,
        event_type="CASE_SEALED",
        target_file="*",
        file_sha256=None,
        case_merkle_root=tree.root_hex,
        actor=actor,
    )

    log_path = out_dir / "custody_log.jsonl"
    log.save_jsonl(log_path)

    anchor_manifest = build_anchor_manifest(case_id=case_id, case_merkle_root=tree.root_hex, log=log)
    anchor_path = out_dir / "anchor_manifest.json"
    save_anchor_manifest(anchor_manifest, anchor_path)

    return {
        "case_id": case_id,
        "merkle_root": tree.root_hex,
        "leaf_count": len(tree.records),
        "log_head": log.head_hash,
        "log_seq": log.head_seq,
        "manifest_path": manifest_path,
        "proofs_path": proofs_path,
        "log_path": log_path,
        "anchor_path": anchor_path,
    }


def build_approach_a(
    case_dir: Path,
    out_dir: Path,
    stamper: Callable[[Path], dict[str, Any]] = ots_stamp,
) -> dict[str, Any]:
    """Approach A: Timestamp every file individually with OpenTimestamps (no case tree or log)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    proofs_dir = out_dir / "ots_files"
    proofs_dir.mkdir(parents=True, exist_ok=True)

    records = scan_case_directory(case_dir)
    stamps: list[dict[str, Any]] = []
    total_proof_bytes = 0
    for rec in records:
        src_file = case_dir / rec.path
        # Stamp directly on a copy in proofs_dir so source case_dir stays clean.
        rel_flat = rec.path.replace("/", "__")
        tmp_copy = proofs_dir / rel_flat
        shutil.copy2(src_file, tmp_copy)
        res = stamper(tmp_copy)
        ots_path = Path(res["ots_path"])
        tmp_copy.unlink()  # Keep only the detached .ots proof
        stamps.append(
            {
                "rel_path": rec.path,
                "sha256": rec.sha256,
                "ots_path": str(ots_path),
                "proof_size_bytes": ots_path.stat().st_size,
                "submitted_utc": res.get("submitted_utc"),
                "pending_calendars": res.get("pending_calendars", []),
            }
        )
        total_proof_bytes += ots_path.stat().st_size

    meta = {
        "approach": "A",
        "submissions": len(records),
        "total_proof_size_bytes": total_proof_bytes,
        "stamps": stamps,
    }
    (out_dir / "approach_a_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


def verify_approach_a(
    case_dir: Path,
    meta: dict[str, Any],
    explorers: list[BlockExplorer] | None = None,
    min_confirmations: int = 6,
    check_blockchain: bool = True,
) -> dict[str, Any]:
    """Verify Approach A: checks each known .ots file against its corresponding file in case_dir.

    Note: Approach A has no case Merkle root and no custody log, so it cannot detect
    unrecorded extra files, missing files not listed externally, or custody log tampering.
    """
    t0 = time.perf_counter()
    errors: list[str] = []
    verified_files = 0
    for item in meta["stamps"]:
        target = case_dir / item["rel_path"]
        ots_path = Path(item["ots_path"])
        if not target.exists():
            errors.append(f"Missing file: {item['rel_path']}")
            continue
        if check_blockchain:
            res = verify_ots_proof(
                target,
                ots_path,
                explorers=explorers,
                min_confirmations=min_confirmations,
            )
            if not res["ok"]:
                errors.extend([f"{item['rel_path']}: {e}" for e in res["errors"]])
            else:
                verified_files += 1
        else:
            parsed = inspect_ots_file(ots_path)
            if sha256_file(target) != parsed["file_digest_hex"]:
                errors.append(f"Modified file: {item['rel_path']}")
            else:
                verified_files += 1

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "verified_files": verified_files,
        "verify_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def build_approach_b(
    case_id: str,
    case_dir: Path,
    out_dir: Path,
    private_key: Ed25519PrivateKey,
    stamper: Callable[[Path], dict[str, Any]] = ots_stamp,
) -> dict[str, Any]:
    """Approach B (Proposed): Case Merkle tree + Ed25519 custody log + OpenTimestamps anchor."""
    shared = _build_shared_tree_and_log(case_id, case_dir, out_dir, private_key)
    anchor_path = shared["anchor_path"]
    ots_res = stamper(anchor_path)
    meta = {
        "approach": "B",
        "case_id": case_id,
        "submissions": 1,
        "merkle_root": shared["merkle_root"],
        "log_head": shared["log_head"],
        "log_seq": shared["log_seq"],
        "manifest_path": str(shared["manifest_path"]),
        "proofs_path": str(shared["proofs_path"]),
        "log_path": str(shared["log_path"]),
        "anchor_path": str(anchor_path),
        "ots_path": ots_res["ots_path"],
        "anchor_proof_size_bytes": ots_res["proof_size_bytes"],
        "ots_stamp_meta": ots_res,
    }
    (out_dir / "approach_b_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


def verify_approach_b(
    case_dir: Path,
    out_dir: Path,
    public_key: Ed25519PublicKey,
    explorers: list[BlockExplorer] | None = None,
    min_confirmations: int = 6,
    min_agreeing_explorers: int = 2,
    check_blockchain: bool = True,
) -> dict[str, Any]:
    """Verify Approach B: case directory + Merkle root + signed custody log + OTS Bitcoin anchor."""
    t0 = time.perf_counter()
    errors: list[str] = []

    manifest_path = out_dir / "case_manifest.json"
    log_path = out_dir / "custody_log.jsonl"
    anchor_path = out_dir / "anchor_manifest.json"
    ots_path = out_dir / "anchor_manifest.json.ots"

    if not anchor_path.exists():
        return {"ok": False, "errors": ["Missing anchor_manifest.json"], "verify_ms": 0.0}
    anchor_manifest = load_anchor_manifest(anchor_path)

    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else None
    case_ok, case_errs = verify_case_directory(case_dir, anchor_manifest["case_merkle_root"], manifest=manifest)
    if not case_ok:
        errors.extend(case_errs)

    if not log_path.exists():
        errors.append("Missing custody_log.jsonl")
    else:
        log = CustodyLog.load_jsonl(log_path)
        log_ok, log_errs = verify_custody_log(log.entries, public_key, expected_anchor_manifest=anchor_manifest)
        if not log_ok:
            errors.extend(log_errs)

    ots_result: dict[str, Any] = {}
    if check_blockchain:
        ots_result = verify_ots_proof(
            anchor_path,
            ots_path,
            explorers=explorers,
            min_confirmations=min_confirmations,
            min_agreeing_explorers=min_agreeing_explorers,
        )
        if not ots_result["ok"]:
            errors.extend(ots_result["errors"])
    else:
        if not ots_path.exists():
            errors.append("Missing anchor_manifest.json.ots")
        else:
            parsed = inspect_ots_file(ots_path)
            if sha256_file(anchor_path) != parsed["file_digest_hex"]:
                errors.append("Anchor manifest SHA-256 does not match .ots proof digest.")
            ots_result = parsed

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "ots": ots_result,
        "verify_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def build_approach_c(
    case_id: str,
    case_dir: Path,
    out_dir: Path,
    private_key: Ed25519PrivateKey,
) -> dict[str, Any]:
    """Approach C: Case Merkle tree + signed custody log, NO public anchor."""
    shared = _build_shared_tree_and_log(case_id, case_dir, out_dir, private_key)
    meta = {
        "approach": "C",
        "case_id": case_id,
        "submissions": 0,
        "merkle_root": shared["merkle_root"],
        "log_head": shared["log_head"],
        "log_seq": shared["log_seq"],
        "manifest_path": str(shared["manifest_path"]),
        "proofs_path": str(shared["proofs_path"]),
        "log_path": str(shared["log_path"]),
        "anchor_path": str(shared["anchor_path"]),
        "anchor_proof_size_bytes": 0,
    }
    (out_dir / "approach_c_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


def verify_approach_c(
    case_dir: Path,
    out_dir: Path,
    public_key: Ed25519PublicKey,
) -> dict[str, Any]:
    """Verify Approach C: purely internal consistency check (no external anchor)."""
    t0 = time.perf_counter()
    errors: list[str] = []

    manifest_path = out_dir / "case_manifest.json"
    log_path = out_dir / "custody_log.jsonl"
    if not manifest_path.exists():
        return {"ok": False, "errors": ["Missing case_manifest.json"], "verify_ms": 0.0}
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    case_ok, case_errs = verify_case_directory(case_dir, manifest["merkle_root"], manifest=manifest)
    if not case_ok:
        errors.extend(case_errs)

    if not log_path.exists():
        errors.append("Missing custody_log.jsonl")
    else:
        log = CustodyLog.load_jsonl(log_path)
        log_ok, log_errs = verify_custody_log(log.entries, public_key, expected_anchor_manifest=None)
        if not log_ok:
            errors.extend(log_errs)
        elif log.entries[-1]["case_merkle_root"] != manifest["merkle_root"]:
            errors.append("Log head case_merkle_root does not match case_manifest.json")

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "verify_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def build_approach_d(
    case_id: str,
    case_dir: Path,
    out_dir: Path,
    private_key: Ed25519PrivateKey,
    tsa_mode: str = "public",
    tsa_url: str = FREETSA_URL,
    local_tsa: LocalOpenSSLTSA | None = None,
    gen_time: datetime | None = None,
) -> dict[str, Any]:
    """Approach D: Identical tree & custody log to B, anchored via RFC 3161 TSA."""
    shared = _build_shared_tree_and_log(case_id, case_dir, out_dir, private_key)
    anchor_path = shared["anchor_path"]
    if tsa_mode == "public":
        tsa_res = tsa_stamp_public(anchor_path, out_dir / "tsa", tsa_url=tsa_url)
    elif tsa_mode == "local":
        if local_tsa is None:
            local_tsa = LocalOpenSSLTSA(out_dir / "local_tsa")
        tsa_res = local_tsa.stamp(
            anchor_path,
            out_dir / "tsa" / "anchor_manifest.json.tsr",
            gen_time=gen_time,
        )
    else:
        raise ValueError(f"Unknown tsa_mode: {tsa_mode}")

    meta = {
        "approach": "D",
        "tsa_mode": tsa_mode,
        "case_id": case_id,
        "submissions": 1,
        "merkle_root": shared["merkle_root"],
        "log_head": shared["log_head"],
        "log_seq": shared["log_seq"],
        "manifest_path": str(shared["manifest_path"]),
        "proofs_path": str(shared["proofs_path"]),
        "log_path": str(shared["log_path"]),
        "anchor_path": str(anchor_path),
        "tsr_path": tsa_res["tsr_path"],
        "ca_file": tsa_res["ca_file"],
        "untrusted_cert": tsa_res.get("untrusted_cert"),
        "anchor_proof_size_bytes": tsa_res["proof_size_bytes"],
        "tsa_stamp_meta": tsa_res,
    }
    (out_dir / "approach_d_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


def verify_approach_d(
    case_dir: Path,
    out_dir: Path,
    public_key: Ed25519PublicKey,
    ca_file: Path,
    untrusted_cert: Path | None = None,
    tsr_path: Path | None = None,
) -> dict[str, Any]:
    """Verify Approach D: case directory + Merkle root + signed log + RFC 3161 TSA token."""
    t0 = time.perf_counter()
    errors: list[str] = []

    manifest_path = out_dir / "case_manifest.json"
    log_path = out_dir / "custody_log.jsonl"
    anchor_path = out_dir / "anchor_manifest.json"
    actual_tsr = tsr_path or (out_dir / "tsa" / "anchor_manifest.json.tsr")

    if not anchor_path.exists():
        return {"ok": False, "errors": ["Missing anchor_manifest.json"], "verify_ms": 0.0}
    anchor_manifest = load_anchor_manifest(anchor_path)

    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else None
    case_ok, case_errs = verify_case_directory(case_dir, anchor_manifest["case_merkle_root"], manifest=manifest)
    if not case_ok:
        errors.extend(case_errs)

    if not log_path.exists():
        errors.append("Missing custody_log.jsonl")
    else:
        log = CustodyLog.load_jsonl(log_path)
        log_ok, log_errs = verify_custody_log(log.entries, public_key, expected_anchor_manifest=anchor_manifest)
        if not log_ok:
            errors.extend(log_errs)

    tsa_res = tsa_verify(anchor_path, actual_tsr, ca_file=ca_file, untrusted_cert=untrusted_cert)
    if not tsa_res["ok"]:
        errors.extend(tsa_res["errors"])

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "tsa": tsa_res,
        "verify_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }
