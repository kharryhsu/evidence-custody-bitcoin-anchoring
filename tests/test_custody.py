"""Automated unit and adversarial matrix tests for Evidence Custody with Bitcoin Anchoring."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest
from opentimestamps.core.notary import PendingAttestation
from opentimestamps.core.op import OpSHA256
from opentimestamps.core.serialize import BytesSerializationContext
from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp

from custody import sha256_file
from custody.approaches import generate_synthetic_case
from custody.experiments import (
    _make_valid_synthetic_block_header,
    run_tampering_matrix,
)
from custody.log import (
    CustodyLog,
    build_anchor_manifest,
    generate_keypair,
    verify_custody_log,
)
from custody.merkle import (
    CaseMerkleTree,
    FileLeafRecord,
    build_case_tree,
    hash_leaf,
    hash_node,
    verify_case_directory,
    verify_inclusion_proof,
)
from custody.ots_anchor import (
    BlockInfo,
    StaticBlockExplorer,
    validate_raw_bitcoin_header,
    verify_ots_proof,
)
from custody.tsa_anchor import LocalOpenSSLTSA, tsa_verify


@pytest.mark.parametrize("n_files", [1, 2, 3, 5, 10, 17])
def test_merkle_tree_inclusion_proofs_all_sizes(tmp_path: Path, n_files: int) -> None:
    case_dir = tmp_path / f"case_{n_files}"
    generate_synthetic_case(case_dir, num_files=n_files, seed=n_files)
    tree = build_case_tree(case_dir)
    manifest = tree.build_manifest(case_id=f"CASE-{n_files}")

    for rec in tree.records:
        proof = tree.inclusion_proof(rec.path)
        ok, msg = verify_inclusion_proof(rec, proof, tree.root_hex)
        assert ok, f"Inclusion proof failed for {rec.path}: {msg}"

        # Tamper file hash in record -> must fail
        bad_rec = FileLeafRecord(path=rec.path, size=rec.size, sha256="0" * 64)
        ok_bad, _ = verify_inclusion_proof(bad_rec, proof, tree.root_hex)
        assert not ok_bad

    ok_dir, errs = verify_case_directory(case_dir, tree.root_hex, manifest=manifest)
    assert ok_dir and not errs


def test_merkle_domain_separation() -> None:
    r = FileLeafRecord(path="a.txt", size=1, sha256="ab" * 32)
    lh = hash_leaf(r)
    nh = hash_node(lh, lh)
    assert lh != nh


def test_custody_log_chain_and_anchor_binding(tmp_path: Path) -> None:
    priv, pub = generate_keypair()
    other_priv, _other_pub = generate_keypair()

    log = CustodyLog(case_id="CASE-LOG-1")
    root_hex = "aa" * 32
    log.append(priv, "CASE_INGEST", "*", None, root_hex)
    log.append(priv, "FILE_VERIFIED", "a.txt", "bb" * 32, root_hex)
    log.append(priv, "CASE_SEALED", "*", None, root_hex)

    anchor = build_anchor_manifest("CASE-LOG-1", root_hex, log)
    ok, errs = verify_custody_log(log.entries, pub, expected_anchor_manifest=anchor)
    assert ok and not errs

    # Truncate tail entry -> caught by anchor_manifest
    ok_trunc, errs_trunc = verify_custody_log(log.entries[:-1], pub, expected_anchor_manifest=anchor)
    assert not ok_trunc
    assert any("truncated" in e.lower() for e in errs_trunc)

    # Append forged entry with wrong key -> caught
    log.append(other_priv, "FORGED", "*", None, root_hex)
    ok_forge, errs_forge = verify_custody_log(log.entries, pub, expected_anchor_manifest=anchor)
    assert not ok_forge
    assert any("signature" in e.lower() for e in errs_forge)


def test_local_tsa_backdating_passes_openssl_verify(tmp_path: Path) -> None:
    target = tmp_path / "doc.bin"
    target.write_bytes(b"evidence created in 2026")

    tsa = LocalOpenSSLTSA(tmp_path / "tsa")
    backdated_dt = datetime(2024, 6, 15, 12, 0, 0, tzinfo=timezone.utc)
    res = tsa.stamp(target, tmp_path / "backdated.tsr", gen_time=backdated_dt)
    ver = tsa_verify(target, Path(res["tsr_path"]), Path(res["ca_file"]), Path(res["untrusted_cert"]))
    assert ver["ok"], f"Expected OpenSSL to verify compromised backdated TSA token: {ver}"
    assert "2024" in (ver["gen_time"] or "")

    # Modifying the file invalidates the token
    target.write_bytes(b"tampered")
    ver_bad = tsa_verify(target, Path(res["tsr_path"]), Path(res["ca_file"]), Path(res["untrusted_cert"]))
    assert not ver_bad["ok"]


def test_raw_bitcoin_header_pow_validation() -> None:
    merkle_root = "12" * 32
    hdr_hex, blk_hash = _make_valid_synthetic_block_header(merkle_root, timestamp=1713571767)
    ok, errs = validate_raw_bitcoin_header(hdr_hex, blk_hash, merkle_root, 1713571767)
    assert ok and not errs

    # Wrong merkle root fails
    ok_bad_root, _ = validate_raw_bitcoin_header(hdr_hex, blk_hash, "34" * 32, 1713571767)
    assert not ok_bad_root

    # Corrupt nonce breaks double-SHA256 hash
    corrupted = hdr_hex[:-2] + ("ff" if hdr_hex[-2:] != "ff" else "00")
    ok_corrupt, _ = validate_raw_bitcoin_header(corrupted, blk_hash, merkle_root, 1713571767)
    assert not ok_corrupt


def test_unupgraded_pending_ots_proof_rejected(tmp_path: Path) -> None:
    target = tmp_path / "pending.txt"
    target.write_text("pending anchor", encoding="utf-8")

    ts = Timestamp(bytes.fromhex(sha256_file(target)))
    ts.attestations.add(PendingAttestation("https://dead.calendar.example"))
    detached = DetachedTimestampFile(OpSHA256(), ts)
    ctx = BytesSerializationContext()
    detached.serialize(ctx)
    ots_path = tmp_path / "pending.txt.ots"
    ots_path.write_bytes(ctx.getbytes())

    res = verify_ots_proof(target, ots_path, explorers=[StaticBlockExplorer("dummy", {})])
    assert not res["ok"]
    assert any("NOT upgraded" in e for e in res["errors"])


def test_full_11_scenario_tampering_matrix() -> None:
    rows = run_tampering_matrix()
    by_id = {r["id"]: r for r in rows}
    assert len(rows) == 11

    # T1 & T2: file mod / delete caught by all 4
    assert by_id["T1"]["B"] == "Detected" and by_id["T1"]["D"] == "Detected"
    assert by_id["T2"]["B"] == "Detected" and by_id["T2"]["D"] == "Detected"

    # T3: mid-log edit caught by B, C, D
    assert by_id["T3"]["B"] == "Detected" and by_id["T3"]["C"] == "Detected" and by_id["T3"]["D"] == "Detected"

    # T4: tail truncation caught by B and D, MISSED by unanchored C
    assert by_id["T4"]["B"] == "Detected" and by_id["T4"]["D"] == "Detected"
    assert by_id["T4"]["C"] == "Missed"

    # T5: full custodian rebuild caught by B and D, MISSED by C
    assert by_id["T5"]["B"] == "Detected" and by_id["T5"]["D"] == "Detected"
    assert by_id["T5"]["C"] == "Missed"

    # T6: injected extra file caught by B, C, D, MISSED by per-file A
    assert by_id["T6"]["A"] == "Missed"
    assert by_id["T6"]["B"] == "Detected"

    # T7: forged key caught by B, C, D
    assert by_id["T7"]["B"] == "Detected" and by_id["T7"]["C"] == "Detected"

    # T8: backdated compromised TSA MISSED by D
    assert "Missed" in by_id["T8"]["D"]

    # T9 & T10: honest blind spots (pre-anchor omission & split-view equivocation)
    assert by_id["T9"]["B"] == "Missed" and by_id["T9"]["D"] == "Missed"
    assert by_id["T10"]["B"] == "Missed"

    # T11: spoofed single block explorer caught by multi-explorer check
    assert by_id["T11"]["B"] == "Detected"
