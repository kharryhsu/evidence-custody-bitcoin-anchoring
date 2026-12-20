"""OpenTimestamps anchoring & multi-explorer Bitcoin PoW block header verification."""

from __future__ import annotations

import hashlib
import struct
import subprocess
import sys
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Protocol

import requests
from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation
from opentimestamps.core.op import OpSHA256
from opentimestamps.core.serialize import BytesDeserializationContext
from opentimestamps.core.timestamp import DetachedTimestampFile

from . import double_sha256, sha256_file, utc_now_iso


def _ots_binary() -> str:
    candidate = Path(sys.executable).parent / "ots"
    if candidate.exists():
        return str(candidate)
    return "ots"


@dataclass
class BlockInfo:
    source: str
    height: int
    block_hash: str
    merkle_root: str
    timestamp: int
    tip_height: int
    raw_header_hex: str | None = None


class BlockExplorer(Protocol):
    name: str

    def fetch_block(self, height: int) -> BlockInfo: ...


class BlockstreamExplorer:
    """Primary explorer using Blockstream Esplora REST API (includes raw 80-byte header)."""

    name = "blockstream.info"
    BASE = "https://blockstream.info/api"

    def __init__(self, timeout: float = 15.0) -> None:
        self.timeout = timeout

    def fetch_block(self, height: int) -> BlockInfo:
        tip = int(requests.get(f"{self.BASE}/blocks/tip/height", timeout=self.timeout).text.strip())
        block_hash = requests.get(f"{self.BASE}/block-height/{height}", timeout=self.timeout).text.strip()
        meta = requests.get(f"{self.BASE}/block/{block_hash}", timeout=self.timeout).json()
        raw_header_hex = requests.get(f"{self.BASE}/block/{block_hash}/header", timeout=self.timeout).text.strip()
        return BlockInfo(
            source=self.name,
            height=height,
            block_hash=block_hash,
            merkle_root=meta["merkle_root"],
            timestamp=int(meta["timestamp"]),
            tip_height=tip,
            raw_header_hex=raw_header_hex,
        )


class BlockchainInfoExplorer:
    """Independent secondary explorer using Blockchain.com API."""

    name = "blockchain.info"

    def __init__(self, timeout: float = 15.0) -> None:
        self.timeout = timeout

    def fetch_block(self, height: int) -> BlockInfo:
        tip = int(requests.get("https://blockchain.info/q/getblockcount", timeout=self.timeout).text.strip())
        data = requests.get(f"https://blockchain.info/block-height/{height}?format=json", timeout=self.timeout).json()
        blocks = data.get("blocks", [])
        main_blocks = [b for b in blocks if b.get("main_chain", True)]
        block = main_blocks[0] if main_blocks else blocks[0]
        return BlockInfo(
            source=self.name,
            height=height,
            block_hash=block["hash"],
            merkle_root=block["mrkl_root"],
            timestamp=int(block["time"]),
            tip_height=tip,
            raw_header_hex=None,
        )


class BlockcypherExplorer:
    """Fallback third independent explorer using BlockCypher API."""

    name = "api.blockcypher.com"

    def __init__(self, timeout: float = 15.0) -> None:
        self.timeout = timeout

    def fetch_block(self, height: int) -> BlockInfo:
        chain = requests.get("https://api.blockcypher.com/v1/btc/main", timeout=self.timeout).json()
        tip = int(chain["height"])
        blk = requests.get(f"https://api.blockcypher.com/v1/btc/main/blocks/{height}", timeout=self.timeout).json()
        # Parse ISO-8601 time from blockcypher if needed
        from datetime import datetime

        ts = int(datetime.fromisoformat(blk["time"].replace("Z", "+00:00")).timestamp())
        return BlockInfo(
            source=self.name,
            height=height,
            block_hash=blk["hash"],
            merkle_root=blk["mrkl_root"],
            timestamp=ts,
            tip_height=tip,
            raw_header_hex=None,
        )


class StaticBlockExplorer:
    """Deterministic/offline explorer for unit tests and spoofed-explorer simulations."""

    def __init__(self, name: str, blocks: dict[int, BlockInfo]) -> None:
        self.name = name
        self._blocks = blocks

    def fetch_block(self, height: int) -> BlockInfo:
        if height not in self._blocks:
            raise KeyError(f"Block {height} not found in {self.name}")
        return self._blocks[height]


def bits_to_target(nbits: int) -> int:
    """Decode Bitcoin compact nBits format into a 256-bit PoW target."""
    exponent = nbits >> 24
    mantissa = nbits & 0x007FFFFF
    if exponent <= 3:
        return mantissa >> (8 * (3 - exponent))
    return mantissa << (8 * (exponent - 3))


def validate_raw_bitcoin_header(
    raw_header_hex: str,
    expected_block_hash: str,
    expected_merkle_root: str,
    expected_timestamp: int,
) -> tuple[bool, list[str]]:
    """Locally verify an 80-byte Bitcoin block header: double-SHA256, PoW target, Merkle root, timestamp."""
    errors: list[str] = []
    try:
        header = bytes.fromhex(raw_header_hex)
    except ValueError:
        return False, ["Invalid hex in raw block header."]
    if len(header) != 80:
        return False, [f"Raw Bitcoin header must be 80 bytes, got {len(header)}."]

    hash_le = double_sha256(header)
    computed_block_hash = hash_le[::-1].hex()
    if computed_block_hash != expected_block_hash:
        errors.append(f"Header double-SHA256 mismatch: {computed_block_hash} != {expected_block_hash}")

    merkle_root_hex = header[36:68][::-1].hex()
    if merkle_root_hex != expected_merkle_root:
        errors.append(f"Header Merkle root mismatch: {merkle_root_hex} != {expected_merkle_root}")

    header_time, nbits, _nonce = struct.unpack("<III", header[68:80])
    if header_time != expected_timestamp:
        errors.append(f"Header timestamp mismatch: {header_time} != {expected_timestamp}")

    target = bits_to_target(nbits)
    hash_int = int.from_bytes(hash_le, "little")
    if hash_int > target:
        errors.append("Header Proof-of-Work check FAILED: hash exceeds nBits target.")

    return len(errors) == 0, errors


def ots_stamp(target_path: Path, timeout: float = 60.0) -> dict[str, Any]:
    """Run `ots stamp <target_path>` and return metadata + resulting .ots path."""
    t0 = time.perf_counter()
    submitted_utc = utc_now_iso()
    proc = subprocess.run(
        [_ots_binary(), "stamp", str(target_path)],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    ots_path = Path(f"{target_path}.ots")
    if proc.returncode != 0 or not ots_path.exists():
        raise RuntimeError(f"ots stamp failed ({proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}")
    parsed = inspect_ots_file(ots_path)
    return {
        "target_path": str(target_path),
        "ots_path": str(ots_path),
        "submitted_utc": submitted_utc,
        "stamp_elapsed_ms": round(elapsed_ms, 2),
        "proof_size_bytes": ots_path.stat().st_size,
        "pending_calendars": parsed["pending_calendars"],
        "bitcoin_attestations": parsed["bitcoin_attestations"],
    }


def ots_upgrade(ots_path: Path, timeout: float = 60.0) -> dict[str, Any]:
    """Run `ots upgrade <ots_path>` and report whether Bitcoin attestation is now present."""
    t0 = time.perf_counter()
    checked_utc = utc_now_iso()
    proc = subprocess.run(
        [_ots_binary(), "upgrade", str(ots_path)],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    parsed = inspect_ots_file(ots_path)
    return {
        "ots_path": str(ots_path),
        "checked_utc": checked_utc,
        "returncode": proc.returncode,
        "stdout": proc.stdout.strip(),
        "stderr": proc.stderr.strip(),
        "upgrade_elapsed_ms": round(elapsed_ms, 2),
        "proof_size_bytes": ots_path.stat().st_size,
        "upgraded": len(parsed["bitcoin_attestations"]) > 0,
        "pending_calendars": parsed["pending_calendars"],
        "bitcoin_attestations": parsed["bitcoin_attestations"],
    }


def inspect_ots_file(ots_path: Path) -> dict[str, Any]:
    """Parse an .ots file locally and extract pending calendars and Bitcoin attestations."""
    raw = ots_path.read_bytes()
    ctx = BytesDeserializationContext(raw)
    detached = DetachedTimestampFile.deserialize(ctx)
    if not isinstance(detached.file_hash_op, OpSHA256):
        raise ValueError(f"Unsupported OTS file hash op: {type(detached.file_hash_op)}")

    pending: list[str] = []
    bitcoin_atts: list[dict[str, Any]] = []
    for msg, att in detached.timestamp.all_attestations():
        if isinstance(att, PendingAttestation):
            pending.append(att.uri)
        elif isinstance(att, BitcoinBlockHeaderAttestation):
            bitcoin_atts.append(
                {
                    "height": int(att.height),
                    # OTS computes the Bitcoin block Merkle root in internal little-endian byte order;
                    # reverse for standard block-explorer hex display.
                    "merkle_root_hex": msg[::-1].hex(),
                }
            )
    return {
        "file_digest_hex": detached.file_digest.hex(),
        "proof_size_bytes": len(raw),
        "pending_calendars": sorted(set(pending)),
        "bitcoin_attestations": bitcoin_atts,
    }


def default_explorers() -> list[BlockExplorer]:
    return [BlockstreamExplorer(), BlockchainInfoExplorer(), BlockcypherExplorer()]


def verify_ots_proof(
    target_path: Path,
    ots_path: Path,
    explorers: list[BlockExplorer] | None = None,
    min_confirmations: int = 6,
    min_agreeing_explorers: int = 2,
) -> dict[str, Any]:
    """Independently verify an upgraded .ots proof against target_path and 2+ Bitcoin explorers + PoW header."""
    t0 = time.perf_counter()
    errors: list[str] = []
    if not target_path.exists():
        return {"ok": False, "errors": [f"Target file missing: {target_path}"], "verify_ms": 0.0}
    if not ots_path.exists():
        return {"ok": False, "errors": [f"OTS proof missing: {ots_path}"], "verify_ms": 0.0}

    parsed = inspect_ots_file(ots_path)
    actual_digest = sha256_file(target_path)
    if actual_digest != parsed["file_digest_hex"]:
        errors.append(
            f"File SHA-256 mismatch against .ots proof: {actual_digest} != {parsed['file_digest_hex']}"
        )

    atts = parsed["bitcoin_attestations"]
    if not atts:
        errors.append(
            "Proof is NOT upgraded (no BitcoinBlockHeaderAttestation present; only pending calendars: "
            f"{parsed['pending_calendars']})."
        )
        return {
            "ok": False,
            "errors": errors,
            "pending_calendars": parsed["pending_calendars"],
            "verify_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    # Verify the earliest Bitcoin attestation height present in the proof.
    att = min(atts, key=lambda a: a["height"])
    height = att["height"]
    expected_merkle_root = att["merkle_root_hex"]

    explorer_list = explorers if explorers is not None else default_explorers()
    fetched: list[BlockInfo] = []
    explorer_errors: list[str] = []
    for exp in explorer_list:
        try:
            fetched.append(exp.fetch_block(height))
            if len(fetched) >= min_agreeing_explorers and any(b.raw_header_hex for b in fetched):
                break
        except Exception as exc:
            explorer_errors.append(f"{exp.name}: {exc}")

    if len(fetched) < min_agreeing_explorers:
        errors.append(
            f"Insufficient agreeing explorers ({len(fetched)} < {min_agreeing_explorers}); errors: {explorer_errors}"
        )
        return {
            "ok": False,
            "errors": errors,
            "verify_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    # Cross-check consensus across all fetched explorers.
    hashes = {b.block_hash for b in fetched}
    roots = {b.merkle_root for b in fetched}
    times = {b.timestamp for b in fetched}
    if len(hashes) != 1 or len(roots) != 1 or len(times) != 1:
        errors.append(
            "Explorer disagreement detected (possible spoofed explorer): "
            + str([asdict(b) for b in fetched])
        )

    ref = fetched[0]
    if ref.merkle_root != expected_merkle_root:
        errors.append(
            f"Bitcoin block {height} Merkle root mismatch: OTS computed {expected_merkle_root} != chain {ref.merkle_root}"
        )

    # Validate raw 80-byte PoW block header if available from any explorer.
    raw_headers = [b.raw_header_hex for b in fetched if b.raw_header_hex]
    pow_verified = False
    if raw_headers:
        hdr_ok, hdr_errs = validate_raw_bitcoin_header(
            raw_headers[0],
            expected_block_hash=ref.block_hash,
            expected_merkle_root=ref.merkle_root,
            expected_timestamp=ref.timestamp,
        )
        if not hdr_ok:
            errors.extend(hdr_errs)
        else:
            pow_verified = True
    else:
        errors.append("No raw 80-byte Bitcoin header available for local PoW verification.")

    confirmations = min(b.tip_height for b in fetched) - height + 1
    if confirmations < min_confirmations:
        errors.append(f"Insufficient confirmations: {confirmations} < {min_confirmations}")

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "block_height": height,
        "block_hash": ref.block_hash,
        "block_timestamp": ref.timestamp,
        "merkle_root": ref.merkle_root,
        "confirmations": confirmations,
        "pow_header_verified": pow_verified,
        "explorers_checked": [b.source for b in fetched],
        "proof_size_bytes": parsed["proof_size_bytes"],
        "verify_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }
