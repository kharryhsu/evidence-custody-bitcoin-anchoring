"""RFC 3161 Time-Stamp Authority (TSA) anchoring: public TSA + local OpenSSL backdating model."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import requests
from asn1crypto import algos, cms, core, tsp, x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from . import sha256_file, utc_now_iso

FREETSA_URL = "https://freetsa.org/tsr"
FREETSA_CACERT_URL = "https://freetsa.org/files/cacert.pem"
FREETSA_TSACERT_URL = "https://freetsa.org/files/tsa.crt"
DIGICERT_URL = "http://timestamp.digicert.com"


def _run_openssl(
    args: list[str],
    timeout: float = 30.0,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["openssl", *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=str(cwd) if cwd is not None else None,
    )


def create_tsq(target_path: Path, tsq_path: Path) -> Path:
    """Create a SHA-256 RFC 3161 timestamp query (.tsq) via OpenSSL."""
    tsq_path.parent.mkdir(parents=True, exist_ok=True)
    proc = _run_openssl(
        ["ts", "-query", "-data", str(target_path), "-sha256", "-cert", "-out", str(tsq_path)]
    )
    if proc.returncode != 0:
        raise RuntimeError(f"openssl ts -query failed: {proc.stderr.strip()}")
    return tsq_path


def fetch_freetsa_certs(cert_dir: Path, timeout: float = 20.0) -> tuple[Path, Path]:
    """Download FreeTSA CA and TSA certificates if not already cached locally."""
    cert_dir.mkdir(parents=True, exist_ok=True)
    ca_path = cert_dir / "freetsa_cacert.pem"
    tsa_path = cert_dir / "freetsa_tsa.crt"
    if not ca_path.exists():
        r = requests.get(FREETSA_CACERT_URL, timeout=timeout)
        r.raise_for_status()
        ca_path.write_bytes(r.content)
    if not tsa_path.exists():
        r = requests.get(FREETSA_TSACERT_URL, timeout=timeout)
        r.raise_for_status()
        tsa_path.write_bytes(r.content)
    return ca_path, tsa_path


def tsa_stamp_public(
    target_path: Path,
    out_dir: Path,
    tsa_url: str = FREETSA_URL,
    timeout: float = 20.0,
) -> dict[str, Any]:
    """Submit an RFC 3161 request to a public TSA and store the .tsq and .tsr files."""
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = target_path.name
    tsq_path = out_dir / f"{stem}.tsq"
    tsr_path = out_dir / f"{stem}.tsr"

    t0 = time.perf_counter()
    submitted_utc = utc_now_iso()
    create_tsq(target_path, tsq_path)

    resp = requests.post(
        tsa_url,
        data=tsq_path.read_bytes(),
        headers={"Content-Type": "application/timestamp-query"},
        timeout=timeout,
    )
    resp.raise_for_status()
    tsr_path.write_bytes(resp.content)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    ca_path = None
    tsa_cert_path = None
    if "freetsa.org" in tsa_url:
        ca_path, tsa_cert_path = fetch_freetsa_certs(out_dir / "certs", timeout=timeout)

    info = inspect_tsr(tsr_path)
    return {
        "target_path": str(target_path),
        "tsq_path": str(tsq_path),
        "tsr_path": str(tsr_path),
        "tsa_url": tsa_url,
        "ca_file": str(ca_path) if ca_path else None,
        "untrusted_cert": str(tsa_cert_path) if tsa_cert_path else None,
        "submitted_utc": submitted_utc,
        "stamp_elapsed_ms": round(elapsed_ms, 2),
        "proof_size_bytes": tsr_path.stat().st_size,
        "gen_time": info.get("gen_time"),
        "status": info.get("status"),
    }


def inspect_tsr(tsr_path: Path) -> dict[str, Any]:
    """Parse human-readable metadata from an RFC 3161 .tsr file via OpenSSL."""
    proc = _run_openssl(["ts", "-reply", "-in", str(tsr_path), "-text"])
    if proc.returncode != 0:
        return {"error": proc.stderr.strip()}
    text = proc.stdout
    status_m = re.search(r"Status:\s*(.+)", text)
    time_m = re.search(r"Time stamp:\s*(.+)", text)
    serial_m = re.search(r"Serial number:\s*(.+)", text)
    return {
        "status": status_m.group(1).strip() if status_m else None,
        "gen_time": time_m.group(1).strip() if time_m else None,
        "serial": serial_m.group(1).strip() if serial_m else None,
        "raw_text": text,
    }


def tsa_verify(
    target_path: Path,
    tsr_path: Path,
    ca_file: Path,
    untrusted_cert: Path | None = None,
) -> dict[str, Any]:
    """Verify an RFC 3161 .tsr proof against target_path using `openssl ts -verify`."""
    t0 = time.perf_counter()
    if not target_path.exists():
        return {"ok": False, "errors": [f"Target file missing: {target_path}"], "verify_ms": 0.0}
    if not tsr_path.exists():
        return {"ok": False, "errors": [f"TSR file missing: {tsr_path}"], "verify_ms": 0.0}

    args = [
        "ts",
        "-verify",
        "-data",
        str(target_path.resolve()),
        "-in",
        str(tsr_path.resolve()),
        "-CAfile",
        str(ca_file.resolve()),
    ]
    run_cwd: Path | None = None
    if untrusted_cert is not None and untrusted_cert.exists():
        # OpenSSL 3.x splits `-untrusted` on whitespace; run from the cert's parent dir and pass basename.
        run_cwd = untrusted_cert.resolve().parent
        args.extend(["-untrusted", untrusted_cert.name])

    proc = _run_openssl(args, cwd=run_cwd)
    verify_ms = (time.perf_counter() - t0) * 1000.0
    ok = proc.returncode == 0 and "Verification: OK" in proc.stdout
    info = inspect_tsr(tsr_path)
    return {
        "ok": ok,
        "errors": [] if ok else [proc.stderr.strip() or proc.stdout.strip()],
        "gen_time": info.get("gen_time"),
        "proof_size_bytes": tsr_path.stat().st_size,
        "verify_ms": round(verify_ms, 2),
    }


class LocalOpenSSLTSA:
    """Local RFC 3161 TSA (Root CA + TSA cert) capable of issuing normal or backdated tokens.

    Used strictly to model the worst-case cryptographic trust boundary of RFC 3161
    (what happens if a TSA signing key is compromised or coerced), not routine behavior
    of audited Qualified Trust Service Providers.
    """

    def __init__(self, work_dir: Path) -> None:
        self.work_dir = work_dir
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.ca_key_path = work_dir / "local_ca.key"
        self.ca_cert_path = work_dir / "local_ca.pem"
        self.tsa_key_path = work_dir / "local_tsa.key"
        self.tsa_cert_path = work_dir / "local_tsa.pem"
        self._ca_key: rsa.RSAPrivateKey | None = None
        self._tsa_key: rsa.RSAPrivateKey | None = None
        self._tsa_cert_der: bytes | None = None
        self._serial_counter = 1000
        self._init_pki()

    def _init_pki(self) -> None:
        not_before = datetime(2020, 1, 1, tzinfo=timezone.utc)
        not_after = datetime(2035, 1, 1, tzinfo=timezone.utc)

        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Local Test TSA Root CA")])
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256())
        )

        tsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        tsa_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Local Test RFC3161 TSA")])
        tsa_cert = (
            x509.CertificateBuilder()
            .subject_name(tsa_name)
            .issuer_name(ca_name)
            .public_key(tsa_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=True,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]),
                critical=True,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(tsa_key.public_key()), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )

        self.ca_key_path.write_bytes(
            ca_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        self.ca_cert_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
        self.tsa_key_path.write_bytes(
            tsa_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        self.tsa_cert_path.write_bytes(tsa_cert.public_bytes(serialization.Encoding.PEM))

        self._ca_key = ca_key
        self._tsa_key = tsa_key
        self._tsa_cert_der = tsa_cert.public_bytes(serialization.Encoding.DER)

    def stamp(
        self,
        target_path: Path,
        out_tsr_path: Path,
        gen_time: datetime | None = None,
    ) -> dict[str, Any]:
        """Issue an RFC 3161 TimeStampResp signed by this local TSA at an arbitrary gen_time."""
        assert self._tsa_key is not None and self._tsa_cert_der is not None
        t0 = time.perf_counter()
        self._serial_counter += 1
        actual_time = (gen_time or datetime.now(timezone.utc)).replace(microsecond=0, tzinfo=timezone.utc)

        file_digest = bytes.fromhex(sha256_file(target_path))
        tst_info = tsp.TSTInfo(
            {
                "version": "v1",
                "policy": "1.2.3.4.1",
                "message_imprint": tsp.MessageImprint(
                    {
                        "hash_algorithm": algos.DigestAlgorithm({"algorithm": "sha256"}),
                        "hashed_message": file_digest,
                    }
                ),
                "serial_number": self._serial_counter,
                "gen_time": actual_time,
            }
        )
        tst_info_der = tst_info.dump()

        # Build ESSCertIDv2 signing-certificate-v2 attribute required by RFC 5816 / OpenSSL ts -verify.
        tsa_asn1_cert = asn1_x509.Certificate.load(self._tsa_cert_der)
        cert_sha256 = hashlib.sha256(self._tsa_cert_der).digest()
        ess_cert_id_v2 = tsp.ESSCertIDv2(
            {
                "hash_algorithm": algos.DigestAlgorithm({"algorithm": "sha256"}),
                "cert_hash": cert_sha256,
                "issuer_serial": {
                    "issuer": [asn1_x509.GeneralName(name="directory_name", value=tsa_asn1_cert.issuer)],
                    "serial_number": tsa_asn1_cert.serial_number,
                },
            }
        )
        signing_cert_v2 = tsp.SigningCertificateV2({"certs": [ess_cert_id_v2]})

        signed_attrs = cms.CMSAttributes(
            [
                cms.CMSAttribute(
                    {
                        "type": "content_type",
                        "values": ["tst_info"],
                    }
                ),
                cms.CMSAttribute(
                    {
                        "type": "message_digest",
                        "values": [hashlib.sha256(tst_info_der).digest()],
                    }
                ),
                cms.CMSAttribute(
                    {
                        "type": "signing_certificate_v2",
                        "values": [signing_cert_v2],
                    }
                ),
            ]
        )
        # RFC 5652 §5.4: DER-encode signedAttrs with EXPLICIT SET OF tag (0x31) when computing signature.
        signed_attrs_der = signed_attrs.dump()
        signature = self._tsa_key.sign(
            signed_attrs_der,
            padding.PKCS1v15(),
            hashes.SHA256(),
        )

        signer_info = cms.SignerInfo(
            {
                "version": "v1",
                "sid": cms.SignerIdentifier(
                    {
                        "issuer_and_serial_number": cms.IssuerAndSerialNumber(
                            {
                                "issuer": tsa_asn1_cert.issuer,
                                "serial_number": tsa_asn1_cert.serial_number,
                            }
                        )
                    }
                ),
                "digest_algorithm": algos.DigestAlgorithm({"algorithm": "sha256"}),
                "signed_attrs": signed_attrs,
                "signature_algorithm": algos.SignedDigestAlgorithm({"algorithm": "sha256_rsa"}),
                "signature": signature,
            }
        )

        signed_data = cms.SignedData(
            {
                "version": "v3",
                "digest_algorithms": [algos.DigestAlgorithm({"algorithm": "sha256"})],
                "encap_content_info": cms.EncapsulatedContentInfo(
                    {
                        "content_type": "tst_info",
                        "content": core.ParsableOctetString(tst_info_der),
                    }
                ),
                "certificates": [cms.CertificateChoices(name="certificate", value=tsa_asn1_cert)],
                "signer_infos": [signer_info],
            }
        )

        token = cms.ContentInfo(
            {
                "content_type": "signed_data",
                "content": signed_data,
            }
        )

        resp = tsp.TimeStampResp(
            {
                "status": tsp.PKIStatusInfo({"status": "granted"}),
                "time_stamp_token": token,
            }
        )

        out_tsr_path.parent.mkdir(parents=True, exist_ok=True)
        out_tsr_path.write_bytes(resp.dump())
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "target_path": str(target_path),
            "tsr_path": str(out_tsr_path),
            "ca_file": str(self.ca_cert_path),
            "untrusted_cert": str(self.tsa_cert_path),
            "gen_time_iso": actual_time.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "proof_size_bytes": out_tsr_path.stat().st_size,
            "stamp_elapsed_ms": round(elapsed_ms, 2),
        }
