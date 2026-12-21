# Evidence Custody with Bitcoin Anchoring - Final Report

**Author:** 許如來 (R15922179)  
**Code:** https://github.com/kharryhsu/evidence-custody-bitcoin-anchoring

---

## Quick Summary

- **Problem:** When one custodian holds both digital evidence files and the custody log, they can quietly edit files and rebuild the whole log later.
- **Proposed Method (Approach B):** Group case files in a domain-separated SHA-256 Merkle tree (RFC 6962), record handling events in an Ed25519-signed hash-chained log, and anchor one compact commitment (`case_merkle_root` + `log_head`) to Bitcoin through OpenTimestamps.
- **Comparison:** Evaluated four approaches (A: per-file OTS, B: proposed, C: unanchored log, D: RFC 3161 TSA) across an 11-scenario tampering matrix (`T1` to `T11`), 10 / 100 / 1,000-file scaling benchmarks, and live runs on Bitcoin mainnet and FreeTSA (12/12 `pytest` tests passing).
- **Main Results:** Approach B catches all post-anchor file and log tampering (`T1` to `T7`) plus a spoofed single block explorer (`T11`), blocks compromised-TSA backdating (`T8`, which passes `openssl ts -verify` in D), and stays at $O(1)$ submissions per case. Live mainnet anchors confirmed in Bitcoin block `#980901` (7 confirmations, ~1h 57m total wait, `1,841` to `1,876 B` upgraded vs. `17,255 B` for A and `4,662 B` for FreeTSA).
- **Honest Limits:** No anchor catches files omitted before the first anchor (`T9`) or stops split-view equivocation (`T10`). Regulated TSAs (like EU eIDAS QTSPs), WORM storage, or Taiwan's b-JADE remain better in routine domestic settings; Bitcoin anchoring is most useful as an independent backstop in low-trust, cross-border, or long-term archival cases.

---

## 1. Introduction

When a single custodian keeps both digital evidence files and the custody log that records how those files were handled, outside verifiers have a clear trust problem: if the custodian controls the storage and the signing keys, what stops them from quietly editing an evidence file and rebuilding the entire log later?

In this project, I implemented and tested a Python prototype for **Evidence Custody with Bitcoin Anchoring** and compared four designs (**Approaches A through D**) on the same synthetic forensic datasets:

- **Approach A:** Timestamp every file individually with OpenTimestamps (no case Merkle tree and no custody log).
- **Approach B (Proposed):** Put all case files into a domain-separated SHA-256 Merkle tree, log handling events in an Ed25519-signed hash-chained custody log, and anchor a small manifest binding the Merkle root and log head to Bitcoin via OpenTimestamps.
- **Approach C:** Same case Merkle tree and signed custody log as B, but with **no** public anchor.
- **Approach D:** Same case Merkle tree and signed custody log as B, anchored with an **RFC 3161 Time-Stamp Authority (TSA)** instead of Bitcoin.

My main goal is not to argue that Bitcoin should replace existing legal timestamping systems. Instead, I wanted to test where Bitcoin anchoring actually helps and where a trusted third party is more realistic. From my 11-scenario tampering matrix (`T1` to `T11`), scaling tests (10, 100, and 1,000 files), and live runs against OpenTimestamps and FreeTSA, three points stand out:

1. **Where Approach B works well:** It keeps anchoring at $O(1)$ submissions per case regardless of file count, catches full custodian log rebuilds (`T5`) and tail truncation (`T4`) that an unanchored log (`C`) misses, catches extra files injected into a case (`T6`) that per-file stamping (`A`) misses, and blocks timestamp backdating even if a TSA signing key is compromised (`T8`). To show `T8` concretely, I built a local OpenSSL TSA that signs a 2.5-year-backdated RFC 3161 token (`Jun 15 12:00:00 2024 GMT`) over a 2026 file, and `openssl ts -verify` still accepts it as `Verification: OK`.
2. **Where a trusted third party is better:** Regulated RFC 3161 TSAs (like EU eIDAS Qualified Trust Service Providers), cloud WORM storage (like AWS S3 Object Lock Compliance Mode), and permissioned consortium chains (like Taiwan's judicial blockchain b-JADE) give instant finality, exact UTC timestamps, operational SLAs, and legal presumptions that Bitcoin does not provide.
3. **Limits that blockchain does not solve:** Neither Bitcoin nor a TSA can detect files omitted or fabricated *before* the first anchor (`T9`), and neither stops a custodian from anchoring two conflicting histories for the same case (`T10`). In practice, public OpenTimestamps calendars also take hours to confirm, Bitcoin block timestamps have up to ~2 hours of clock drift, and verifying without a local Bitcoin Core node reintroduces trust in public block explorer APIs.

---

## 2. Problem Definition and Threat Model

### 2.1 Why a Single-Writer System Uses Bitcoin Only as a Witness

Evidence custody is not a multi-writer consensus problem. Only the custodian acquires files and records handling steps, so putting evidence files or custody tables directly onto a blockchain would make no sense (both for cost and confidentiality). In my design, Bitcoin is only an external, append-only witness for a 32-byte commitment hash. No file content, filename, or case metadata is written on-chain.

### 2.2 Threat Model

I assume an external verifier (such as opposing counsel, an auditor, or an independent expert) who already has the custodian's Ed25519 public key and any previously published anchor proofs, and does not trust the custodian after anchoring. I test both custodian-side and external attacks:

- Modifying, deleting, or injecting evidence files after sealing the case (`T1`, `T2`, `T6`).
- Editing a log entry (`T3`), deleting the tail of the log (`T4`), or rebuilding the entire Merkle tree and custody log from scratch with the custodian's real Ed25519 private key (`T5`).
- Using a compromised or colluding RFC 3161 TSA to backdate a timestamp (`T8`).
- Omitting or fabricating evidence before the first anchor (`T9`), or maintaining two different anchored logs for the same case ID (`T10`).
- External forgery with an untrusted key (`T7`), or a malicious block explorer returning fake block headers when the verifier does not run a local Bitcoin node (`T11`).

---

## 3. Real-World Context, Legal Status, and Non-Blockchain Alternatives

Before assuming blockchain is needed, it helps to check what courts, police, and regulated companies actually use today.

### 3.1 Existing Industry and Judicial Solutions

- **Forensic Procedures and DEMS:** Standards like [ISO/IEC 27037](https://www.iso.org/standard/44381.html) and [NIST SP 800-86](https://www.nist.gov/publications/guide-integrating-forensic-techniques-incident-response) focus on hashing evidence immediately at acquisition and logging every individual handler. Law enforcement agencies commonly use Digital Evidence Management Systems (DEMS) that hash uploads automatically and keep role-based audit logs.
- **RFC 3161 TSAs and RFC 4998 ERS:** Organizations use [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161) TSAs for instant UTC-linked X.509 timestamps. Because TSA certificates typically expire after 1 to 3 years and hash functions age over decades, long-term archives wrap tokens in **Evidence Record Syntax ([RFC 4998](https://www.rfc-editor.org/rfc/rfc4998))** and renew archive timestamps periodically.
- **WORM Storage:** Financial firms subject to SEC Rule 17a-4(f) use Write-Once-Read-Many storage such as [AWS S3 Object Lock (Compliance Mode)](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html), which prevents even the AWS root user from deleting or overwriting objects during retention. Note an important difference: WORM actively *prevents* deletion, whereas Bitcoin anchoring only *detects* tampering after it happens.
- **Transparency Logs:** Append-only verifiable Merkle logs like Certificate Transparency ([RFC 6962](https://www.rfc-editor.org/rfc/rfc6962)) and [Sigstore Rekor](https://docs.sigstore.dev/logging/overview/) provide inclusion and consistency proofs monitored by third parties, which catches split-view equivocation without needing Proof-of-Work.
- **Taiwan's Judicial Consortium Blockchain (b-JADE):** Closer to home, Taiwan's Judicial Yuan, Ministry of Justice, High Prosecutors Office, Investigation Bureau (MJIB), and National Police Agency already run [**b-JADE (司法聯盟鏈)**](https://b-jade.moj.gov.tw/). It pairs a permissioned consortium blockchain for hashing seized digital evidence with offline agency certification (*b-JADE 證明標章*).

### 3.2 Legal Standing in Practice

From a legal standpoint, being *admissible* is very different from having a *statutory presumption of accuracy*:

| Jurisdiction | Relevant Framework | How Bitcoin / OpenTimestamps Fits |
|---|---|---|
| **European Union** | [eIDAS Regulation (EU) 910/2014](https://eur-lex.europa.eu/eli/reg/2014/910/oj) and [eIDAS 2.0 (EU) 2024/1183](https://eur-lex.europa.eu/eli/reg/2024/1183/oj) | Under Art. 41(1), a court cannot reject a timestamp solely because it is electronic or unqualified. However, **only a Qualified Electronic Time Stamp** from a supervised Qualified Trust Service Provider (QTSP) gets the statutory presumption of accurate time and integrity (Art. 41(2)), shifting the burden of proof to the challenger. eIDAS 2.0's new qualified electronic ledgers (Arts. 45k to 45l) also require a QTSP, so plain Bitcoin does not qualify. |
| **France (Civil IP Case)** | *Tribunal judiciaire de Marseille*, 20 Mar 2025, RG 23/00046 (*AZ Factory v. Valeria Moda*; [EUIPO Observatory](https://www.euipo.europa.eu/)) | Accepted Bitcoin blockchain timestamps as valid proof of copyright anteriority/ownership under free evaluation of evidence, even after a bailiff seizure report was voided. Still, this is civil copyright priority rather than a statutory criminal chain-of-custody rule. |
| **United States** | [FRE 902(13)-(14)](https://www.law.cornell.edu/rules/fre/rule_902); [Vermont 12 V.S.A. § 1913](https://legislature.vermont.gov/statutes/section/12/081/01913) | Under FRE 902(14), hash-verified copies can be self-authenticated with a certification from a qualified person. Vermont § 1913 explicitly grants a presumption of date/time accuracy for blockchain records (while excluding truthfulness of content). Published U.S. court opinions specifically testing OpenTimestamps are still scarce. |
| **Taiwan** | [Electronic Signatures Act (電子簽章法, 2024)](https://law.moj.gov.tw/LawClass/LawAll.aspx?PCode=J0080037); Code of Criminal Procedure authentication (驗真) | The 2024 amendment grants a personal-signature presumption to CA-backed digital signatures, not public blockchain timestamps. Taiwanese courts rely on digital evidence authentication (驗真) and institutional platforms like [b-JADE](https://b-jade.moj.gov.tw/). |

---

## 4. System Design

### 4.1 Overall Architecture

```mermaid
graph TD
    subgraph S1["1. Case Inputs"]
        Files["Evidence Files (case_files/)"]
        Events["Custody Handling Events"]
    end

    subgraph S2["2. Custodian Layer (Shared by B, C, D)"]
        Merkle["RFC 6962 SHA-256 Merkle Tree"]
        Root["case_merkle_root + case_manifest.json"]
        Log["Ed25519 Hash-Chained Log (custody_log.jsonl)"]
        Anchor["anchor_manifest.json (case_merkle_root + log_head + seq)"]
    end

    subgraph S3["3. Anchoring Backends (Comparison A to D)"]
        A["Approach A: N Individual OTS Proofs (.ots per file)"]
        B["Approach B (Proposed): 1 OTS Anchor -> Bitcoin Block Header"]
        C["Approach C: No External Anchor (Local Only)"]
        D["Approach D: 1 RFC 3161 TSA Stamp -> .tsr Token"]
    end

    Files --> Merkle
    Merkle --> Root
    Events --> Log
    Root --> Log
    Root --> Anchor
    Log --> Anchor

    Files -.->|"O(N) stamps"| A
    Anchor ==>|"O(1) Bitcoin PoW"| B
    Anchor -.->|"0 anchors"| C
    Anchor -->|"O(1) X.509 TSA"| D

    classDef input fill:#e8f1fb,stroke:#3b82f6,stroke-width:1.5px,color:#111827
    classDef core fill:#f3f4f6,stroke:#4b5563,stroke-width:1.5px,color:#111827
    classDef proposed fill:#fef3c7,stroke:#d97706,stroke-width:2.5px,color:#111827
    classDef tsa fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px,color:#111827
    classDef baseline fill:#f5f3ff,stroke:#7c3aed,stroke-width:1.5px,color:#111827
    classDef unanchored fill:#fee2e2,stroke:#dc2626,stroke-width:1.5px,stroke-dasharray:5 5,color:#111827

    class Files,Events input
    class Merkle,Root,Log,Anchor core
    class B proposed
    class D tsa
    class A baseline
    class C unanchored
```

### 4.2 Component Details

1. **Case Merkle Tree (`src/custody/merkle.py`):**
   - Files in a case directory are sorted deterministically by normalized relative POSIX path (`rel_path`).
   - Each leaf hashes a canonical JSON record containing `path`, `size`, and `sha256` with a `0x00` domain prefix: `LeafHash = SHA256(0x00 || canonical_json(record))`.
   - Internal nodes use a `0x01` prefix ([RFC 6962](https://www.rfc-editor.org/rfc/rfc6962)) to prevent second-preimage confusion between leaves and internal nodes: `NodeHash = SHA256(0x01 || L || R)`.
   - When a tree level has an odd number of nodes, the last node is promoted upward instead of duplicated, avoiding Bitcoin's classic duplicate-leaf Merkle bug (CVE-2012-2459).
2. **Signed Hash-Chained Custody Log (`src/custody/log.py`):**
   - Each entry in `custody_log.jsonl` contains `(seq, prev_hash, case_id, event_type, target_file, file_sha256, case_merkle_root, claimed_utc, actor)`. The custodian hashes the canonical JSON payload (`entry_hash`) and signs it with Ed25519. Entry 0 starts from `prev_hash = 0^64`.
   - Before anchoring, the tool writes `anchor_manifest.json` binding `(version, case_id, case_merkle_root, log_head, log_seq, created_utc)` and a domain-separated `anchor_digest = SHA256("CUSTODY_ANCHOR_V1:" || core)`. Both Approach B and Approach D stamp this exact file.
3. **OpenTimestamps and Multi-Explorer Verification (`src/custody/ots_anchor.py`):**
   - Submission and upgrading wrap `opentimestamps-client` (`ots stamp` and `ots upgrade`).
   - For verification, I deserialize the `.ots` binary file directly using `opentimestamps.core.timestamp.DetachedTimestampFile`, compute the expected Bitcoin block `merkle_root` leading to `BitcoinBlockHeaderAttestation(height)`, and reject proofs that only have `PendingAttestation` entries.
   - Since I do not run a local Bitcoin Core node on this machine, the verifier queries **two independent public block explorers** (`blockstream.info` and `blockchain.info`, with `api.blockcypher.com` as fallback; `mempool.space` timed out during network testing). It checks that both explorers return the exact same `(block_hash, merkle_root, timestamp)` and at least `6` confirmations, and then **locally verifies the raw 80-byte block header** (double-SHA256 matches `block_hash`, hash satisfies the header's `nBits` PoW target, bytes 36 to 68 match `merkle_root`, and the header timestamp matches).
   - **Trust trade-off:** Checking two explorers plus the 80-byte PoW header catches a single spoofed API (`T11`), but it is still weaker than running a local pruned Bitcoin Core node (`ots --bitcoin-node ...`).
4. **RFC 3161 TSA Backend (`src/custody/tsa_anchor.py`):**
   - **Public TSA mode:** Creates a SHA-256 query via `openssl ts -query`, sends it to FreeTSA (`https://freetsa.org/tsr`), and checks the `.tsr` reply using `openssl ts -verify` against FreeTSA's CA and TSA certificates.
   - **Local compromised TSA mode (`LocalOpenSSLTSA`):** Creates a local Root CA and TSA certificate (`extendedKeyUsage = critical, timeStamping`, valid 2020 to 2035) and builds a DER-encoded RFC 3161 `TimeStampResp` (with `TSTInfo`, CMS `SignedData`, and RFC 5816 `ESSCertIDv2`) using any chosen `genTime` (for instance, `2024-06-15T12:00:00Z`). This lets me test whether standard OpenSSL verification catches a backdated token when the TSA key is compromised.

---

## 5. Implementation Notes and Reproducibility

- **Test environment:** Linux, Python 3.12.15 in a `uv` virtual environment (`.venv`), OpenSSL 3.6.5, `opentimestamps-client 0.8.0`, `cryptography 51.0.1`, `asn1crypto 1.5.1`, and `pytest 9.2.0`.
- **Small engineering quirk found while testing:** On OpenSSL 3.6.5, `openssl ts -verify -untrusted <path>` splits the `-untrusted` argument on whitespace. Because my workspace folder name contains a space (`/data/Blockchain Project`), the first live FreeTSA verification failed trying to open `/data/Blockchain`. I fixed this in `src/custody/tsa_anchor.py` by setting `cwd` to the certificate folder and passing only the certificate filename to `-untrusted`.
- **Commands to reproduce all tests and results:**
  ```bash
  .venv/bin/pytest -v tests/test_custody.py                      # 12/12 unit and matrix tests
  .venv/bin/python -m custody.experiments run-matrix             # results/tampering_matrix.json
  .venv/bin/python -m custody.experiments benchmark              # results/benchmarks.json
  .venv/bin/python -m custody.experiments stamp-live             # results/live/live_stamp_summary.json
  .venv/bin/python -m custody.experiments upgrade-live --min-confirmations 6
  .venv/bin/python -m custody.experiments verify-live --min-confirmations 6
  ```
- **Unit test check:** All 12 tests in `tests/test_custody.py` pass in `0.49 s`. They check Merkle proofs for 1 to 17 files, leaf/node domain separation, Ed25519 log integrity, local backdated TSA verification, 80-byte PoW header checks, rejection of un-upgraded `.ots` files, and all 11 tampering scenarios.

---

## 6. Evaluation Results

### 6.1 Main Result: 11-Scenario Tampering and Failure-Mode Matrix

I ran all 11 scenarios automatically with `custody.experiments run-matrix` (full JSON in `results/tampering_matrix.json`):

| ID | Attack / Failure Scenario | A (Per-file OTS) | B (Proposed: Tree + Log + OTS) | C (Unanchored Tree + Log) | D (Tree + Log + RFC 3161 TSA) |
|---|---|---|---|---|---|
| **T1** | Modified evidence file (post-anchor) | Detected | **Detected** | Detected | Detected |
| **T2** | Deleted evidence file (post-anchor) | Detected | **Detected** | Detected | Detected |
| **T3** | Modified custody log entry | N/A (no log) | **Detected** | Detected | Detected |
| **T4** | Truncated custody log (drop tail entry) | N/A (no log) | **Detected** | **Missed** | Detected |
| **T5** | Full file + log rebuild by custodian (valid key) | Detected | **Detected** | **Missed** | Detected |
| **T6** | Injected / substituted extra file in case dir | **Missed** | **Detected** | Detected | Detected |
| **T7** | Forged log entry (untrusted key) | N/A (no log) | **Detected** | Detected | Detected |
| **T8** | Backdated timestamp by compromised TSA (2024 claim in 2026) | Blocked (PoW) | **Blocked (PoW)** | N/A (no timestamp) | **Missed** (`openssl ts -verify` OK) |
| **T9** | Pre-anchor file omission / fabrication | Missed | **Missed** | Missed | Missed |
| **T10** | Split-view equivocation (two conflicting anchored histories) | Missed | **Missed** | Missed | Missed |
| **T11** | Spoofed single block explorer API response | Detected (2-exp) | **Detected** (2-exp + PoW) | N/A (no explorer) | N/A (X.509 CA) |

**What the matrix shows:**
- **Why Approach C is not enough (`T4`, `T5`):** Without an external anchor, dropping the last entry (`T4`) or rebuilding the entire Merkle tree and hash chain with the custodian's own valid key (`T5`) still passes internal verification.
- **Why Approach A is not enough (`T3`, `T4`, `T6`, `T7`):** Stamping files individually cannot catch an unlisted file injected into the case folder (`T6`) and gives no custody trail.
- **Difference between B and D (`T8`):** In `T8`, the local compromised TSA signed a token claiming `Jun 15 12:00:00 2024 GMT` on a file created in December 2026, and `openssl ts -verify` returned `Verification: OK` in `6.18 ms`. Again, this does not mean real regulated QTSPs routinely forge timestamps; it just shows that RFC 3161 relies on keeping the TSA private key uncompromised and legally audited, whereas Bitcoin relies on Proof-of-Work.
- **Blind spots across all designs (`T9`, `T10`):** No anchor detects files left out *before* the first anchor (`T9`), and both B and D let a custodian anchor two contradictory histories for the same case ID (`T10`) unless an external monitor or counterparty pins a single history.
- **Un-upgraded proofs:** In addition to `T1` through `T11`, the verifier explicitly rejects un-upgraded `.ots` files that only hold `PendingAttestation` calendar promises (verified in `tests/test_custody.py::test_unupgraded_pending_ots_proof_rejected` and during the initial live mainnet checks).

### 6.2 Scaling Benchmarks (10, 100, and 1,000 Files)

To see how proof size and verification time scale without hitting public calendars 1,000 times, I ran offline scaling tests (`custody.experiments benchmark`, median of 15 runs; raw output in `results/benchmarks.json`). In this offline benchmark, the synthetic upgraded `.ots` file is minimal (79 B) and uses an in-memory block explorer so that the timing reflects pure local CPU work (file SHA-256 hashing, Merkle verification, Ed25519 signature checks, and PoW header / OpenSSL checks):

| Case Size ($N$) | Metric | A (Per-file OTS) | B (Proposed) | C (Unanchored) | D (Local TSA) |
|---:|---|---:|---:|---:|---:|
| **10 files** | Timestamp submissions | 10 | **1** | 0 | 1 |
| | Anchor proof bytes (offline synthetic / live upgraded) | 790 B (17,255 B live) | **79 B** (1,841 to 1,876 B live) | 0 B | 1,562 B (4,662 B live) |
| | Single-file Merkle inclusion proof | N/A | 365 B | 365 B | 365 B |
| | Case metadata (manifest + log + anchor) | 0 B | 4,795 B | 4,795 B | 4,795 B |
| | Local verification time (median) | 0.37 ms | **0.91 ms** | 0.83 ms | 7.25 ms |
| **100 files** | Timestamp submissions | 100 | **1** | 0 | 1 |
| | Anchor proof bytes (synthetic) | 7,900 B | **79 B** | 0 B | 1,562 B |
| | Single-file Merkle inclusion proof | N/A | 638 B | 638 B | 638 B |
| | Case metadata | 0 B | 15,966 B | 15,966 B | 15,966 B |
| | Local verification time (median) | 3.60 ms | **3.91 ms** | 3.80 ms | 10.94 ms |
| **1,000 files** | Timestamp submissions | 1,000 | **1** | 0 | 1 |
| | Anchor proof bytes (synthetic) | 79,000 B | **79 B** | 0 B | 1,562 B |
| | Single-file Merkle inclusion proof | N/A | 911 B | 911 B | 911 B |
| | Case metadata | 0 B | 127,547 B | 127,547 B | 127,547 B |
| | Local verification time (median) | 37.02 ms | **35.93 ms** | 35.94 ms | 42.90 ms |

**Takeaways from the benchmarks:**
- **Submissions and proof size:** Approach A scales linearly ($O(N)$ submissions and $O(N)$ `.ots` bytes), while B and D stay constant at **1 submission** per anchor. Single-file Merkle inclusion proofs grow logarithmically ($O(\log N)$: `365 B` to `638 B` to `911 B`).
- **Local CPU vs. live network time:** At 1,000 files, local verification is mostly disk SHA-256 hashing (~35 ms) across all four approaches, with Approach D adding ~6 to 7 ms to spawn `openssl ts -verify`. Over the real internet, however, block-explorer I/O dominates: verifying our live Approach B proofs against `blockstream.info` and `blockchain.info` plus checking the 80-byte PoW header for Bitcoin mainnet block `#980901` took **`5.26 s` to `6.48 s`**, and verifying Approach A's 10 separate `.ots` files took **`55.30 s`** (about 10x slower because each file triggered its own explorer queries). By comparison, Approach D verified a cached FreeTSA token offline in **`9.13 ms`**.

### 6.3 Live Network Measurements (Bitcoin Mainnet OTS and FreeTSA)

On `2026-12-20T07:36:36Z`, I ran `custody.experiments stamp-live` on a 10-file synthetic case (raw logs in `results/live/live_stamp_summary.json` and `results/live/live_upgrade_summary.json`), then polled every 30 minutes until the OpenTimestamps proofs upgraded and reached at least 6 Bitcoin mainnet confirmations:

| Live Measurement | Approach A (10 files, OTS) | Approach B (3 runs, OTS) | Approach D (FreeTSA Public RFC 3161) |
|---|---|---|---|
| **Submissions** | 10 | 1 per run | 1 |
| **Submission latency** | ~1.5 to 2.0 s per file | `1,581.42 ms`, `1,882.11 ms`, `2,000.23 ms` | **`465.02 ms`** |
| **Calendars / Authority** | `alice`, `bob`, `catallaxy`, `finney` (all 4 replied) | `alice`, `bob`, `catallaxy`, `finney` (all 4 replied) | `https://freetsa.org/tsr` |
| **Pending proof size** | `7,595 B` total (~760 B/file) | `910 B`, `875 B`, `875 B` | N/A (complete immediately) |
| **Upgraded proof size (final)** | `17,255 B` total (~1,726 B/file) | **`1,876 B`, `1,841 B`, `1,841 B`** | `4,662 B` (`.tsr`) |
| **Finality / confirmation wait** | Block `#980901` (`21.4 min` to block time; 6+ confs observed by `117 min`) | Block `#980901` (`21.4 min` to block time; 6+ confs observed by `117 min`) | **Instant** (`Dec 20 07:37:01.761 2026 GMT`) |
| **Live end-to-end verify time** | `55,297.79 ms` (`55.30 s`, 10/10 verified) | **`5,255.22 ms`, `5,951.37 ms`, `6,475.54 ms`** (3/3 verified) | **`9.13 ms`** (cached FreeTSA certs) |

**Live Bitcoin Mainnet Confirmation Details:**
- **Confirmed Block:** Bitcoin mainnet block **`#980901`** (block hash `000000000000000000017fb3c30497865180a754b19ed7b8e440d874fa7fe04d`, Merkle root `0e4bb68b999a9b9897c89968662ceca4c6a39e4fadd8a2c1bceedebe3e4ee725`, header timestamp `2026-12-20T07:58:04Z`).
- **Calendar behavior observed in real time:** Within 27 minutes of submission (`08:03Z`), `alice` (`tx 6045d98026fdc26754b01d8a0d56a523e9ef047d8558b591552d5c69228d6dc7`) and `bob` (`tx 5ddd7c9d1ec08b4fb7ca07fb09ad5187289a42a38b1c6ff324eddc1dd0904508`) had already anchored the commitments on-chain and were waiting for 6 confirmations. Both upgraded cleanly at the `09:33Z` check (**7 confirmations**, roughly 1 hour 57 minutes after submission, and between the 87-minute and 117-minute polling checks). Meanwhile, `catallaxy` timed out once (5 s limit) and both `catallaxy` and `finney` were still pending nearly 2 hours after submission. This directly confirms why submitting to multiple public calendars matters in practice.
- **Verification checks passed:** All 3 Approach B runs and all 10 Approach A proofs upgraded and passed verification (`ok: true`, 0 errors) across both `blockstream.info` and `blockchain.info`, including local Proof-of-Work validation of the raw 80-byte block `#980901` header.
- **Proof size takeaway:** Once upgraded with real Bitcoin Merkle branches, Approach B's complete `.ots` proof (`1,841` to `1,876 B`) is about **2.5x smaller** than FreeTSA's X.509 `.tsr` token (`4,662 B`) and **9.2x smaller** than Approach A's 10 individual `.ots` proofs (`17,255 B`).

---

## 7. Operations, Cost, Key Lifecycle, and Limits

### 7.1 Operating Model and Cost
- **Open source, no token, no ICO:** The prototype is released as open-source software (MIT license) with no custom token, no ICO, and no protocol fee.
- **Public calendars (prototype setup):** Using public OpenTimestamps calendars (`alice`, `bob`, `catallaxy`, `finney`) costs the user nothing only because operators fund them with community donations ([opentimestamps.org](https://opentimestamps.org)). There is no SLA, and if all calendars storing an un-upgraded stamp go offline before `ots upgrade` runs, that pending proof is lost forever.
- **Real organizational deployment:** An organization that needs reliability would run its own [`opentimestamps-server` (`otsd`)](https://github.com/opentimestamps/opentimestamps-server) and Bitcoin Core node, paying one Bitcoin transaction fee per anchor batch. Cost scales with **how often** the organization anchors and with Bitcoin mempool fee spikes, not with how many files are inside each batch (for example, anchoring once per hour is 24 Bitcoin transactions per day whether there are 10 files or 100,000 files).
- **Why writer inclusion is not a goal:** Evidence custody is intentionally single-writer because only the custodian is supposed to record handling events. Openness belongs on the **verification** side: once upgraded, anyone can verify a proof independently without accounts or vendor permission.

### 7.2 Clock Drift and Key Lifecycle
- **Coarse Bitcoin timestamps:** Bitcoin consensus rules only require a block timestamp to be greater than the Median Time Past (MTP) of the last 11 blocks and within +2 hours of network-adjusted time ([Bitcoin Block Time Rules](https://learnmeabitcoin.com/technical/block/time/)). As a result, Bitcoin anchoring gives a multi-hour existence bound, not exact wall-clock seconds.
- **Single-key trade-offs:** Using one Ed25519 key for the custodian simplifies the prototype, but real custody under ISO/IEC 27037 requires identifying individual handlers. Also, if the custodian loses the private key, they cannot continue signing the log; if a dishonest custodian later leaks their own key on purpose, they might try to claim old logs were forged. In a real system, per-handler keys, HSMs, and anchored key-rotation/revocation records would be needed (anchoring at least proves a log head existed *before* a known key-compromise date).

### 7.3 When a Trusted Third Party Is More Realistic

| Scenario / Goal | Better Fit | Reason |
|---|---|---|
| Domestic court / police custody in Taiwan | **b-JADE (司法聯盟鏈)** + ISO/IEC 27037 | Existing judicial governance, handler training, fast verification |
| EU legal disputes needing burden-of-proof shift | **eIDAS Qualified TSA (QTSP)** + RFC 4998 ERS | Statutory presumption (eIDAS Art. 41(2)) and exact UTC time |
| Regulated financial retention (e.g. SEC 17a-4) | **Cloud WORM (AWS S3 Object Lock Compliance)** | Actively prevents deletion rather than only detecting it later |
| Stopping split-view equivocation | **Transparency Log (Sigstore Rekor / CT)** | Independent monitors catch forked log histories |
| Cross-border, adversarial, or multi-decade archives with no shared legal root | **Bitcoin Anchoring (Approach B / OTS)** | No shared vendor or jurisdiction, no X.509 cert expiry, PoW anti-backdating |
| Strongest legal + cryptographic coverage | **Hybrid (Approach B + Approach D)** | Stamp `anchor_manifest.json` with both a QTSP (legal weight + instant UTC) and Bitcoin (independent long-term witness) |

---

## 8. Conclusion

Building and testing Approaches **A through D** shows that Bitcoin anchoring via OpenTimestamps works cleanly as a low-cost tamper-evidence layer ($O(1)$ submissions per case, sub-kilobyte Merkle proofs, and independent post-upgrade verification) that catches full custodian rebuilds (`T5`) and resists compromised-TSA backdating (`T8`). At the same time, the experiments and real-world review make clear that Bitcoin anchoring does not solve pre-anchor omission (`T9`), split-view equivocation (`T10`), handler-level key management, multi-hour confirmation latency, or statutory legal presumptions. In practice, Bitcoin anchoring makes the most sense not as a drop-in replacement for regulated TSAs, WORM storage, or Taiwan's b-JADE, but as an independent backstop for low-trust, cross-border, or long-term archival cases, or combined with a regulated RFC 3161 TSA in a hybrid setup.

---

## 9. References

1. S. Nakamoto, *"Bitcoin: A Peer-to-Peer Electronic Cash System,"* 2008. [https://bitcoin.org/bitcoin.pdf](https://bitcoin.org/bitcoin.pdf)
2. P. Todd, *"OpenTimestamps: Scalable, Trust-Minimized, Distributed Timestamping with Bitcoin,"* 2016 ([petertodd.org](https://petertodd.org/2016/opentimestamps-announcement)) and [OpenTimestamps](https://opentimestamps.org)
3. IETF RFC 3161, *Time-Stamp Protocol (TSP)*: [https://www.rfc-editor.org/rfc/rfc3161](https://www.rfc-editor.org/rfc/rfc3161)
4. IETF RFC 4998, *Evidence Record Syntax (ERS)*: [https://www.rfc-editor.org/rfc/rfc4998](https://www.rfc-editor.org/rfc/rfc4998)
5. IETF RFC 6962, *Certificate Transparency*: [https://www.rfc-editor.org/rfc/rfc6962](https://www.rfc-editor.org/rfc/rfc6962)
6. ISO/IEC 27037:2012, *Guidelines for identification, collection, acquisition and preservation of digital evidence*: [https://www.iso.org/standard/44381.html](https://www.iso.org/standard/44381.html)
7. EU eIDAS Regulation (EU) No 910/2014 and (EU) 2024/1183: [https://eur-lex.europa.eu/eli/reg/2024/1183/oj](https://eur-lex.europa.eu/eli/reg/2024/1183/oj)
8. Taiwan Ministry of Justice Judicial Consortium Blockchain (b-JADE / 司法聯盟鏈): [https://b-jade.moj.gov.tw/](https://b-jade.moj.gov.tw/)

---

## 10. License

```text
MIT License

Copyright (c) 2026 Ratchanon Hsu

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
