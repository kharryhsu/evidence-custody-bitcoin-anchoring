# Evidence Custody with Bitcoin Anchoring - Proposal

**Author:** 許如來 (R15922179)  
**Report:** https://hackmd.io/ZQygrr4ASKSFW74mLRfSLg

## 1. Motivation

In cross-border disputes, whistleblower disclosures, long-term archiving, or adversarial audits, one party (the custodian) usually holds both the evidence files and the handling log. Because the custodian controls everything, an outside verifier can always accuse them of editing a file or rewriting the log later. To check the custodian's claim, an external verifier needs two things: proof that the files existed unchanged before some point in time, and proof that the custody log was not rebuilt afterward.

**Why blockchain?** A hash-chained log catches single edits inside the log. However, if the custodian controls the database and the signing key, they can rebuild the whole chain from entry 0 and it will still look valid. Anchoring a short hash commitment to a public blockchain creates an external reference that the custodian cannot rewrite on their own. Any post-anchor change to the files or the log will mismatch the anchored commitment.

**Why not a trusted third party?** In ordinary domestic legal or corporate settings where everyone trusts the same regulator or court system, non-blockchain or permissioned systems are usually more practical and have stronger legal backing. Real organizations already use regulated RFC 3161 Time-Stamp Authorities (often paired with RFC 4998 Evidence Record Syntax for long-term renewal), cloud WORM storage (like AWS S3 Object Lock Compliance Mode), verifiable transparency logs (like RFC 6962 or Sigstore Rekor), or consortium chains (such as Taiwan's judicial consortium blockchain, b-JADE). A TSA works fine when the verifier trusts the authority and its legal framework (for example, EU eIDAS Qualified Trust Service Providers). It becomes weaker when there is no mutually trusted jurisdiction, when a TSA key could be hacked or pressured into backdating a stamp, or when proofs need to stay verifiable decades after a TSA certificate expires. In this project, I want to test where that line actually is, rather than claiming Bitcoin should replace TSAs everywhere.

Only the custodian writes to the log, so there is no multi-writer consensus problem here. Bitcoin is just a public witness that cannot be edited. It is not the database.

## 2. Solution

OpenTimestamps already handles Bitcoin anchoring and Merkle batching, so I use it as the anchoring layer and build the custody layer on top:

1. **Commit:** Put all evidence files in a case (normalized relative paths, sizes, and SHA-256 hashes) into a domain-separated SHA-256 Merkle tree (following RFC 6962) and generate an inclusion proof for each file.
2. **Log:** Record handling events in a hash-chained custody log. Each entry is signed with an Ed25519 key held by the custodian over `(seq, prev_hash, case_id, event, file_hash, case_merkle_root, claimed_utc, actor)`.
3. **Anchor:** Periodically stamp a small anchor manifest that binds both the case Merkle root and the current log head using OpenTimestamps.
4. **Verify:** Check the files, Merkle proofs, Ed25519 signatures, log chain continuity, and the anchored commitment against Bitcoin.

OpenTimestamps only stamps a hash, so it does not require signatures. Signatures are used only inside the custody log.

## 3. Design Considerations

- **Tools and header verification:** Python, `opentimestamps-client`, OpenSSL (`openssl ts`), and the `cryptography` library. Truly trust-minimized Bitcoin verification requires running a local (pruned) Bitcoin Core node. Since I do not run a full node on my test machine, my prototype falls back to querying two independent public block explorers (`blockstream.info` and `blockchain.info`, with `api.blockcypher.com` as backup) and checking the raw 80-byte Proof-of-Work block header locally. I treat public block explorers as a convenience fallback with a real trust trade-off, not as fully trustless verification. Approach D uses a real public RFC 3161 TSA (FreeTSA) for normal operation and a local OpenSSL TSA to test the compromised-TSA backdating case.
- **Chain and capacity:** Bitcoin through OpenTimestamps. Public calendar servers aggregate many hashes into one Merkle tree before sending a Bitcoin transaction, so per-file throughput is not limited by Bitcoin block space. Instead, calendar uptime and batching schedules determine how fast proofs finish.
- **Confirmation time, finality, and clock accuracy:** Although Bitcoin averages one block every 10 minutes, public OpenTimestamps calendars batch requests and bump fees over time, so real confirmation usually takes hours rather than 10 minutes. I will measure real mainnet timings instead of guessing. Because Bitcoin finality is probabilistic, I require 6 confirmations before accepting an anchor. Also, Bitcoin consensus lets block timestamps drift between the Median Time Past (last 11 blocks) and about 2 hours ahead of network time, so Bitcoin anchors only give rough multi-hour time bounds, not exact UTC seconds.
- **Cost and operation:** Open source, no token, no ICO. Public OpenTimestamps calendars are free to end users only because volunteers fund them through donations, which means there is no SLA. If a real organization needed uptime guarantees, it would have to host its own calendar server (`otsd`) and Bitcoin node and pay one Bitcoin transaction fee per batch. That cost depends on anchoring frequency and Bitcoin mempool fees, amortized over all files in the batch.
- **Inclusion and lifecycle:** After a proof is upgraded with its Bitcoin block attestation, verification no longer needs the calendar server. It only needs the `.ots` file, evidence files, custody log, custodian public key, and Bitcoin block headers. Before upgrade, however, calendar uptime matters: if all calendars drop a pending proof before it is upgraded, the proof cannot be completed. **Writer inclusion is not a goal** here because evidence custody is intentionally single-writer (only the custodian records handling actions). Openness is on the **verification** side, where anyone can verify a proof without permission or an account.

## 4. Expected Outcomes

**Deliverables:** A working Python prototype (`src/`) and a written report (`Report.md`) with measurements and a security analysis. The main result is the tampering and failure-mode matrix.

**Evaluation.** I will implement and compare four approaches:

| | Approach |
|---|---|
| A | Timestamp each file separately with OpenTimestamps |
| B | Case Merkle tree and signed custody log, anchored with OpenTimestamps (proposed) |
| C | Case Merkle tree and signed custody log with no public anchor |
| D | Same as B, but anchored with an RFC 3161 TSA instead of Bitcoin |

Approaches B and D share the exact same Merkle tree and custody log code; only the anchoring backend changes.

I will measure proof size, verification time, and number of timestamp submissions across synthetic cases of 10, 100, and 1,000 files, along with real mainnet OpenTimestamps confirmation times. The tampering matrix covers: a modified or deleted file, a modified or truncated log entry, a full file-and-log rebuild by the custodian, an extra injected file, a forged log entry signed with the wrong key, a backdated stamp from a compromised TSA (modeled with a local OpenSSL TSA to test the cryptographic boundary of RFC 3161, not to suggest audited QTSPs routinely cheat), pre-anchor omission, split-view equivocation (anchoring two different histories for the same case), un-upgraded `.ots` proofs, and a spoofed single block explorer.

**Expected results:** Approach B should detect post-anchor changes to files or log entries, including a full log rebuild. Approach C cannot expose a full custodian rebuild or tail truncation without an external reference. Approach A timestamps files one by one, so submissions and proof sizes grow linearly with file count and it cannot check case membership or custody history. Approach D gives similar tamper detection to B with instant confirmation and exact UTC time, but its time guarantee depends on trusting the TSA key. All four approaches fail on pre-anchor omission, and Approach B alone does not stop split-view equivocation unless anchors are tied to a publicly monitored case stream.

**Limits:**
- **No proof of creation time or truth:** A timestamp only shows the data existed no later than the attestation window (within about 2 hours on Bitcoin), not when it was first created or whether the content is truthful.
- **Pre-anchor gap:** Anything omitted or faked before the first anchor cannot be caught or recovered.
- **Split-view equivocation:** Anchoring to Bitcoin shows that a log state existed by time $T$, not that it is the only log the custodian ever made for that case. Stopping equivocation requires an external monitor or counterparty holding prior receipts.
- **Single-key limitations:** One Ed25519 key for the whole custodian does not separate individual handlers (unlike ISO/IEC 27037 procedures) and does not handle key loss or intentional key leakage (repudiation) without a key-rotation/revocation scheme.
- **Legal weight:** Unlike an EU eIDAS Qualified Electronic Time Stamp, which shifts the burden of proof to the challenger, a Bitcoin timestamp has no automatic statutory presumption and still needs supporting expert explanation in court.

## 5. Related Work

- [OpenTimestamps](https://opentimestamps.org) (anchoring layer and baseline for Approach A)
- [RFC 3161, Time-Stamp Protocol](https://www.rfc-editor.org/rfc/rfc3161) (baseline for Approach D)
- [RFC 4998, Evidence Record Syntax (ERS)](https://www.rfc-editor.org/rfc/rfc4998) (long-term archival timestamp renewal without blockchain)
- [RFC 6962, Certificate Transparency](https://www.rfc-editor.org/rfc/rfc6962) (domain-separated Merkle trees and append-only transparency logs)
- [Haber and Stornetta (1991), "How to Time-Stamp a Digital Document"](https://doi.org/10.1007/BF00196791), *Journal of Cryptology* (hash-linked timestamping)
- [Nakamoto (2008), "Bitcoin: A Peer-to-Peer Electronic Cash System"](https://bitcoin.org/bitcoin.pdf) (Proof-of-Work security basis)
- [Taiwan Ministry of Justice b-JADE (司法聯盟鏈)](https://b-jade.moj.gov.tw/) and [EU eIDAS Regulation (EU) 910/2014 / 2024/1183](https://eur-lex.europa.eu/eli/reg/2024/1183/oj) (real-world institutional and legal context)
