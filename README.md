# Evidence Custody with Bitcoin Anchoring

Prototype and evaluation code for my NTU Blockchain Introduction term project comparing four digital evidence custody architectures:

- **Approach A:** Individual OpenTimestamps proof per file (no case Merkle tree or custody log).
- **Approach B (Proposed):** Domain-separated SHA-256 case Merkle tree (RFC 6962 style) + Ed25519-signed hash-chained custody log + periodic OpenTimestamps anchoring to Bitcoin.
- **Approach C:** Same case Merkle tree and signed custody log as B, with no external anchor.
- **Approach D:** Same case Merkle tree and signed custody log as B, anchored via an RFC 3161 Time-Stamp Authority (tested with live FreeTSA and a local compromised OpenSSL TSA).

## Repository Layout

- `Proposal.md`: Project proposal.
- `Report.md`: Full term project report with tampering matrix, scaling benchmarks, live mainnet measurements, and honest limitations.
- `src/custody/`: Core Python implementation (`merkle.py`, `log.py`, `ots_anchor.py`, `tsa_anchor.py`, `approaches.py`, `experiments.py`).
- `tests/test_custody.py`: Automated unit and tampering-matrix test suite (12 tests).
- `results/`: Saved experiment outputs (`tampering_matrix.json`, `benchmarks.json`, and confirmed Bitcoin mainnet block `#980901` + FreeTSA proofs under `results/live/`).

## Setup

Requires Python 3.11 or 3.12 (tested on Python 3.12.15) and `openssl` (tested on OpenSSL 3.6.5).

```bash
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -e ".[dev]"
```

(Standard `python3.12 -m venv .venv && .venv/bin/pip install -e ".[dev]"` also works.)

## Running Tests and Experiments

```bash
# 1. Run unit and 11-scenario tampering matrix tests
.venv/bin/pytest -v tests/test_custody.py

# 2. Re-run the 11-scenario tampering & failure-mode matrix
.venv/bin/python -m custody.experiments run-matrix

# 3. Re-run 10 / 100 / 1,000-file scaling benchmarks
.venv/bin/python -m custody.experiments benchmark

# 4. Verify the saved live Bitcoin mainnet (#980901) & FreeTSA proofs in results/live/
.venv/bin/python -m custody.experiments verify-live --min-confirmations 6
```

To submit fresh live timestamps to public OpenTimestamps calendars and FreeTSA (and upgrade them after Bitcoin confirms 6 blocks, typically 1 to 4+ hours):

```bash
.venv/bin/python -m custody.experiments stamp-live
.venv/bin/python -m custody.experiments upgrade-live --min-confirmations 6
```

## License

MIT License (see `LICENSE`).
