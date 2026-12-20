# Decern by PriviNet Public Verification Challenge (v1.5.0)

An offline, falsifiable verification suite for the Decern by PriviNet pre-execution authorization gate and offline-verifiable cryptographic decision records.

> **Disambiguation Notice:** Decern by PriviNet (`https://privinet.net/decern`) is unaffiliated with `github.com/anivar/decern`.

This repository contains standalone artifacts designed to let security researchers, cryptographic reviewers, and engineers verify Decern by PriviNet's black-box boundary rules, pluggable human approver attestations, hash-chained receipt sequences, raw wire proofs, and dual-family post-quantum seals offline in under two minutes.

Everything runs using only the Python 3 standard library (Python 3.9+) and optional Docker (or local INRIA ProVerif 2.05). Zero pip packages or network connections are required.

## Quick Start (Two-Minute Offline Verification)

Run the checks locally in your terminal (pass `--` before untrusted file paths so leading-dash filenames are never parsed as flags):

```bash
# 1. Run the 24-vector real dual-PQC corpus verifier (< 2 seconds offline)
#    Verifies real wire decoding (Safe EVM Circle Sepolia USDC 0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238,
#    Fireblocks API Cosigner Callback, Enterprise REST Webhook), Ed25519 / WebAuthn P-256 / EIP-712
#    approver_attestations[] against authorized_approvers.json, sequence_number + previous_receipt_sha256
#    hash-chain continuity, ML-DSA-65, and SLH-DSA-SHA2-128s signatures.
python3 verify_pqc_corpus.py

# 2. Verify backwards-compatible v1.3.1 authorized Sepolia receipt (Keccak-256 SafeTx wire proof + dual-PQ)
python3 verify_decern_receipt.py --self-test-tamper -- sample_authorized_receipt.json

# 3. Verify backwards-compatible v1.3.1 blocked disguised delegatecall receipt (0 signing attempts)
python3 verify_decern_receipt.py -- sample_blocked_delegatecall_receipt.json

# 4. Verify tamper detection on a mutated receipt (+1 base unit edit must fail closed with EXIT 1)
python3 verify_decern_receipt.py -- sample_tampered_receipt.json

# 5. Run the 1,152-State Deterministic Policy & Tamper Reference Matrix
python3 verify_decern_boundary.py

# 6. Reproduce all 6 INRIA ProVerif 2.05 formal proofs in 1 command via Docker (< 60 seconds)
./scripts/reproduce_proverif.sh
```

### Expected Output Summary

- `verify_pqc_corpus.py`: Outputs `RESULT: ALL 24 REAL DUAL-PQC VECTORS VERIFIED OFFLINE (EXIT 0)` in under 2 seconds after verifying 12 hash-chained valid v3 receipts (6 authorized + 6 zero-attempt blocked refusals across Safe EVM Circle Sepolia USDC `0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238`, Fireblocks API Cosigner Callback, and Enterprise REST Webhook API), rejecting all 12 hostile vectors fail-closed (replay-blocked, expired-quorum, +1 tampered-amount, and rogue unauthorized-approver), and rejecting a simulated missing-sequence chain gap fail-closed.
- `sample_authorized_receipt.json` (archival `v1.3.1` backwards-compatibility fixture): Outputs `VERIFY_OK (Decern by PriviNet v1.5.0)` after independently recomputing the Safe v1.4.1 EIP-712 `safeTxHash` and ERC-20 ABI calldata from `wire_proof`, checking minimum 2-of-3 quorum and `subprocess_sealed_store` isolation metadata, verifying the length-prefixed 41-field SHA-256 commitment, and verifying BOTH the NIST FIPS 204 `ML-DSA-65` primary lattice signature (`45c465b1...4e5b1b`) and the NIST FIPS 205 `SLH-DSA-SHA2-128s` stateless SHA-256 hash-based backup signature (`3b2cedfd...48ab5d`).
- `sample_blocked_delegatecall_receipt.json`: Outputs `VERIFY_OK (Decern by PriviNet v1.5.0)` confirming that disguised `delegatecall` (`operation_u8 = 1`) payloads are halted before signing with `0` signing attempts.
- `sample_tampered_receipt.json`: Exits with code `1` (`VERIFY_FAILED: wire_proof SafeTx ABI or EIP-712 safeTxHash does not match receipt action`), proving that modifying one base unit in `action` is caught directly by raw EVM wire reconstruction even before checking SHA-256 or post-quantum signatures.
- `verify_decern_boundary.py` (`1,152-State Deterministic Policy & Tamper Reference Matrix`): Evaluates all `1,152` Cartesian policy and tamper combinations using length-prefixed canonical wire framing bound to `policy_id`, `chain_id`, and `authority_epoch`, finding `6` valid authorized paths, `1,146` refused attack/replay/rollback/mismatch states, `0` unauthorized co-signatures, and `1,152` of `1,152` tamper mutations caught (`EXIT 0`).
- `decern_boundary.pv` (`./scripts/reproduce_proverif.sh` / `Dockerfile.proverif`): Builds pinned INRIA ProVerif 2.05 and proves all 6 Dolev-Yao queries `true` in under 60 seconds: (1) disguised `op_delegatecall` refusal, (2) cross-chain `chain_mainnet` replay refusal, (3) rolled-back `epoch_stale` refusal, (4) end-to-end dual-PQ receipt unforgeability at the offline verifier, (5) injective 2-of-3 distinct quorum correspondence with stateful `consumed_nonces` persistence, and (6) lattice-break resilience under leaked `ML-DSA-65` key.

## Verified Today Offline vs. What's Next

### Verified Today Offline

- **24-Vector Real Dual-PQC Corpus (`verify_pqc_corpus.py`)**: Real wire decoding across Safe EVM Circle Sepolia USDC (`0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238`), Fireblocks API Cosigner Callback, and Enterprise REST Webhook payloads, verified offline with pluggable human approver signatures (Ed25519, ECDSA P-256 WebAuthn, EIP-712) against `authorized_approvers.json`, unbroken `sequence_number` and `previous_receipt_sha256` hash chains, `policy_sha256` binding, NIST FIPS 204 `ML-DSA-65`, and NIST FIPS 205 `SLH-DSA-SHA2-128s`.
- **1,152-State Deterministic Policy & Tamper Reference Matrix (`verify_decern_boundary.py`)**: Exhaustive state-space check of all 1,152 policy, quorum, epoch, replay, and +1 tamper combinations (`0` unauthorized co-signatures, `1,152/1,152` tamper mutations caught).
- **1-Command Dockerized INRIA ProVerif 2.05 Proofs (`Dockerfile.proverif` + `scripts/reproduce_proverif.sh`)**: Reproduces all 6 formal symbolic protocol proofs locally in under 60 seconds.
- **Full `v1.3.1` Backwards Compatibility**: Archival `v1.3.1` Stage-0 v2 receipts verify unchanged under `verify_decern_receipt.py v1.5.0`.

### What's Next

1. **Native Signer Connectors (Co-Configured With Design Partners)**: Live capture adapters for Okta / Microsoft Entra YubiKey passkeys (public sector & enterprise), Fireblocks API Cosigner Callbacks, and Safe EIP-712 hardware wallets.
2. **Zero-Omission Completeness Checkpoints**: Scheduled Merkle-root anchoring so outside auditors can verify zero historical receipts or refusals were omitted from an exported audit window.
3. **Turnkey Fail-Closed Recovery Drills**: Automated 10-day buyer-signer sandbox harness measuring latency budgets, duplicate-request rejection, and fail-closed recovery.
4. **Independent Third-Party Cryptographic & Rust Gate Audit**: External security review of the private Rust enforcement gate scheduled alongside initial design-partner evaluations.

## Two Concrete Integration Sockets & 10-Day Controlled Pilot Criteria

Decern by PriviNet integrates as an additive pre-execution control plane without replacing your existing vault or identity provider:

1. **Isolated Pre-Execution Webhook Gate** (Public Sector, State of California CDT Jan 6, 2027 track, and Regulated Enterprise APIs): Inspects raw HTTP JSON action payloads, enforces human quorum attestations, and emits tamper-evident, offline-verifiable cryptographic decision records.
2. **Safe Transaction Guard / Fireblocks API Cosigner Callback** (Digital-Asset Treasuries): Inspects raw unsigned `SafeTx` EIP-712 bytes or Fireblocks cosigner callback payloads before downstream signing occurs.

Every 10-day controlled pilot is scored against three measurable pass criteria:

1. Approved actions execute once.
2. Refused actions produce a signed refusal receipt with zero downstream signer invocations.
3. An outside reviewer reconstructs and verifies the full exported batch offline without trusting Decern by PriviNet or the execution vendor.

## Security Researcher Hall of Fame & Changelog

- **Release `v1.5.0` (Dec 19, 2026):** Added pluggable human `approver_attestations[]` verification (Ed25519, ECDSA P-256 WebAuthn, EIP-712) against external `authorized_approvers.json`, monotonic `sequence_number` and `previous_receipt_sha256` hash-chain batch verification, `policy_sha256` binding, the 24-vector real dual-PQC corpus (`verify_pqc_corpus.py`, `< 2s` offline), Circle's official Sepolia USDC address (`0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238`), honest relabeling of `verify_decern_boundary.py` as the `1,152-State Deterministic Policy & Tamper Reference Matrix`, 1-command Dockerized INRIA ProVerif 2.05 (`Dockerfile.proverif` + `scripts/reproduce_proverif.sh`), and standardized `"Decern by PriviNet"` branding while preserving 100% `v1.3.1` backwards compatibility.
- **Anantbir Singh Dhillon (`g0at4nt`)** (Round 3, Dec 4, 2026; fixed in `v1.3.1`): Identified six confirmed verifier bugs in `v1.3.0` plus three harness/model boundary gaps (fixed with exact `RailSpec` type checks, `--min-authority-epoch`, canonical `SeenSessionsStore` normalization, refusal-reason precedence, and EIP-1559 fee/gas/access-list caps).
- **Release `v1.3.0` (Dec 3, 2026):** Upgraded receipts to `v2` with embedded raw EVM wire proofs (`Keccak-256`), orthogonal NIST FIPS 205 `SLH-DSA-SHA2-128s` backup seals alongside `ML-DSA-65`, subprocess approver isolation, ACID `redb` replay/epoch persistence, and 6/6 INRIA ProVerif 2.05 queries.
- **Anantbir Singh Dhillon (`g0at4nt`)** (Rounds 1 & 2, Nov 30, 2026; fixed in `v1.2.0` & `v1.2.1`): Identified CLI key pinning, quorum threshold, unkeyed checksum, hex-prefix replay normalization, and Python API type-guard edge cases.

### Responsible Disclosure

Submit reproducible findings with command-line steps to Brad Listermann at `brad@privinet.net`. Confirmed findings receive public Hall of Fame attribution. U.S. provisional patent 64/130,485 pending.

## Repository Contents (v1.5.0)

| File | Size (Bytes) | Locked SHA-256 Digest | Role |
| :- | -: | :- | :- |
| `verify_decern_receipt.py` | 163,552 | `9223c5a9ebb9294f6a1c8a2402bb6d59b6e830aa72006a677813d0d110d29ada` | Pure-Python wire proof + pluggable approver attestations + hash-chain + dual-PQ (`ML-DSA-65` & `SLH-DSA-128s`) verifier (`v1.5.0`, backwards compatible with `v1.3.1`) |
| `verify_decern_boundary.py` | 68,519 | `007eb9826af05de76e872b0ef024d731d4eae627e2fd5859f033abeb09e580ad` | `1,152-State Deterministic Policy & Tamper Reference Matrix` + dual-PQ boundary receipt validator (`v1.5.0`) |
| `verify_pqc_corpus.py` | 7,287 | `5be4913c44ad7450e005c9ed7a19e129f2e46d88c8e56a21348f551e1a776117` | 24-vector real dual-PQC corpus runner (`< 2s` offline, real wire + approver + ML-DSA-65 + SLH-DSA-128s) |
| `pqc_corpus_v15.json` | 761,585 | `a2e89e3a11900a158db36048fb7a07dce26388732e01e47554bd71ba9ef8f6b2` | 24 real dual-PQC-signed v3 receipts across Safe EVM Circle Sepolia USDC, Fireblocks Cosigner Callback, and Enterprise REST Webhook |
| `authorized_approvers.json` | 954 | `60d691ad963e11511cd20d33a7063456764f7f42575ed0e50106b35f281a43c7` | External authorized approver roster (Ed25519, WebAuthn P-256, EIP-712) |
| `decern_boundary.pv` | 12,972 | `17d6c42d1c6c43ddeabd44bbe0b059300e153649dab7dc08c9c14c176e94fc7d` | Machine-checked INRIA ProVerif 2.05 6-query symbolic model |
| `Dockerfile.proverif` | 1,133 | `aedabd993c24fe1ba14746d973c67d9557fe9bfbad3a4492cc09e9ffd71bb00b` | Pinned INRIA ProVerif 2.05 container for 1-command formal proof reproduction |
| `scripts/reproduce_proverif.sh` | 1,348 | `28d5134a81e2d634acd4748110fb586fa582417cf66fdbe6d8806957b24f98f4` | 1-command shell runner for Dockerized ProVerif 2.05 |
| `sample_authorized_receipt.json` | 29,636 | `c14b79664857e49481b926d60b7012023a669a00ed74cdaba43deee9f3dd732d` | Archival `v1.3.1` Stage-0 v2 authorized USDC Safe sweep receipt (backwards-compat fixture) |
| `sample_blocked_delegatecall_receipt.json` | 29,644 | `a811b12662d010d178d47d165043b61de425aad65eed2e3a5a3040a561b58b2c` | Archival `v1.3.1` blocked disguised `delegatecall` receipt (`0` signing attempts) |
| `sample_tampered_receipt.json` | 29,636 | `0285a76771d04682856587a92ef50e47d86314cb7592dcb507e484dfbc9f39e6` | Archival `v1.3.1` hostile vector (`+1` base unit edit) caught by raw EVM wire proof (`EXIT 1`) |
| `CHALLENGE_MANIFEST_SHA256.txt` | 3,971 | `8926b9b1933742ace868ec8a4ee6b7483536dc6fcd10d9a7674db0f92981c955` | Locked SHA-256 manifest and v1.5.0 verification summary |
