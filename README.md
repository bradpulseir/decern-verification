# Decern Public Verification Challenge (v1.3.1)

An offline, falsifiable verification challenge for Decern's authorization boundary and Stage-0 v2 counterparty receipts.

This repository contains standalone artifacts designed to let security researchers, cryptographic reviewers, and engineers inspect Decern's black-box boundary rules and dual-family post-quantum receipt verifier offline in under two minutes.

Everything runs using only the standard Python library (Python 3.9+) and optional INRIA ProVerif 2.05. Zero pip packages or network connections are required.

## Quick Start (Two-Minute Offline Verification)

Run the checks locally in your terminal (pass `--` before untrusted file paths so leading-dash filenames are never parsed as flags):

```bash
# 1. Verify an authorized Stage-0 v2 Sepolia receipt (Keccak-256 SafeTx wire proof + pinned ML-DSA-65 & SLH-DSA-SHA2-128s seals)
python3 verify_decern_receipt.py --self-test-tamper -- sample_authorized_receipt.json

# 2. Verify a blocked disguised delegatecall receipt (confirms 0 signing attempts + raw wire proof)
python3 verify_decern_receipt.py -- sample_blocked_delegatecall_receipt.json

# 3. Verify tamper detection on a mutated receipt (+1 base unit edit must fail closed with EXIT 1)
python3 verify_decern_receipt.py -- sample_tampered_receipt.json

# 4. Run the exhaustive 1,152-state boundary model checker (v1.3.1)
python3 verify_decern_boundary.py

# 5. Optional: Run the 6-query symbolic Dolev-Yao protocol proof (requires INRIA ProVerif 2.05)
proverif decern_boundary.pv
```

### Expected Output Summary

- `sample_authorized_receipt.json`: Outputs `VERIFY_OK (v1.3.1)` after independently recomputing the Safe v1.4.1 EIP-712 `safeTxHash` and ERC-20 ABI calldata from `wire_proof`, checking minimum 2-of-3 quorum and `subprocess_sealed_store` isolation metadata, verifying the length-prefixed 41-field SHA-256 commitment, and verifying BOTH the NIST FIPS 204 `ML-DSA-65` primary lattice signature (`45c465b1b334f135a84a0ba079d2420d5cc2c7d171f0d17bb41e9c67594e5b1b`) and the NIST FIPS 205 `SLH-DSA-SHA2-128s` stateless SHA-256 hash-based backup signature (`3b2cedfd0dae3c27ea8f3d284ce9041043aa7c22662ca4bf3685f86d4f48ab5d`).
- `sample_blocked_delegatecall_receipt.json`: Outputs `VERIFY_OK (v1.3.1)` confirming that disguised `delegatecall` (`operation_u8 = 1`) payloads are halted before signing with `0` signing attempts.
- `sample_tampered_receipt.json`: Exits with code `1` (`VERIFY_FAILED: wire_proof SafeTx ABI or EIP-712 safeTxHash does not match receipt action`), proving that modifying one base unit in `action` is caught directly by raw EVM wire reconstruction even before checking SHA-256 or post-quantum signatures.
- `verify_decern_boundary.py`: Evaluates all `1,152` Cartesian state combinations (including rolled-back authority epochs) using length-prefixed canonical wire framing bound to `policy_id`, `chain_id`, and `authority_epoch`, with strict exact-type `RailSpec` and runtime input validation, finding `6` valid authorized paths, `1,146` refused attack/replay/rollback/mismatch states, `0` unauthorized co-signatures, and `1,152` of `1,152` tamper mutations caught (`EXIT 0`). In `--verify-receipt` CLI mode, `v1.3.1` rejects unsigned SHA-256 checksum-only receipts and single-seal downgrades fail-closed by default, enforces `--min-authority-epoch`, enforces deterministic refusal-reason precedence, canonicalizes 16-byte and 32-byte hex replay IDs across case and `0x`/`0X` prefixes, and requires dual-PQ `ML-DSA-65` + `SLH-DSA-SHA2-128s` signatures pinned to the official anchors unless `--allow-custom-signer` is explicitly passed.
- `decern_boundary.pv`: Proves all six `v1.3.0` Dolev-Yao queries `true` under INRIA ProVerif 2.05: (1) disguised `op_delegatecall` refusal, (2) cross-chain `chain_mainnet` replay refusal, (3) rolled-back `epoch_stale` refusal even when valid 2-of-3 stale approvals leak on `c`, (4) end-to-end dual-PQ receipt unforgeability at the offline verifier across `tag_pq_approval`, `tag_gate_mldsa`, and `tag_gate_slh_backup`, (5) injective 2-of-3 distinct quorum correspondence with stateful `consumed_nonces` persistence, and (6) lattice-break resilience proving that even if the primary `ML-DSA-65` signing key is publicly leaked on `c`, an attacker still cannot forge a dual-sealed receipt verified under the isolated `SLH-DSA-SHA2-128s` backup key.

## The Four Boundary Invariants

Decern enforces four public invariants across all signing requests:

1. **INV-1 (Zero Caller Keys):** Calling scripts, frontends, and autonomous agents hold zero vault signing keys. They cannot produce a co-signature without passing the external Decern gate.
2. **INV-2 (Raw-Byte Wire Equivalence):** The destination, amount, chain ID, and contract operation unpacked from raw unsigned transaction bytes (`SafeTx` EIP-712 or unsigned EIP-1559 RLP) must match the approved intent digest and policy caps byte-for-byte.
3. **INV-3 (Quorum, Nonce, and Epoch Freshness):** Requires at least 2-of-3 valid `ML-DSA-65` approvals from isolated approver stores tied to an unspent single-use nonce, an active monotonic authority epoch, and an unexpired TTL window.
4. **INV-4 (Dual-PQ Portable Offline Receipts):** Every authorization or refusal emits a standalone v2 receipt bundling the raw EVM wire proof and sealing all 41 fields under both NIST FIPS 204 `ML-DSA-65` (structured Module-LWE/SIS lattice) and NIST FIPS 205 `SLH-DSA-SHA2-128s` (stateless SHA-256 hash-tree, zero lattice assumptions) for offline verification without contacting any server.

## Red-Team Win Conditions

Security researchers are invited to test and challenge these boundary rules. To claim credit, submit reproducible proof-of-concept inputs demonstrating any of the following against the default `v1.3.1` CLI configuration:

1. **Invariant Break:** Cause `verify_decern_boundary.py` or the boundary model to emit an authorized co-signature on wire bytes that deviate from the approved intent digest, exceed policy caps, bypass 2-of-3 quorum, roll back the authority epoch, or reuse an expired or spent nonce.
2. **Verification or Wire-Proof Bypass:** Craft a forged or modified receipt JSON that produces a false `EXIT 0` (false accept) under default pinned invocation of `verify_decern_receipt.py -- <file.json>` or `verify_decern_boundary.py --verify-receipt <file.json>`.
3. **Dual-PQ Cryptographic Forgery:** Produce a valid dual-sealed receipt over an unapproved transaction digest that validates against both pinned Stage-0 v2 trust anchors (`ML-DSA-65` `45c465b1...4e5b1b` and `SLH-DSA-SHA2-128s` `3b2cedfd...48ab5d`).
4. **Symbolic Proof Refutation:** Find an execution trace in `decern_boundary.pv` under ProVerif 2.05 that refutes any of the six verified boundary queries on public channel `c`.

### Security Researcher Hall of Fame & Changelog

- **Anantbir Singh Dhillon (`g0at4nt`)** (Round 3, reported Dec 4, 2026; fixed in `v1.3.1`): Identified six confirmed verifier bugs in `v1.3.0` plus three harness/model boundary gaps now documented explicitly below: (1) `RailSpec` subclass `__eq__` gadget in `evaluate_decern_gate()` (fixed with exact `type(rail) is RailSpec` and identity checks), (2) missing `authority_epoch`, `policy_id`, and `chain_id` binding in `canonical_wire()` and missing `--min-authority-epoch` floor enforcement in both verifiers (fixed in `verify_decern_boundary.py` and `verify_decern_receipt.py`), (3) `SeenSessionsStore` Python API bypass when callers pass pre-built stores containing `0x`-prefixed or `exact_tokens`-only hex IDs (fixed by always rebuilding and canonicalizing `SeenSessionsStore` inside `_normalize_seen_sessions()`), (4) unported case/`0x`-normalized 16-byte and 32-byte hex replay detection in `verify_decern_boundary.py --verify-receipt` (fixed with full canonical replay normalization across `session_id`, `nonce`, and digests), (5) misattributed refusal reasons accepted by `verify_decern_boundary.py --verify-receipt` (fixed by enforcing the gate's deterministic refusal-reason precedence order), and (6) missing upper policy caps on `maxFeePerGas` (`500` gwei), `gasLimit` (`1,000,000`), and `accessList` entries/keys (`16` entries, `32` keys per entry) in the authorized EIP-1559 path of `verify_decern_receipt.py`.
- **Release `v1.3.0` (Internal Deep Cryptographic & Architecture Hardening, Dec 3, 2026):** Upgraded receipts from `v1` to `v2` (`decern.stage0.counterparty_receipt.v2`) with four major structural additions: (1) embedded raw EVM wire proofs (`SafeTx` EIP-712 struct words + calldata and canonical type-2 unsigned EIP-1559 RLP) verified offline via pure-Python Ethereum `Keccak-256` and ABI decoding so verifiers never trust summarized `action` fields, (2) orthogonal NIST FIPS 205 `SLH-DSA-SHA2-128s` stateless SHA-256 hash-based backup co-seals (validated against NIST ACVP FIPS 205 `vsId=53, tcId=1`) alongside NIST FIPS 204 `ML-DSA-65`, degenerate zero-entropy key/signature rejection, role-key separation, homogeneous bundle schema enforcement, and fail-closed rejection of single-seal `v1` downgrades, (3) standalone `decern-pq-approver` OS subprocess isolation (`subprocess_sealed_store`) and durable ACID `redb` replay and monotonic `authority_epoch` persistence (`redb_acid_v1`) across restarts in the 8-scenario Stage-0 runner, and (4) expansion of `verify_decern_boundary.py` to `1,152` Cartesian states and `decern_boundary.pv` to `6/6` INRIA ProVerif 2.05 queries (including leaked-lattice-key resilience), verified across `120/120` QA and historical exploit checks (`258` runtime/API type inputs) and `121/121` hostile fuzz vectors.
- **Anantbir Singh Dhillon (`g0at4nt`)** (Round 2, reported Nov 30, 2026; fixed in `v1.2.1`): Identified three defensive edge cases in the `v1.2.0` Python verifiers: (1) case-sensitive and `0x`/`0X`-prefix-sensitive 32-byte hex digest matching in `--seen-sessions-file`, (2) coupling of `--allow-custom-signer` to Stage-0 policy enforcement bypass plus `"pinned"` stdout wording when key pinning was disabled, and (3) unguarded non-integer runtime inputs (`NaN`, floats, booleans) when importing `evaluate_decern_gate()` directly as a Python API.
- **Anantbir Singh Dhillon (`g0at4nt`)** (Round 1, reported Nov 30, 2026; fixed in `v1.2.0`): Identified three offline Python verifier CLI findings in `v1.1.0`: (1) unpinned default signer-key acceptance when `--pin-pubkey-sha256` was omitted in `verify_decern_receipt.py`, (2) `1-of-1` quorum threshold acceptance (`threshold_required: 1`) on authorized receipts in `verify_decern_receipt.py`, and (3) unkeyed SHA-256 checksum acceptance in `verify_decern_boundary.py --verify-receipt`. Core NIST FIPS 204 `ML-DSA-65` cryptography and the INRIA ProVerif 2.05 proof were unaffected.

### Responsible Disclosure

Submit reproducible findings with command-line steps to Brad Listermann at `brad@privinet.net`. Confirmed findings receive public Hall of Fame attribution.

## Prototype Scope and Out of Scope Today

To keep engineering expectations clear, the following limitations define what is explicitly out of scope today:

- **Signet and Sepolia Prototype:** This repository reflects research prototypes targeting Bitcoin signet and Ethereum Sepolia. It does not custody production funds or real assets, and an external human cryptographic and application-security review is being arranged.
- **Stateless Reference Gate Function (`evaluate_decern_gate()`):** `evaluate_decern_gate()` inside `verify_decern_boundary.py` is a pure stateless reference function whose `valid_ml_dsa_65_approvals`, `nonce_consumed`, `ttl_expired`, and `epoch_rolled_back` flags are caller-supplied inputs rather than live signature verifications or a stateful database. Production `ML-DSA-65` approver verification and durable ACID `redb` nonce/epoch persistence execute inside the Stage-0 gate.
- **Detached Boundary-Signer Receipt Scope (Stage-0 Quorum Attestation):** While `v1.3.x` receipts embed raw EVM `SafeTx` or unsigned EIP-1559 wire bytes and dual-family (`ML-DSA-65` + `SLH-DSA-SHA2-128s`) boundary seals, individual receipts attest the gate's own signed execution record (`approved_approver_ids_hex`) rather than bundling raw multi-kilobyte per-approver `ML-DSA-65` signatures against a pinned approver registry (planned for `v1.4`) or external RFC 3161 Timestamp Authority tokens.
- **ProVerif Symbolic Model Abstractions (`decern_boundary.pv`):** In `decern_boundary.pv`, single-claim nonce atomicity is modeled via a ProVerif `restriction` axiom (`NonceClaimedOnce`) abstracting the atomic `redb` transaction over `get`/`insert`, 3-slot distinct approvers are modeled symbolically (while the Python reference function accepts an integer approval count), and numeric `cand_amount` policy-cap checks are enforced in the concrete Python and Rust verifiers rather than in ProVerif's symbolic term algebra.
- **Stateless Offline File Checker vs. Durable Gate Store:** While the Stage-0 gate persists consumed nonces, sessions, digests, and monotonic authority epochs inside an ACID `redb` database across restarts, `verify_decern_receipt.py` and `verify_decern_boundary.py` are offline file checkers; cross-file replay and freshness enforcement require passing `--seen-sessions-file` and `--now-unix-secs`.
- **Unsigned EIP-1559 Sender Binding:** Safe v1.4.1 EIP-712 `SafeTx` binds `safe_address` inside `domainSeparator.verifyingContract`, whereas an unsigned EIP-1559 type-2 RLP digest (`keccak256(0x02 || rlp)`) carries no intrinsic `from` address prior to downstream key-share selection.
- **Single-Host OS Kernel and Hardware Boundary:** Although `decern-pq-approver` executes in separate OS child processes over pipes against hybrid-sealed key stores, all processes in the Stage-0 trial run on a single host without multi-host physical separation, dedicated FIPS 140-3 Level 3 HSMs, or hardware monotonic counters. Host OS kernel compromise and physical side-channels are outside current test scope.
- **Local Disk Snapshot Rollback:** Local disk or VM snapshot restoration can roll back a single-host `redb` file unless paired with an external append-only witness or hardware counter.
- **Downstream Settlement and Classical L1 Signatures:** Upstream gateway checks do not confirm downstream L1 block finality, and underlying layer-1 rail signatures (Bitcoin Taproot Schnorr and Ethereum ECDSA) remain standard classical primitives required by network consensus rules.

## Repository Contents (v1.3.1)

| File | Size (Bytes) | Locked SHA-256 Digest | Role |
| :- | -: | :- | :- |
| `verify_decern_receipt.py` | 115,434 | `9bca4dd4792da1039cefa968f7ca4afc55561e81074592483db931f7c79fd66a` | Pure-Python `Keccak-256` wire proof + dual-PQ (`ML-DSA-65` & `SLH-DSA-128s`) Stage-0 v2 verifier (`v1.3.1`) |
| `verify_decern_boundary.py` | 67,985 | `cb031f081fb3b7c3a9d65ff26722fbccbcfb51a860f2b958cedcdd96e5074d7d` | 1,152-state boundary checker + dual-PQ boundary receipt validator (`v1.3.1`) |
| `decern_boundary.pv` | 12,972 | `17d6c42d1c6c43ddeabd44bbe0b059300e153649dab7dc08c9c14c176e94fc7d` | Machine-checked INRIA ProVerif 2.05 6-query symbolic model (`v1.3.0`, unchanged) |
| `sample_authorized_receipt.json` | 29,636 | `c14b79664857e49481b926d60b7012023a669a00ed74cdaba43deee9f3dd732d` | Valid Stage-0 v2 Sepolia authorized USDC Safe sweep receipt (dual-PQ + wire proof) |
| `sample_blocked_delegatecall_receipt.json` | 29,644 | `a811b12662d010d178d47d165043b61de425aad65eed2e3a5a3040a561b58b2c` | Blocked disguised `delegatecall` v2 receipt (`0` signing attempts + wire proof) |
| `sample_tampered_receipt.json` | 29,636 | `0285a76771d04682856587a92ef50e47d86314cb7592dcb507e484dfbc9f39e6` | Hostile vector (`+1` base unit edit) caught by raw EVM wire proof (`EXIT 1`) |
| `CHALLENGE_MANIFEST_SHA256.txt` | 2,773 | `1aa1e6f6310961dd94eb591f4d73e2770bd54603c24d6edfc27a62e0a4e916d6` | Locked SHA-256 manifest and ProVerif / Round 3 verification summary (`v1.3.1`) |
