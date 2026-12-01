# Decern Public Verification Challenge (v1.2.1)

An offline, falsifiable verification challenge for Decern's authorization boundary and Stage-0 counterparty receipts.

This repository contains standalone artifacts designed to let security researchers, cryptographic reviewers, and engineers audit Decern's black-box boundary rules and receipt verifier offline in under two minutes.

Everything runs using only the standard Python library (Python 3.9+) and optional INRIA ProVerif 2.05. Zero pip packages or network connections are required.

## Quick Start (Two-Minute Offline Verification)

Run the checks locally in your terminal:

```bash
# 1. Verify an authorized Stage-0 Sepolia receipt (pinned ML-DSA-65 signature + SHA-256 commitment + >=2 quorum)
python3 verify_decern_receipt.py sample_authorized_receipt.json --self-test-tamper

# 2. Verify a blocked disguised delegatecall receipt (confirms 0 signing attempts)
python3 verify_decern_receipt.py sample_blocked_delegatecall_receipt.json

# 3. Verify tamper detection on a mutated receipt (+1 base unit edit must fail closed with EXIT 1)
python3 verify_decern_receipt.py sample_tampered_receipt.json

# 4. Run the exhaustive 864-state boundary model checker (v1.2.1)
python3 verify_decern_boundary.py

# 5. Optional: Run the machine-checked symbolic Dolev-Yao protocol proof (requires INRIA ProVerif 2.05)
proverif decern_boundary.pv
```

### Expected Output Summary

- `sample_authorized_receipt.json`: Outputs `VERIFY_OK (v1.2.1)` with valid SHA-256 integrity, minimum 2-of-3 quorum checks, Stage-0 policy cap checks, and valid NIST FIPS 204 `ML-DSA-65` signature verification pinned by default to the official Stage-0 signer key (`6eabf8cebc2885d4c1b9cb238932b9c1dc841648da6891ba2d76913c3e2d90a5`).
- `sample_blocked_delegatecall_receipt.json`: Outputs `VERIFY_OK (v1.2.1)` confirming that disguised `delegatecall` operations are halted before signing with `0` signing attempts.
- `sample_tampered_receipt.json`: Exits with code `1` (`VERIFY_FAILED: SHA-256 integrity mismatch`), proving that modifying one base unit invalidates the receipt seal.
- `verify_decern_boundary.py`: Evaluates all `864` state combinations using length-prefixed canonical wire framing and strict runtime input validation, finding `6` valid authorized paths, `858` refused attack/replay/mismatch states, `0` unauthorized co-signatures, and `864` of `864` tamper mutations caught (`EXIT 0`). In `--verify-receipt` CLI mode, `v1.2.1` rejects unsigned SHA-256 checksum-only receipts fail-closed and requires a pinned NIST FIPS 204 `ML-DSA-65` `receipt_seal` unless `--allow-custom-signer` is explicitly supplied.
- `decern_boundary.pv`: Proves all three `v1.2.1` Dolev-Yao queries `true` under INRIA ProVerif 2.05: (1) disguised `op_delegatecall` is never co-signed, (2) cross-chain `chain_mainnet` replay is never co-signed, and (3) every released co-signature requires an injective 2-of-3 distinct quorum of honest approvers under domain separation (`tag_pq_approval` vs. `tag_gate_cosig`) and stateful `consumed_nonces` gating.

## The Four Boundary Invariants

Decern enforces four public invariants across all signing requests:

1. **INV-1 (Zero Caller Keys):** Calling scripts, frontends, and autonomous agents hold zero vault signing keys. They cannot produce a co-signature without passing the external Decern gate.
2. **INV-2 (Raw-Byte Binding):** The destination, amount, and contract flags unpacked from the raw unsigned transaction must strictly match the approved intent digest within configured policy limits.
3. **INV-3 (Quorum and Nonce Freshness):** Requires at least 2-of-3 valid `ML-DSA-65` approvals tied to an unspent single-use nonce within an active expiration window.
4. **INV-4 (Portable Offline Receipts):** Every authorization or refusal emits a standalone receipt sealing canonical SHA-256 commitments under a detached NIST FIPS 204 `ML-DSA-65` signature for independent offline verification without contacting any API server.

## Red-Team Win Conditions

Security researchers are invited to test and challenge these boundary rules. To claim credit, submit reproducible proof-of-concept inputs demonstrating any of the following against the default `v1.2.1` CLI configuration:

1. **Invariant Break:** Cause `verify_decern_boundary.py` or the boundary model to emit an authorized co-signature on wire bytes that deviate from the approved intent digest, exceed policy caps, bypass 2-of-3 quorum, or reuse an expired or spent nonce.
2. **Verification Bypass:** Craft a forged or modified receipt JSON that produces a false `EXIT 0` (false accept) under default pinned invocation of `verify_decern_receipt.py <file.json>` or `verify_decern_boundary.py --verify-receipt <file.json>`.
3. **Cryptographic Forgery:** Produce a valid NIST FIPS 204 `ML-DSA-65` signature over an unapproved transaction digest or receipt commitment that validates against the pinned Stage-0 public key (`6eabf8cebc2885d4c1b9cb238932b9c1dc841648da6891ba2d76913c3e2d90a5`).
4. **Symbolic Proof Refutation:** Find an execution trace in `decern_boundary.pv` under ProVerif 2.05 that refutes any of the three verified boundary queries on public channel `c`.

### Security Researcher Hall of Fame & Changelog

- **Anantbir Singh Dhillon (`g0at4nt`)** (Round 2, reported Nov 30, 2026; fixed in `v1.2.1`): Identified three defensive edge cases in the `v1.2.0` Python verifiers: (1) case-sensitive and `0x`/`0X`-prefix-sensitive 32-byte hex digest matching in `--seen-sessions-file`, (2) coupling of `--allow-custom-signer` to Stage-0 policy enforcement bypass plus `"pinned"` stdout wording when key pinning was disabled, and (3) unguarded non-integer runtime inputs (`NaN`, floats, booleans) when importing `evaluate_decern_gate()` directly as a Python API. Release `v1.2.1` normalizes 32-byte hex digests (`receipt_integrity_sha256`, `signable_digest_hex`, `receipt_seal_sha256`, `reconstructed_wire_sha256`) across case and `0x`/`0X` prefixes while keeping `scenario_id`, `session_id`, and `nonce` strictly case-sensitive, decouples Stage-0 policy checks into an explicit `--allow-custom-policy` flag with accurate custom-signer stdout status, adds strict runtime type and range guards inside `evaluate_decern_gate()`, blocks silent `--max-age-secs` no-ops when `--now-unix-secs` is omitted, disables `argparse` prefix abbreviations, rejects lone UTF-16 surrogates, enforces `MAX_APPROVERS = 4096` and strict boundary TTL windows, and verifies `72/72` QA checks (`239` runtime API inputs) plus `105/105` regression and hostile fuzz vectors.
- **Anantbir Singh Dhillon (`g0at4nt`)** (Round 1, reported Nov 30, 2026; fixed in `v1.2.0`): Identified three offline Python verifier CLI findings in `v1.1.0`: (1) unpinned default signer-key acceptance when `--pin-pubkey-sha256` was omitted in `verify_decern_receipt.py`, (2) `1-of-1` quorum threshold acceptance (`threshold_required: 1`) on authorized receipts in `verify_decern_receipt.py`, and (3) unkeyed SHA-256 checksum acceptance in `verify_decern_boundary.py --verify-receipt`. Core NIST FIPS 204 `ML-DSA-65` cryptography and the INRIA ProVerif 2.05 proof were unaffected. Release `v1.2.0` pinned the Stage-0 trust anchor by default, enforced `threshold_required >= 2` and `valid_approvals_verified >= 2`, rejected unsigned checksum-only boundary receipts fail-closed, switched `canonical_wire` to length-prefixed framing with strict `[A-Za-z0-9._:-]` identifier validation, enforced closed `envelope_kind`/`operation` enums and Stage-0 policy caps, and expanded `decern_boundary.pv` to three machine-checked ProVerif 2.05 queries.

### Responsible Disclosure

Submit reproducible findings with command-line steps to Brad Listermann at `brad@privinet.net`. Confirmed findings receive public Hall of Fame attribution.

## Prototype Scope and Out of Scope Today

To keep engineering expectations clear, the following limitations define what is explicitly out of scope today:

- **Signet and Sepolia Prototype:** This repository reflects research prototypes targeting Bitcoin signet and Ethereum Sepolia. It does not custody production funds or real assets, and an external human cryptographic and application-security audit is being arranged.
- **Detached Boundary-Signer Receipt Scope:** `sample_authorized_receipt.json` (`decern.stage0.counterparty_receipt.v1`) is a compact counterparty receipt signed by the `Stage0ReceiptSigner` `ML-DSA-65` key over reconstructed EVM facts and verified approver IDs; it does not bundle raw multi-kilobyte 2-of-3 approver `ML-DSA-65` signatures, raw `SafeTx` calldata bytes, or RFC 3161 Timestamp Authority tokens.
- **Stateless Offline Verifier vs. Stateful Replay Store:** `verify_decern_receipt.py` and `verify_decern_boundary.py` are stateless offline file checkers (cross-file replay and TTL checks require `--seen-sessions-file` and `--now-unix-secs`), and `decern-evm`'s Stage-0 shadow runner evaluates individual scenarios in memory while persistent claim deduplication lives in the Airlock SQLite `ReceiverStore`.
- **Unsigned EIP-1559 Sender Binding:** While Safe v1.4.1 EIP-712 `SafeTx` binds `safe_address` inside `domainSeparator.verifyingContract`, an unsigned EIP-1559 type-2 RLP digest (`keccak256(0x02 || rlp)`) carries no intrinsic `from` address prior to downstream key-share selection.
- **In-Process Demo Key Generation and Static Epoch Pins:** The Stage-0 trial runner generates demo approver keys and the receipt-sealing key in one local process for reproducible shadow testing (`ReviewOnlySupplied` static epoch pins, rather than multi-host HSM key separation or hardware-monotonic counters).
- **Process Isolation Boundary:** The prototype runs under local same-host process isolation with executor state treated as trusted. Host operating system kernel compromise and physical hardware side-channels are outside current test scope.
- **Rollback Resilience:** Local filesystem and database snapshot rollbacks can restore previously consumed local claims unless paired with an external rollback-resistant ledger anchor.
- **Downstream API Semantics:** If an external off-chain API accepts a validly ticketed call and misreports execution internally, upstream gateway verification cannot confirm live bank or rail settlement finality, and fresh caller business IDs do not deduplicate economic intent.
- **Classical On-Chain Signatures:** NIST FIPS 204 `ML-DSA-65` post-quantum protections apply to Decern authorization approvals and receipt seals. Underlying layer-1 signatures (Bitcoin Taproot Schnorr and Ethereum ECDSA) remain standard classical primitives.

## Repository Contents (v1.2.1)

| File | Size (Bytes) | Locked SHA-256 Digest | Role |
| :- | -: | :- | :- |
| `verify_decern_receipt.py` | 55,265 | `1e087a8054284c536f3f808d8abb90742eb888821b90ce4a2aa0d3da15bf5907` | Pinned pure-Python `ML-DSA-65` + SHA-256 Stage-0 receipt verifier (`v1.2.1`) |
| `verify_decern_boundary.py` | 43,774 | `9c6b63822ed1729be0a3087e46ce6e950adb0144cc2fdb071fa359f411f8ee15` | 864-state boundary checker + pinned `ML-DSA-65` receipt validator (`v1.2.1`) |
| `decern_boundary.pv` | 7,496 | `d056b8620fc6d437a62822197ff1fc467ed831cc8780af6a322d72973f161199` | Machine-checked INRIA ProVerif 2.05 3-query symbolic model (`v1.2.1`) |
| `sample_authorized_receipt.json` | 12,164 | `f64c0b3a6255b29d1abb22a7f945dde751c091cd11c260d8b7c938a2846145c8` | Valid Stage-0 Sepolia authorized USDC Safe sweep receipt |
| `sample_blocked_delegatecall_receipt.json` | 12,172 | `8b0d1a14405dad1826c7384a10354c5879d1aa5e3aee9c2bd0361535d9cfbf92` | Blocked disguised `delegatecall` receipt (`0` signing attempts) |
| `sample_tampered_receipt.json` | 12,164 | `5200bfcc6976297a8408bc9a26892f06466bc7495a0b7f0f2d98a93526669e9d` | Hostile vector (`+1` base unit edit) failing closed with `EXIT 1` |
| `CHALLENGE_MANIFEST_SHA256.txt` | 2,261 | `ff3a724b18072b65ee5e7dcc154af257fbe0d8a6631afe739382ee8fb90ff784` | Locked SHA-256 manifest and ProVerif / QA / fuzz gate transcript (`v1.2.1`) |
