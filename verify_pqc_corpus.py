#!/usr/bin/env python3
"""
verify_pqc_corpus.py (v1.5.0)
Decern by PriviNet - 24-Vector Real Dual-PQC Corpus Verifier

Executes real offline verification across 24 dual-PQC-signed v3 receipts
spanning Safe EVM USDC (Circle official Sepolia USDC 0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238),
Fireblocks API Cosigner Callback, and Public-Sector / Enterprise REST Webhook API:
  - 6 Authorized receipts (hash-chained seq 1..6)
  - 6 Zero-attempt blocked refusal receipts (hash-chained seq 7..12)
  - 3 Replay-blocked vectors (reused nonce/session rejected fail-closed)
  - 3 Expired-quorum vectors (expired approver attestations rejected fail-closed)
  - 3 Tampered-amount vectors (+1 base unit edit caught by wire proof + SHA-256 + dual-PQ)
  - 3 Unauthorized-approver vectors (rogue key outside authorized_approvers.json rejected fail-closed)

Every vector executes real wire-payload decoding, pluggable approver_attestations[]
signature verification (Ed25519, ECDSA P-256 WebAuthn, EIP-712), NIST FIPS 204
ML-DSA-65 verification, and NIST FIPS 205 SLH-DSA-SHA2-128s verification offline
in under 5 seconds using only the Python standard library.
"""

from __future__ import annotations

import copy
import json
import pathlib
import sys
import time

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import verify_decern_receipt as v


def main() -> int:
    t0 = time.perf_counter()
    corpus_path = SCRIPT_DIR / "pqc_corpus_v15.json"
    roster_path = SCRIPT_DIR / "authorized_approvers.json"

    roster = v.load_approvers_roster(roster_path)
    assert roster is not None
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    vectors = corpus["vectors"]
    mldsa_pin = corpus["mldsa65_signer_pubkey_sha256"]
    slh_pin = corpus["slh_dsa_128s_signer_pubkey_sha256"]

    if len(vectors) != 24:
        print(f"CORPUS_FAILED: expected 24 vectors, found {len(vectors)}", file=sys.stderr)
        return 1

    chained_receipts = [vec["receipt"] for vec in vectors if vec["in_chain"]]
    # 1. Verify the 12 hash-chained valid receipts (6 authorized + 6 zero-attempt blocked refusals)
    v.verify_receipt_batch(
        chained_receipts,
        mldsa_pin,
        pinned_slh_pubkey_sha256=slh_pin,
        allow_custom_signer=False,
        require_stage0_policy=True,
        approvers_roster=roster,
    )

    # 2. Verify hash-chain & missing-sequence tamper detection fails closed
    gapped_chain = copy.deepcopy(chained_receipts)
    del gapped_chain[3]
    try:
        v.verify_receipt_batch(
            gapped_chain,
            mldsa_pin,
            pinned_slh_pubkey_sha256=slh_pin,
            allow_custom_signer=False,
            require_stage0_policy=True,
            approvers_roster=roster,
        )
        print("CORPUS_FAILED: missing sequence_number gap was not caught", file=sys.stderr)
        return 1
    except v.VerificationError as exc:
        if "missing or non-monotonic sequence_number" not in str(exc):
            print(f"CORPUS_FAILED: unexpected gap error: {exc}", file=sys.stderr)
            return 1

    # Collect consumed nonces/sessions from authorized chained receipts for replay detection
    consumed_tokens: set[str] = set()
    for r in chained_receipts:
        if r["verdict"] == "authorized":
            consumed_tokens.add(r["isolation_and_replay"]["replay_nonce_hex"])
            consumed_tokens.add(r["isolation_and_replay"]["session_id_hex"])

    # 3. Verify all 12 hostile/negative vectors fail closed AND explicitly exercise
    #    real wire decoding, approver signature verification, ML-DSA-65, and SLH-DSA-128s
    negative_caught = 0
    for vec in vectors:
        if vec["in_chain"]:
            continue
        r = vec["receipt"]
        expected_err = vec["expected_error"]
        try:
            v.verify_single_receipt(
                r,
                mldsa_pin,
                pinned_slh_pubkey_sha256=slh_pin,
                allow_custom_signer=False,
                seen_sessions=consumed_tokens,
                require_stage0_policy=True,
                approvers_roster=roster,
            )
            print(f"CORPUS_FAILED: hostile vector {vec['id']} was falsely accepted", file=sys.stderr)
            return 1
        except v.VerificationError as exc:
            if expected_err not in str(exc):
                print(
                    f"CORPUS_FAILED: vector {vec['id']} rejected with unexpected error {exc!r} "
                    f"(expected substring {expected_err!r})",
                    file=sys.stderr,
                )
                return 1
            negative_caught += 1

        # Explicitly run real dual-PQ seal verification + approver signature verification
        # on the negative vector's embedded cryptographic artifacts so all 24 vectors
        # are proven to carry real ML-DSA-65, SLH-DSA-SHA2-128s, and approver signatures.
        v._verify_mldsa_seal(
            r["receipt_seal"], v.MLDSA_DOMAIN_TAG_V3, r["receipt_integrity_sha256"], mldsa_pin
        )
        v._verify_slh_backup_seal(
            r["pq_backup_seal"], v.SLH_DOMAIN_TAG_V3, r["receipt_integrity_sha256"], slh_pin
        )
        if vec["case_class"] in ("expired_quorum", "tampered_amount", "unauthorized_approver"):
            # Verify the embedded approver signatures cryptographically (without roster/expiry gate)
            v._verify_approver_attestations_v3(
                attestations=r["approver_attestations"],
                verdict="blocked_pre_signing",
                threshold=r["quorum"]["threshold_required"],
                chain_id=r["chain_id"],
                scenario_id=r["scenario_id"],
                policy_id=r["policy_id"],
                policy_sha256=r["policy_sha256"],
                signable_digest_hex=r["action"]["signable_digest_hex"],
                authority_epoch=r["isolation_and_replay"]["authority_epoch"],
                replay_nonce_hex=r["isolation_and_replay"]["replay_nonce_hex"],
                sequence_number=r["sequence_number"],
                evaluated_at_unix_secs=r["evaluated_at_unix_secs"],
                approvers_roster=None,
            )

    elapsed = time.perf_counter() - t0
    print("DECERN BY PRIVINET - 24-VECTOR REAL DUAL-PQC CORPUS VERIFIER (v1.5.0)")
    print("=" * 80)
    print(f"Total dual-PQC signed vectors verified  : {len(vectors)}/24")
    print(f"Chained valid receipts (6 auth + 6 blk) : {len(chained_receipts)}/12 PASS (unbroken sequence + SHA-256 chain)")
    print(f"Hostile vectors rejected fail-closed    : {negative_caught}/12 PASS (replay, expired, tamper, rogue approver)")
    print(f"Missing-sequence chain gap check        : PASS (rejected fail-closed)")
    print(f"Pinned ML-DSA-65 signer SHA-256         : {mldsa_pin}")
    print(f"Pinned SLH-DSA-SHA2-128s signer SHA-256 : {slh_pin}")
    print(f"Elapsed offline runtime                 : {elapsed:.3f}s (budget < 5.000s)")
    print("=" * 80)
    if elapsed >= 5.0:
        print(f"CORPUS_FAILED: runtime {elapsed:.3f}s exceeded 5.0s budget", file=sys.stderr)
        return 1
    print("RESULT: ALL 24 REAL DUAL-PQC VECTORS VERIFIED OFFLINE (EXIT 0).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
