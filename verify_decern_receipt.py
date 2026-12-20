#!/usr/bin/env python3
"""
verify_decern_receipt.py (v1.5.0)
Standalone offline verifier for Decern by PriviNet Stage-0 counterparty receipts.

Requires only the Python 3 standard library (zero external dependencies) so
external security reviewers can verify Stage-0 v3 (v1.5) and backwards-compatible
v2 (v1.3.1) counterparty receipts or hash-chained bundles offline, including:
1. File size limits (1 MiB cap), pre-parse JSON nesting depth (max 32), strict
   ASCII identifier tokens ([A-Za-z0-9._:-], banning '|', '=', ',', and spaces),
   lone UTF-16 surrogate rejection, disabled CLI prefix abbreviations, and strict
   JSON parsing rejecting duplicate keys, floats, scientific notation, NaN,
   Infinity, >40-digit ints, null fields, and unknown keys.
2. Schema dispatch supporting v3 (v1.5: approver_attestations[], sequence_number,
   previous_receipt_sha256, policy_sha256, multi-rail wire proofs) and full
   v1.3.1 v2 backwards compatibility while rejecting single-seal v1 downgrades
   by default unless --allow-legacy-v1-receipt is explicitly passed.
3. Pure-Python Ethereum Keccak-256 (24-round Keccak-f[1600], 0x01 pad) and raw
   wire-proof verification across Safe v1.4.1 EIP-712 safeTxHash (using Circle's
   official Sepolia USDC 0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238), unsigned
   EIP-1559 RLP, Fireblocks API Cosigner Callback payloads, and public-sector /
   enterprise REST webhook payloads.
4. Pluggable human approver attestation verification (Ed25519, ECDSA P-256
   WebAuthn, and EIP-712 secp256k1 ecrecover) against an external
   authorized_approvers.json roster, plus monotonic sequence_number and
   previous_receipt_sha256 hash-chain continuity checks across multi-receipt
   batches.
5. Length-prefixed canonical SHA-256 receipt integrity commitment over all
   canonical fields.
6. Dual-family post-quantum signature verification requiring BOTH:
   (a) NIST FIPS 204 ML-DSA-65 primary lattice signature, AND
   (b) NIST FIPS 205 SLH-DSA-SHA2-128s stateless SHA-256 hash-based backup
       co-signature (zero lattice assumptions),
   pinned by default to the official Decern by PriviNet trust anchors.

Tip: Pass '--' before untrusted receipt file paths so leading-dash filenames
cannot be parsed as CLI flags.
"""

from __future__ import annotations

import argparse
import base64
import copy
import dataclasses
import hashlib
import hmac
import json
import os
import pathlib
import stat
import struct
import sys
import unicodedata
from typing import Any, NoReturn

VERIFIER_VERSION = "1.5.0"
PRODUCT_BRAND = "Decern by PriviNet"

RECEIPT_SCHEMA_V3 = "decern.stage0.counterparty_receipt.v3"
BUNDLE_SCHEMA_V3 = "decern.stage0.trial_bundle.v3"
MLDSA_DOMAIN_TAG_V3 = "decern.stage0.receipt.mldsa65.v3"
SLH_DOMAIN_TAG_V3 = "decern.stage0.receipt.slh_dsa_sha2_128s.v3"
APPROVER_ATTESTATION_DOMAIN_TAG_V3 = "decern.stage0.approver_attestation.v3"
STAGE0_PROTOTYPE_NOTICE_V3 = (
    "Decern by PriviNet v1.5 offline-verifiable decision receipt "
    "(dual-PQ + approver attestations + hash-chained sequence + raw wire proof). "
    "Prototype only; never custody real value."
)

RECEIPT_SCHEMA_V2 = "decern.stage0.counterparty_receipt.v2"
BUNDLE_SCHEMA_V2 = "decern.stage0.trial_bundle.v2"
MLDSA_DOMAIN_TAG_V2 = "decern.stage0.receipt.mldsa65.v2"
SLH_DOMAIN_TAG_V2 = "decern.stage0.receipt.slh_dsa_sha2_128s.v2"
STAGE0_PROTOTYPE_NOTICE_V2 = (
    "Zero-custody Stage-0 Sepolia shadow trial receipt v2 "
    "(dual-PQ + raw EVM wire proof). Prototype only; never custody real value."
)

RECEIPT_SCHEMA_V1 = "decern.stage0.counterparty_receipt.v1"
BUNDLE_SCHEMA_V1 = "decern.stage0.trial_bundle.v1"
SEAL_DOMAIN_TAG_V1 = "decern.stage0.receipt.seal.v1"
STAGE0_PROTOTYPE_NOTICE_V1 = (
    "Zero-custody Stage-0 Sepolia shadow trial receipt. "
    "Prototype only; never custody real value."
)

SEPOLIA_NETWORK_ID = "ethereum-sepolia"
SEPOLIA_CHAIN_ID = 11_155_111

DEFAULT_STAGE0_MLDSA65_PUBKEY_SHA256 = (
    "45c465b1b334f135a84a0ba079d2420d5cc2c7d171f0d17bb41e9c67594e5b1b"
)
DEFAULT_STAGE0_SLH_PUBKEY_SHA256 = (
    "3b2cedfd0dae3c27ea8f3d284ce9041043aa7c22662ca4bf3685f86d4f48ab5d"
)
LEGACY_V1_STAGE0_MLDSA65_PUBKEY_SHA256 = (
    "6eabf8cebc2885d4c1b9cb238932b9c1dc841648da6891ba2d76913c3e2d90a5"
)

MIN_QUORUM_THRESHOLD = 2
MAX_APPROVERS = 4_096
ZERO_ADDRESS_HEX = "0x" + "00" * 20
ZERO_DIGEST_HEX = "0x" + "00" * 32
ZERO_SESSION_HEX = "00" * 16
ZERO_NONCE_HEX = "00" * 32

MAX_FILE_BYTES = 1_048_576  # 1 MiB fail-closed pre-read file cap
_WINDOWS_DEVICE_STEMS = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)
MAX_WIRE_HEX_BYTES = 65_536
MAX_RLP_TX_BYTES = 131_072
MAX_EIP1559_MAX_FEE_PER_GAS_WEI = 500_000_000_000  # 500 gwei institutional fee cap
MAX_EIP1559_GAS_LIMIT = 1_000_000  # 1,000,000 gas cap for institutional ERC-20/admin tx
MAX_EIP2930_ACCESS_LIST_ENTRIES = 16
MAX_EIP2930_STORAGE_KEYS_PER_ENTRY = 32
MAX_JSON_DEPTH = 32
MAX_INT_DIGITS = 40
DEFAULT_MAX_AGE_SECS = 86_400
MAX_FUTURE_SKEW_SECS = 300
MIN_VALID_UNIX_SECS = 1_577_836_800  # 2020-01-01T00:00:00Z
MAX_VALID_UNIX_SECS = 4_102_444_800  # 2100-01-01T00:00:00Z

U8_MAX = (1 << 8) - 1
U64_MAX = (1 << 64) - 1
U128_MAX = (1 << 128) - 1

HEX_LOWER_CHARS = frozenset("0123456789abcdef")
HEX_ANY_CHARS = frozenset("0123456789abcdefABCDEF")
IDENTIFIER_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-"
)

ALLOWED_AUTHORIZED_ENVELOPES = frozenset({"safe_eip712_tx", "unsigned_eip1559_tx"})
ALLOWED_BLOCKED_ENVELOPES = ALLOWED_AUTHORIZED_ENVELOPES | frozenset(
    {"unparsed_or_rejected_envelope"}
)
ALLOWED_V3_AUTHORIZED_ENVELOPES = ALLOWED_AUTHORIZED_ENVELOPES | frozenset(
    {"fireblocks_cosigner_callback", "enterprise_rest_webhook"}
)
ALLOWED_V3_BLOCKED_ENVELOPES = ALLOWED_V3_AUTHORIZED_ENVELOPES | frozenset(
    {"unparsed_or_rejected_envelope"}
)
ALLOWED_OPERATIONS = frozenset(
    {
        "erc20_transfer",
        "token_mint",
        "token_burn",
        "contract_pause",
        "proxy_upgrade_to",
        "safe_set_guard",
    }
)
ALLOWED_V3_OPERATIONS = ALLOWED_OPERATIONS | frozenset(
    {
        "fireblocks_transfer",
        "webhook_action_execute",
    }
)
ALLOWED_ATTESTATION_SCHEMES = frozenset(
    {"ed25519", "ecdsa_p256_webauthn", "eip712"}
)

CIRCLE_SEPOLIA_USDC_HEX = "0x1c7d4b196cb0c7b01d743fbc6116a902379c7238"
LEGACY_PLACEHOLDER_USDC_HEX = "0x" + "1c" * 20

SELECTOR_ERC20_TRANSFER = bytes.fromhex("a9059cbb")
SELECTOR_ERC20_MINT = bytes.fromhex("40c10f19")
SELECTOR_ERC20_BURN = bytes.fromhex("42966c68")
SELECTOR_PAUSE = bytes.fromhex("8456cb59")
SELECTOR_UPGRADE_TO = bytes.fromhex("3659cfe6")
SELECTOR_SET_GUARD = bytes.fromhex("e19a9dd9")

SAFE_DOMAIN_TYPEHASH_STR = b"EIP712Domain(uint256 chainId,address verifyingContract)"
SAFE_TX_TYPEHASH_STR = (
    b"SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,"
    b"uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)"
)
APPROVER_EIP712_DOMAIN_TYPEHASH_STR = (
    b"EIP712Domain(string name,string version,uint256 chainId)"
)
APPROVER_EIP712_STRUCT_TYPEHASH_STR = (
    b"DecernApproval(string scenarioId,bytes32 payloadHash,"
    b"uint64 sequenceNumber,uint64 authorityEpoch,uint64 expiresAt)"
)


@dataclasses.dataclass(frozen=True)
class Stage0PolicySpec:
    policy_id: str
    asset_id: str
    allowed_contract_hex: str
    allowed_targets_hex: frozenset[str]
    max_amount_base_units: int
    permitted_operation: str


STAGE0_POLICY_SPECS: dict[str, Stage0PolicySpec] = {
    "sepolia-usdc-treasury-v1": Stage0PolicySpec(
        policy_id="sepolia-usdc-treasury-v1",
        asset_id="usdc-sepolia",
        allowed_contract_hex=LEGACY_PLACEHOLDER_USDC_HEX,
        allowed_targets_hex=frozenset({"0x" + "a1" * 20}),
        max_amount_base_units=5_000_000_000_000,
        permitted_operation="erc20_transfer",
    ),
    "sepolia-supply-mint-v1": Stage0PolicySpec(
        policy_id="sepolia-supply-mint-v1",
        asset_id="usdc-sepolia",
        allowed_contract_hex=LEGACY_PLACEHOLDER_USDC_HEX,
        allowed_targets_hex=frozenset({"0x" + "a1" * 20}),
        max_amount_base_units=1_000_000_000_000,
        permitted_operation="token_mint",
    ),
    "sepolia-usdc-treasury-v1.5": Stage0PolicySpec(
        policy_id="sepolia-usdc-treasury-v1.5",
        asset_id="usdc-sepolia",
        allowed_contract_hex=CIRCLE_SEPOLIA_USDC_HEX,
        allowed_targets_hex=frozenset({"0x" + "a1" * 20}),
        max_amount_base_units=5_000_000_000_000,
        permitted_operation="erc20_transfer",
    ),
    "fireblocks-usdc-cosigner-v1.5": Stage0PolicySpec(
        policy_id="fireblocks-usdc-cosigner-v1.5",
        asset_id="usdc-sepolia",
        allowed_contract_hex=CIRCLE_SEPOLIA_USDC_HEX,
        allowed_targets_hex=frozenset({"0x" + "a1" * 20}),
        max_amount_base_units=5_000_000_000_000,
        permitted_operation="fireblocks_transfer",
    ),
    "cdt-webhook-gate-v1.5": Stage0PolicySpec(
        policy_id="cdt-webhook-gate-v1.5",
        asset_id="gov-api-action",
        allowed_contract_hex="0x" + "c7" * 20,
        allowed_targets_hex=frozenset({"0x" + "b2" * 20}),
        max_amount_base_units=1_000_000_000,
        permitted_operation="webhook_action_execute",
    ),
}

# NIST FIPS 204 ML-DSA-65 exact parameters
_MLDSA_Q = 8_380_417
_MLDSA_N = 256
_MLDSA_D = 13
_MLDSA_TAU = 49
_MLDSA_C_TILDE_BYTES = 48
_MLDSA_GAMMA1 = 1 << 19
_MLDSA_GAMMA2 = (_MLDSA_Q - 1) // 32
_MLDSA_K = 6
_MLDSA_L = 5
_MLDSA_BETA = 196
_MLDSA_OMEGA = 55
_MLDSA_ZETA = 1753
_MLDSA_N_INV = pow(_MLDSA_N, -1, _MLDSA_Q)
_MLDSA_M_W1 = (_MLDSA_Q - 1) // (2 * _MLDSA_GAMMA2)
ML_DSA_65_PK_BYTES = 1952
ML_DSA_65_SIG_BYTES = 3309
ML_DSA_65_PK_HEX_LEN = ML_DSA_65_PK_BYTES * 2
ML_DSA_65_SIG_HEX_LEN = ML_DSA_65_SIG_BYTES * 2

# NIST FIPS 205 SLH-DSA-SHA2-128s exact parameters
SLH_DSA_128S_ALG = "slh-dsa-sha2-128s"
SLH_DSA_128S_PK_BYTES = 32
SLH_DSA_128S_SIG_BYTES = 7_856
SLH_DSA_128S_PK_HEX_LEN = SLH_DSA_128S_PK_BYTES * 2
SLH_DSA_128S_SIG_HEX_LEN = SLH_DSA_128S_SIG_BYTES * 2
_SLH_N = 16
_SLH_D = 7
_SLH_H_PRIME = 9
_SLH_A = 12
_SLH_K = 14
_SLH_WOTS_LEN1 = 32
_SLH_WOTS_LEN2 = 3
_SLH_WOTS_LEN = 35
_SLH_H_MSG_BYTES = 30
_ADRS_WOTS_HASH = 0
_ADRS_WOTS_PK = 1
_ADRS_TREE = 2
_ADRS_FORS_TREE = 3
_ADRS_FORS_ROOTS = 4


def _bitrev8(x: int) -> int:
    return int(f"{x:08b}"[::-1], 2)


_MLDSA_ZETAS = tuple(pow(_MLDSA_ZETA, _bitrev8(k), _MLDSA_Q) for k in range(256))

BUNDLE_KEYS_V3 = frozenset(
    {
        "schema",
        "issuer",
        "mldsa65_signer_pubkey_sha256",
        "slh_dsa_128s_signer_pubkey_sha256",
        "receipts",
    }
)
RECEIPT_KEYS_V3 = frozenset(
    {
        "schema",
        "issuer",
        "stage_notice",
        "scenario_id",
        "evaluated_at_unix_secs",
        "sequence_number",
        "previous_receipt_sha256",
        "policy_sha256",
        "network_id",
        "chain_id",
        "asset_id",
        "policy_id",
        "verdict",
        "signing_attempts",
        "reason_code",
        "action",
        "wire_proof",
        "isolation_and_replay",
        "quorum",
        "approver_attestations",
        "receipt_integrity_sha256",
        "receipt_seal",
        "pq_backup_seal",
    }
)
WIRE_PROOF_KEYS_V3 = frozenset(
    {
        "envelope_kind",
        "safe_tx",
        "unsigned_eip1559_rlp_hex",
        "fireblocks_callback_json_hex",
        "rest_webhook_payload_json_hex",
    }
)
ATTESTATION_KEYS_V3 = frozenset(
    {
        "approver_id",
        "scheme",
        "public_key_or_address",
        "signed_payload_sha256",
        "signature_hex",
        "authenticator_data_hex",
        "client_data_json_hex",
        "signed_at_unix_secs",
        "expires_at_unix_secs",
    }
)

BUNDLE_KEYS_V2 = frozenset(
    {
        "schema",
        "mldsa65_signer_pubkey_sha256",
        "slh_dsa_128s_signer_pubkey_sha256",
        "receipts",
    }
)
RECEIPT_KEYS_V2 = frozenset(
    {
        "schema",
        "stage_notice",
        "scenario_id",
        "evaluated_at_unix_secs",
        "network_id",
        "chain_id",
        "asset_id",
        "policy_id",
        "verdict",
        "signing_attempts",
        "reason_code",
        "action",
        "wire_proof",
        "isolation_and_replay",
        "quorum",
        "receipt_integrity_sha256",
        "receipt_seal",
        "pq_backup_seal",
    }
)
WIRE_PROOF_KEYS_V2 = frozenset(
    {
        "envelope_kind",
        "safe_tx",
        "unsigned_eip1559_rlp_hex",
    }
)
SAFE_TX_WIRE_KEYS_V2 = frozenset(
    {
        "safe_address_hex",
        "to_hex",
        "value_wei_word_hex",
        "data_hex",
        "operation_u8",
        "safe_tx_gas_word_hex",
        "base_gas_word_hex",
        "gas_price_word_hex",
        "gas_token_hex",
        "refund_receiver_hex",
        "safe_nonce_word_hex",
    }
)
ISOLATION_KEYS_V2 = frozenset(
    {
        "approver_isolation_mode",
        "durable_replay_store",
        "authority_epoch",
        "session_id_hex",
        "replay_nonce_hex",
    }
)

BUNDLE_KEYS_V1 = frozenset(
    {
        "schema",
        "receipt_signer_pubkey_sha256",
        "receipts",
    }
)
RECEIPT_KEYS_V1 = frozenset(
    {
        "schema",
        "stage_notice",
        "scenario_id",
        "evaluated_at_unix_secs",
        "network_id",
        "chain_id",
        "asset_id",
        "policy_id",
        "verdict",
        "signing_attempts",
        "reason_code",
        "action",
        "quorum",
        "receipt_integrity_sha256",
        "receipt_seal",
    }
)
ACTION_KEYS = frozenset(
    {
        "envelope_kind",
        "signer_subject_hex",
        "target_contract_hex",
        "operation",
        "safe_operation",
        "recipient_or_target_hex",
        "amount_base_units",
        "signable_digest_hex",
    }
)
QUORUM_KEYS = frozenset(
    {
        "algorithm",
        "threshold_required",
        "valid_approvals_verified",
        "approved_approver_ids_hex",
    }
)
SEAL_KEYS = frozenset(
    {
        "algorithm",
        "domain_tag",
        "public_key_sha256",
        "public_key_hex",
        "signature_hex",
    }
)


class VerificationError(Exception):
    """Raised when any fail-closed Stage-0 receipt or CLI check fails."""


class _FailClosedArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that disables flag prefix abbreviation and fails closed."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("allow_abbrev", False)
        super().__init__(*args, **kwargs)

    def error(self, message: str) -> NoReturn:
        raise VerificationError(f"CLI argument error: {message}")


# ===========================================================================
# Pure-Python Ethereum Keccak-256 (Original Keccak 0x01 Padding)
# ===========================================================================

_KECCAK_RC: tuple[int, ...] = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)

_KECCAK_ROT: tuple[tuple[int, ...], ...] = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)


def _rotl64(val: int, shift: int) -> int:
    if shift == 0:
        return val
    return ((val << shift) | (val >> (64 - shift))) & 0xFFFFFFFFFFFFFFFF


def _keccak_f1600(state: list[int]) -> None:
    for rc in _KECCAK_RC:
        c = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for y_off in range(0, 25, 5):
            for x in range(5):
                state[x + y_off] ^= d[x]

        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(
                    state[x + 5 * y], _KECCAK_ROT[x][y]
                )

        for y_off in range(0, 25, 5):
            for x in range(5):
                state[x + y_off] = b[x + y_off] ^ (
                    (~b[((x + 1) % 5) + y_off] & 0xFFFFFFFFFFFFFFFF)
                    & b[((x + 2) % 5) + y_off]
                )
        state[0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Computes standard Ethereum 32-byte Keccak-256 (rate=136, pad=0x01..0x80)."""
    rate = 136
    state = [0] * 25
    offset = 0
    n = len(data)
    while offset + rate <= n:
        lanes = struct.unpack_from("<17Q", data, offset)
        for i in range(17):
            state[i] ^= lanes[i]
        _keccak_f1600(state)
        offset += rate

    tail = bytearray(rate)
    rem = n - offset
    if rem:
        tail[:rem] = data[offset:]
    tail[rem] ^= 0x01
    tail[rate - 1] ^= 0x80
    lanes = struct.unpack("<17Q", tail)
    for i in range(17):
        state[i] ^= lanes[i]
    _keccak_f1600(state)
    return struct.pack("<4Q", state[0], state[1], state[2], state[3])


assert keccak256(b"").hex() == (
    "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
), "Keccak-256 self-check failed"


# ===========================================================================
# Hardened JSON & Token Validation Helpers
# ===========================================================================

def _reject_json_constant(token: str) -> NoReturn:
    raise VerificationError(f"non-standard JSON numeric constant forbidden: {token}")


def _reject_float(token: str) -> NoReturn:
    raise VerificationError(
        f"floating-point or scientific-notation JSON number forbidden: {token}"
    )


def _parse_bounded_int(token: str) -> int:
    if len(token) > MAX_INT_DIGITS:
        raise VerificationError(f"integer token exceeds max digits ({MAX_INT_DIGITS})")
    return int(token)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise VerificationError(f"duplicate JSON key forbidden: {key}")
        out[key] = val
    return out


def _precheck_json_depth(raw: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    depth = 0
    in_string = False
    escaped = False
    for ch in raw:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise VerificationError(f"JSON nesting depth exceeds maximum ({max_depth})")
        elif ch in "}]":
            depth = max(0, depth - 1)


def _enforce_max_depth(root: Any, max_depth: int = MAX_JSON_DEPTH) -> None:
    stack: list[tuple[Any, int]] = [(root, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise VerificationError(f"JSON nesting depth exceeds maximum ({max_depth})")
        if isinstance(current, dict):
            for val in current.values():
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))
        elif isinstance(current, list):
            for item in current:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))


def _reject_lone_surrogates(root: Any) -> None:
    stack: list[Any] = [root]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            for ch in current:
                if 0xD800 <= ord(ch) <= 0xDFFF:
                    raise VerificationError(
                        f"lone UTF-16 surrogate U+{ord(ch):04X} forbidden in JSON string"
                    )
        elif isinstance(current, dict):
            for k, v in current.items():
                stack.append(k)
                stack.append(v)
        elif isinstance(current, list):
            stack.extend(current)


def _enforce_exact_json_types(root: Any) -> None:
    """Rejects Python dict/list/str/int subclasses (stateful TOCTOU or __eq__ gadgets)."""
    stack: list[Any] = [root]
    while stack:
        current = stack.pop()
        t = type(current)
        if t is dict:
            for k, v in current.items():
                if type(k) is not str:
                    raise VerificationError("JSON object keys must be exact built-in str")
                stack.append(k)
                stack.append(v)
        elif t is list:
            stack.extend(current)
        elif t in (str, int, bool) or current is None:
            continue
        else:
            raise VerificationError(
                f"forbidden non-standard or subclassed Python type in input: {t.__name__}"
            )


def _sanitize_terminal_text(text: str) -> str:
    """Escapes ANSI terminal sequences, control chars, and Trojan-Source Bidi overrides."""
    out: list[str] = []
    for ch in text:
        cp = ord(ch)
        if (
            cp < 0x20
            or cp == 0x7F
            or 0x0080 <= cp <= 0x009F
            or 0x202A <= cp <= 0x202E
            or 0x2066 <= cp <= 0x2069
            or not ch.isprintable()
        ):
            if cp <= 0xFF:
                out.append(f"\\x{cp:02x}")
            elif cp <= 0xFFFF:
                out.append(f"\\u{cp:04x}")
            else:
                out.append(f"\\U{cp:08x}")
        else:
            out.append(ch)
    return "".join(out)


def _read_bounded_text(
    path: pathlib.Path, label: str = "input file", *, allow_empty: bool = False
) -> str:
    try:
        dev_stem = path.name.split(".")[0].upper()
        if dev_stem in _WINDOWS_DEVICE_STEMS:
            raise VerificationError(f"{label} references reserved device name: {path}")
        if not path.exists():
            raise VerificationError(f"{label} does not exist: {path}")
        if path.is_dir():
            raise VerificationError(f"{label} is not a regular file: {path}")
        with path.open("rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise VerificationError(f"{label} is not a regular file: {path}")
            if st.st_size == 0 and not allow_empty:
                raise VerificationError(f"{label} is empty: {path}")
            if st.st_size > MAX_FILE_BYTES:
                raise VerificationError(
                    f"{label} exceeds maximum allowed size of {MAX_FILE_BYTES} bytes ({st.st_size} bytes)"
                )
            raw_bytes = fh.read(MAX_FILE_BYTES + 1)
        if len(raw_bytes) == 0 and not allow_empty:
            raise VerificationError(f"{label} is empty: {path}")
        if len(raw_bytes) > MAX_FILE_BYTES:
            raise VerificationError(
                f"{label} exceeds maximum allowed size of {MAX_FILE_BYTES} bytes"
            )
        return raw_bytes.decode("utf-8")
    except VerificationError:
        raise
    except (OSError, UnicodeDecodeError) as exc:
        raise VerificationError(f"could not read UTF-8 {label} {path}: {exc}") from exc


def _parse_hardened_json(raw: str, source_desc: str) -> Any:
    _precheck_json_depth(raw, MAX_JSON_DEPTH)
    try:
        doc = json.loads(
            raw,
            parse_constant=_reject_json_constant,
            parse_float=_reject_float,
            parse_int=_parse_bounded_int,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except VerificationError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise VerificationError(f"could not parse JSON from {source_desc}: {exc}") from exc
    _enforce_max_depth(doc, MAX_JSON_DEPTH)
    _reject_lone_surrogates(doc)
    return doc


def _require_dict_exact_keys(
    obj: Any, expected_keys: frozenset[str], name: str
) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise VerificationError(f"{name} must be a JSON object")
    actual_keys = set(obj.keys())
    unknown = actual_keys - expected_keys
    if unknown:
        raise VerificationError(f"unexpected keys in {name}: {sorted(unknown)}")
    missing = expected_keys - actual_keys
    if missing:
        raise VerificationError(f"missing required keys in {name}: {sorted(missing)}")
    return obj


def _require_uint(value: Any, max_value: int, name: str) -> int:
    if type(value) is not int or value < 0 or value > max_value:
        raise VerificationError(f"invalid unsigned integer field: {name}")
    return value


def _clean_token(value: Any, name: str, max_len: int = 256) -> str:
    if not isinstance(value, str) or not value or len(value) > max_len:
        raise VerificationError(f"invalid or empty string field: {name}")
    if not value.isascii():
        raise VerificationError(f"non-ASCII character or Unicode homoglyph forbidden in {name}")
    if unicodedata.normalize("NFKC", value) != value:
        raise VerificationError(f"non-normalized string forbidden in {name}")
    for ch in value:
        if ch not in IDENTIFIER_CHARS:
            raise VerificationError(
                f"prohibited character {ch!r} in {name}: expected strict [A-Za-z0-9._:-]"
            )
    return value


def _validate_stage_notice(value: Any, expected: str) -> str:
    if not isinstance(value, str):
        raise VerificationError("stage_notice must be a string")
    if not value.isascii() or "\n" in value or "\r" in value or "\x00" in value:
        raise VerificationError("prohibited character in stage_notice")
    if value != expected:
        raise VerificationError("stage_notice does not match expected Stage-0 prototype notice")
    return value


def _validate_lower_hex(value: Any, expected_len: int, name: str) -> str:
    if (
        not isinstance(value, str)
        or not value.isascii()
        or len(value) != expected_len
        or any(ch not in HEX_LOWER_CHARS for ch in value)
    ):
        raise VerificationError(f"malformed {expected_len}-char lowercase hex field: {name}")
    return value


def _validate_0x_lower_hex(value: Any, byte_len: int, name: str) -> str:
    expected_len = 2 + byte_len * 2
    if (
        not isinstance(value, str)
        or not value.isascii()
        or len(value) != expected_len
        or not value.startswith("0x")
        or any(ch not in HEX_LOWER_CHARS for ch in value[2:])
    ):
        raise VerificationError(
            f"malformed 0x-prefixed {byte_len}-byte lowercase hex field: {name}"
        )
    return value


def _validate_0x_variable_lower_hex(
    value: Any, min_bytes: int, max_bytes: int, name: str
) -> bytes:
    if not isinstance(value, str) or not value.isascii() or not value.startswith("0x"):
        raise VerificationError(f"malformed 0x-prefixed variable hex field: {name}")
    body = value[2:]
    if len(body) % 2 != 0 or any(ch not in HEX_LOWER_CHARS for ch in body):
        raise VerificationError(f"malformed lowercase even-length hex in {name}")
    byte_len = len(body) // 2
    if byte_len < min_bytes or byte_len > max_bytes:
        raise VerificationError(
            f"{name} byte length {byte_len} outside [{min_bytes}, {max_bytes}]"
        )
    return bytes.fromhex(body)


def _validate_u128_decimal_str(value: Any, name: str) -> str:
    if (
        type(value) is not str
        or len(value) == 0
        or len(value) > 39
        or not value.isascii()
        or not all("0" <= ch <= "9" for ch in value)
        or (value != "0" and value.startswith("0"))
        or int(value) > U128_MAX
    ):
        raise VerificationError(f"invalid decimal u128 string field: {name}")
    return value


def _validate_approver_ids(approvers: Any, valid_count: int) -> list[str]:
    if type(approvers) is not list:
        raise VerificationError("quorum.approved_approver_ids_hex must be a list")
    validated: list[str] = []
    for item in approvers:
        h = _validate_lower_hex(item, 64, "quorum.approved_approver_ids_hex")
        if h == ZERO_NONCE_HEX:
            raise VerificationError(
                "zero SHA-256 approver ID forbidden in quorum.approved_approver_ids_hex"
            )
        validated.append(h)
    for idx in range(len(validated) - 1):
        if validated[idx] >= validated[idx + 1]:
            raise VerificationError(
                "quorum.approved_approver_ids_hex must be strictly sorted without duplicates"
            )
    if len(validated) != valid_count:
        raise VerificationError(
            "quorum.approved_approver_ids_hex length does not match valid_approvals_verified"
        )
    return validated


# ===========================================================================
# Pure-Python NIST FIPS 204 ML-DSA-65 Verification
# ===========================================================================

def _ntt(w: list[int]) -> list[int]:
    w_hat = list(w)
    m = 0
    length = 128
    while length >= 1:
        start = 0
        while start < 256:
            m += 1
            z = _MLDSA_ZETAS[m]
            for j in range(start, start + length):
                t = (z * w_hat[j + length]) % _MLDSA_Q
                w_hat[j + length] = (w_hat[j] - t) % _MLDSA_Q
                w_hat[j] = (w_hat[j] + t) % _MLDSA_Q
            start += 2 * length
        length //= 2
    return w_hat


def _inv_ntt(w_hat: list[int]) -> list[int]:
    w = list(w_hat)
    m = 256
    length = 1
    while length < 256:
        start = 0
        while start < 256:
            m -= 1
            z = (-_MLDSA_ZETAS[m]) % _MLDSA_Q
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % _MLDSA_Q
                w[j + length] = (z * (t - w[j + length])) % _MLDSA_Q
            start += 2 * length
        length *= 2
    return [(x * _MLDSA_N_INV) % _MLDSA_Q for x in w]


def _poly_ntt_mul(a_hat: list[int], b_hat: list[int]) -> list[int]:
    return [(a_hat[i] * b_hat[i]) % _MLDSA_Q for i in range(256)]


def _simple_bit_unpack_10(buf: bytes) -> list[int]:
    out: list[int] = []
    for i in range(0, 320, 5):
        b0, b1, b2, b3, b4 = buf[i], buf[i + 1], buf[i + 2], buf[i + 3], buf[i + 4]
        out.append(b0 | ((b1 & 0x03) << 8))
        out.append((b1 >> 2) | ((b2 & 0x0F) << 6))
        out.append((b2 >> 4) | ((b3 & 0x3F) << 4))
        out.append((b3 >> 6) | (b4 << 2))
    return out


def _bit_unpack_z(buf: bytes) -> list[int]:
    out: list[int] = []
    for i in range(0, 640, 5):
        b0, b1, b2, b3, b4 = buf[i], buf[i + 1], buf[i + 2], buf[i + 3], buf[i + 4]
        v0 = b0 | (b1 << 8) | ((b2 & 0x0F) << 16)
        v1 = (b2 >> 4) | (b3 << 4) | (b4 << 12)
        out.append(_MLDSA_GAMMA1 - v0)
        out.append(_MLDSA_GAMMA1 - v1)
    return out


def _hint_bit_unpack(y: bytes) -> list[list[int]] | None:
    if len(y) != _MLDSA_OMEGA + _MLDSA_K:
        return None
    h = [[0] * 256 for _ in range(_MLDSA_K)]
    index = 0
    for i in range(_MLDSA_K):
        limit = y[_MLDSA_OMEGA + i]
        if limit < index or limit > _MLDSA_OMEGA:
            return None
        first = index
        while index < limit:
            if index > first and y[index - 1] >= y[index]:
                return None
            h[i][y[index]] = 1
            index += 1
    for i in range(index, _MLDSA_OMEGA):
        if y[i] != 0:
            return None
    return h


def _expand_a(rho: bytes) -> list[list[list[int]]]:
    matrix: list[list[list[int]]] = []
    for r in range(_MLDSA_K):
        row: list[list[int]] = []
        for s in range(_MLDSA_L):
            stream = hashlib.shake_128(rho + bytes((s, r))).digest(1344)
            poly: list[int] = []
            pos = 0
            while len(poly) < 256:
                if pos + 3 > len(stream):
                    raise VerificationError("ML-DSA-65 ExpandA XOF stream exhausted")
                b0 = stream[pos]
                b1 = stream[pos + 1]
                b2 = stream[pos + 2] & 0x7F
                pos += 3
                val = b0 | (b1 << 8) | (b2 << 16)
                if val < _MLDSA_Q:
                    poly.append(val)
            row.append(poly)
        matrix.append(row)
    return matrix


def _sample_in_ball(c_tilde: bytes) -> list[int]:
    stream = hashlib.shake_256(c_tilde).digest(512)
    sign_bits = int.from_bytes(stream[:8], "little")
    pos = 8
    c = [0] * 256
    for i in range(256 - _MLDSA_TAU, 256):
        while True:
            if pos >= len(stream):
                raise VerificationError("ML-DSA-65 SampleInBall XOF stream exhausted")
            j = stream[pos]
            pos += 1
            if j <= i:
                break
        c[i] = c[j]
        bit = (sign_bits >> (i + _MLDSA_TAU - 256)) & 1
        c[j] = (1 - 2 * bit) % _MLDSA_Q
    return c


def _use_hint(h_bit: int, r: int) -> int:
    r_plus = r % _MLDSA_Q
    two_g2 = 2 * _MLDSA_GAMMA2
    r0 = r_plus % two_g2
    if r0 > _MLDSA_GAMMA2:
        r0 -= two_g2
    if r_plus - r0 == _MLDSA_Q - 1:
        r1 = 0
        r0 -= 1
    else:
        r1 = (r_plus - r0) // two_g2
    if h_bit == 1:
        if r0 > 0:
            return (r1 + 1) % _MLDSA_M_W1
        return (r1 - 1) % _MLDSA_M_W1
    return r1


def _w1_encode(w1: list[list[int]]) -> bytes:
    out = bytearray()
    for poly in w1:
        for i in range(0, 256, 2):
            out.append((poly[i] & 0x0F) | ((poly[i + 1] & 0x0F) << 4))
    return bytes(out)


def ml_dsa_65_verify(pk_bytes: bytes, msg: bytes, sig_bytes: bytes, ctx: bytes = b"") -> bool:
    """Verifies a NIST FIPS 204 ML-DSA-65 signature (Algorithm 3 ML-DSA.Verify)."""
    if len(pk_bytes) != ML_DSA_65_PK_BYTES or len(sig_bytes) != ML_DSA_65_SIG_BYTES:
        return False
    if len(ctx) > 255:
        return False

    rho = pk_bytes[:32]
    if rho == b"\x00" * 32:
        return False
    t1 = [
        _simple_bit_unpack_10(pk_bytes[32 + 320 * i : 32 + 320 * (i + 1)])
        for i in range(_MLDSA_K)
    ]
    if any(all(coeff == 0 for coeff in poly) for poly in t1):
        return False

    c_tilde = sig_bytes[:_MLDSA_C_TILDE_BYTES]
    if c_tilde == b"\x00" * _MLDSA_C_TILDE_BYTES:
        return False
    z_offset = _MLDSA_C_TILDE_BYTES
    z = [
        _bit_unpack_z(sig_bytes[z_offset + 640 * i : z_offset + 640 * (i + 1)])
        for i in range(_MLDSA_L)
    ]
    if any(all(coeff == 0 for coeff in poly) for poly in z):
        return False
    h = _hint_bit_unpack(sig_bytes[z_offset + 640 * _MLDSA_L :])
    if h is None:
        return False

    bound = _MLDSA_GAMMA1 - _MLDSA_BETA
    for poly in z:
        for coeff in poly:
            if abs(coeff) >= bound:
                return False

    a_hat = _expand_a(rho)
    tr = hashlib.shake_256(pk_bytes).digest(64)
    m_prime = bytes((0, len(ctx))) + ctx + msg
    mu = hashlib.shake_256(tr + m_prime).digest(64)

    c_poly = _sample_in_ball(c_tilde)
    c_hat = _ntt(c_poly)
    z_hat = [_ntt([coeff % _MLDSA_Q for coeff in poly]) for poly in z]

    w1_prime: list[list[int]] = []
    for r in range(_MLDSA_K):
        acc = [0] * 256
        for s in range(_MLDSA_L):
            prod = _poly_ntt_mul(a_hat[r][s], z_hat[s])
            for j in range(256):
                acc[j] = (acc[j] + prod[j]) % _MLDSA_Q
        t1_shifted = [(coeff << _MLDSA_D) % _MLDSA_Q for coeff in t1[r]]
        t1_shifted_hat = _ntt(t1_shifted)
        c_t1 = _poly_ntt_mul(c_hat, t1_shifted_hat)
        diff_hat = [(acc[j] - c_t1[j]) % _MLDSA_Q for j in range(256)]
        w_approx = _inv_ntt(diff_hat)
        w1_prime.append([_use_hint(h[r][j], w_approx[j]) for j in range(256)])

    w1_encoded = _w1_encode(w1_prime)
    c_tilde_prime = hashlib.shake_256(mu + w1_encoded).digest(_MLDSA_C_TILDE_BYTES)
    return hmac.compare_digest(c_tilde, c_tilde_prime)


# ===========================================================================
# Pure-Python NIST FIPS 205 SLH-DSA-SHA2-128s Verification (Zero Lattice)
# ===========================================================================

class _SlhAdrsC:
    """22-byte compressed SHA2 address ADRS^c (NIST FIPS 205 Section 11.2, Eq. 11.1)."""

    __slots__ = ("buf",)

    def __init__(self) -> None:
        self.buf = bytearray(22)

    def set_layer(self, layer: int) -> None:
        self.buf[0] = layer & 0xFF

    def set_tree(self, tree: int) -> None:
        self.buf[1:9] = tree.to_bytes(8, "big")

    def set_type_and_clear(self, adrs_type: int) -> None:
        self.buf[9] = adrs_type
        self.buf[10:22] = b"\x00" * 12

    def set_kp(self, kp: int) -> None:
        self.buf[10:14] = kp.to_bytes(4, "big")

    def kp(self) -> int:
        return int.from_bytes(self.buf[10:14], "big")

    def set_chain_or_height(self, val: int) -> None:
        self.buf[14:18] = val.to_bytes(4, "big")

    def set_hash_or_index(self, val: int) -> None:
        self.buf[18:22] = val.to_bytes(4, "big")


def _slh_h_msg(r_rand: bytes, pk_seed: bytes, pk_root: bytes, m_prime: bytes) -> bytes:
    seed_digest = hashlib.sha256(r_rand + pk_seed + pk_root + m_prime).digest()
    mgf_seed = r_rand + pk_seed + seed_digest
    out = hashlib.sha256(mgf_seed + b"\x00\x00\x00\x00").digest()
    return out[:_SLH_H_MSG_BYTES]


def _slh_split_digest(digest: bytes) -> tuple[bytes, int, int]:
    ka_bytes = 21  # ceil(14 * 12 / 8)
    tree_bytes = 7  # ceil(54 / 8)
    md = digest[:ka_bytes]
    idx_tree = int.from_bytes(digest[ka_bytes : ka_bytes + tree_bytes], "big") & (
        (1 << 54) - 1
    )
    idx_leaf = int.from_bytes(digest[ka_bytes + tree_bytes : 30], "big") & (
        (1 << _SLH_H_PRIME) - 1
    )
    return md, idx_tree, idx_leaf


def _slh_base_2b(buf: bytes, b_bits: int, out_len: int) -> list[int]:
    in_idx = 0
    bits = 0
    total = 0
    mask = (1 << b_bits) - 1
    out: list[int] = []
    for _ in range(out_len):
        while bits < b_bits:
            total = (total << 8) | buf[in_idx]
            in_idx += 1
            bits += 8
        bits -= b_bits
        out.append((total >> bits) & mask)
    return out


def _slh_wots_msg(msg: bytes) -> list[int]:
    digits = _slh_base_2b(msg, 4, _SLH_WOTS_LEN1)
    csum = sum(15 - d for d in digits) << 4
    csum_digits = _slh_base_2b(csum.to_bytes(2, "big"), 4, _SLH_WOTS_LEN2)
    return digits + csum_digits


def _slh_fors_pk_from_sig(
    base_sha: Any, sig_fors: bytes, md: bytes, adrs: _SlhAdrsC
) -> bytes:
    indices = _slh_base_2b(md, _SLH_A, _SLH_K)
    kp = adrs.kp()
    roots = bytearray()
    offset = 0
    for i, idx in enumerate(indices):
        sk = sig_fors[offset : offset + _SLH_N]
        offset += _SLH_N
        adrs.set_type_and_clear(_ADRS_FORS_TREE)
        adrs.set_kp(kp)
        adrs.set_chain_or_height(0)
        tree_idx = i * (1 << _SLH_A) + idx
        adrs.set_hash_or_index(tree_idx)
        h = base_sha.copy()
        h.update(adrs.buf)
        h.update(sk)
        node = h.digest()[:_SLH_N]
        for height in range(1, _SLH_A + 1):
            auth_node = sig_fors[offset : offset + _SLH_N]
            offset += _SLH_N
            adrs.set_chain_or_height(height)
            parent_idx = tree_idx >> 1
            adrs.set_hash_or_index(parent_idx)
            h = base_sha.copy()
            h.update(adrs.buf)
            if (tree_idx & 1) == 0:
                h.update(node)
                h.update(auth_node)
            else:
                h.update(auth_node)
                h.update(node)
            node = h.digest()[:_SLH_N]
            tree_idx = parent_idx
        roots.extend(node)

    adrs.set_type_and_clear(_ADRS_FORS_ROOTS)
    adrs.set_kp(kp)
    h = base_sha.copy()
    h.update(adrs.buf)
    h.update(roots)
    return h.digest()[:_SLH_N]


def _slh_xmss_pk_from_sig(
    base_sha: Any, idx: int, sig_xmss: bytes, msg: bytes, adrs: _SlhAdrsC
) -> bytes:
    wots_digits = _slh_wots_msg(msg)
    tmp = bytearray()
    for i, start_digit in enumerate(wots_digits):
        node = sig_xmss[i * _SLH_N : (i + 1) * _SLH_N]
        steps = 15 - start_digit
        adrs.set_type_and_clear(_ADRS_WOTS_HASH)
        adrs.set_kp(idx)
        adrs.set_chain_or_height(i)
        for j in range(start_digit, start_digit + steps):
            adrs.set_hash_or_index(j)
            h = base_sha.copy()
            h.update(adrs.buf)
            h.update(node)
            node = h.digest()[:_SLH_N]
        tmp.extend(node)

    adrs.set_type_and_clear(_ADRS_WOTS_PK)
    adrs.set_kp(idx)
    h = base_sha.copy()
    h.update(adrs.buf)
    h.update(tmp)
    node = h.digest()[:_SLH_N]

    auth_base = _SLH_WOTS_LEN * _SLH_N
    adrs.set_type_and_clear(_ADRS_TREE)
    tree_idx = idx
    for k_h in range(_SLH_H_PRIME):
        auth_node = sig_xmss[auth_base + k_h * _SLH_N : auth_base + (k_h + 1) * _SLH_N]
        adrs.set_chain_or_height(k_h + 1)
        parent_idx = tree_idx >> 1
        adrs.set_hash_or_index(parent_idx)
        h = base_sha.copy()
        h.update(adrs.buf)
        if (tree_idx & 1) == 0:
            h.update(node)
            h.update(auth_node)
        else:
            h.update(auth_node)
            h.update(node)
        node = h.digest()[:_SLH_N]
        tree_idx = parent_idx
    return node


def slh_dsa_sha2_128s_verify(
    pk_bytes: bytes, msg: bytes, sig_bytes: bytes, ctx: bytes = b""
) -> bool:
    """Verifies a pure NIST FIPS 205 SLH-DSA-SHA2-128s signature (Algorithm 24)."""
    if (
        len(pk_bytes) != SLH_DSA_128S_PK_BYTES
        or len(sig_bytes) != SLH_DSA_128S_SIG_BYTES
        or len(ctx) > 255
    ):
        return False

    pk_seed = pk_bytes[:_SLH_N]
    pk_root = pk_bytes[_SLH_N:]
    r_rand = sig_bytes[:_SLH_N]
    if (
        pk_seed == b"\x00" * _SLH_N
        or pk_root == b"\x00" * _SLH_N
        or r_rand == b"\x00" * _SLH_N
    ):
        return False

    m_prime = bytes((0, len(ctx))) + ctx + msg
    digest = _slh_h_msg(r_rand, pk_seed, pk_root, m_prime)
    md, idx_tree, idx_leaf = _slh_split_digest(digest)

    base_sha = hashlib.sha256(pk_seed + b"\x00" * 48)
    adrs = _SlhAdrsC()
    adrs.set_tree(idx_tree)
    adrs.set_type_and_clear(_ADRS_FORS_TREE)
    adrs.set_kp(idx_leaf)

    fors_bytes = _SLH_K * (1 + _SLH_A) * _SLH_N
    node = _slh_fors_pk_from_sig(base_sha, sig_bytes[_SLH_N : _SLH_N + fors_bytes], md, adrs)

    xmss_len = (_SLH_WOTS_LEN + _SLH_H_PRIME) * _SLH_N
    ht_base = _SLH_N + fors_bytes
    for layer in range(_SLH_D):
        adrs.set_layer(layer)
        adrs.set_tree(idx_tree)
        off = ht_base + layer * xmss_len
        node = _slh_xmss_pk_from_sig(
            base_sha, idx_leaf, sig_bytes[off : off + xmss_len], node, adrs
        )
        idx_leaf = idx_tree & ((1 << _SLH_H_PRIME) - 1)
        idx_tree >>= _SLH_H_PRIME

    return hmac.compare_digest(node, pk_root)


# ===========================================================================
# Pure-Python Pluggable Approver Signature Verifiers (v1.5 / v3)
#   1. RFC 8032 Ed25519
#   2. NIST P-256 ECDSA (WebAuthn / FIDO2 Assertion)
#   3. secp256k1 EIP-712 Typed-Data ecrecover
# ===========================================================================

_ED25519_P = (1 << 255) - 19
_ED25519_L = (1 << 252) + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, -1, _ED25519_P)) % _ED25519_P
_ED25519_I = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)
_ED25519_BY = (4 * pow(5, -1, _ED25519_P)) % _ED25519_P


def _ed25519_recover_x(y: int, sign: int) -> int | None:
    if y >= _ED25519_P:
        return None
    x2 = ((y * y - 1) * pow(_ED25519_D * y * y + 1, -1, _ED25519_P)) % _ED25519_P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_ED25519_P + 3) // 8, _ED25519_P)
    if (x * x - x2) % _ED25519_P != 0:
        x = (x * _ED25519_I) % _ED25519_P
    if (x * x - x2) % _ED25519_P != 0:
        return None
    if (x & 1) != sign:
        x = _ED25519_P - x
    return x


_ED25519_BX = _ed25519_recover_x(_ED25519_BY, 0)
assert _ED25519_BX is not None
_ED25519_B = (_ED25519_BX, _ED25519_BY, 1, (_ED25519_BX * _ED25519_BY) % _ED25519_P)


def _ed25519_point_add(
    p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED25519_P
    b = ((y1 + x1) * (y2 + x2)) % _ED25519_P
    c = (t1 * 2 * _ED25519_D * t2) % _ED25519_P
    d = (z1 * 2 * z2) % _ED25519_P
    e = (b - a) % _ED25519_P
    f = (d - c) % _ED25519_P
    g = (d + c) % _ED25519_P
    h = (b + a) % _ED25519_P
    return (
        (e * f) % _ED25519_P,
        (g * h) % _ED25519_P,
        (f * g) % _ED25519_P,
        (e * h) % _ED25519_P,
    )


def _ed25519_scalar_mul(
    s: int, pt: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    res = (0, 1, 1, 0)
    addend = pt
    while s > 0:
        if s & 1:
            res = _ed25519_point_add(res, addend)
        addend = _ed25519_point_add(addend, addend)
        s >>= 1
    return res


def _ed25519_decode_point(enc: bytes) -> tuple[int, int, int, int] | None:
    if len(enc) != 32:
        return None
    val = int.from_bytes(enc, "little")
    sign = (val >> 255) & 1
    y = val & ((1 << 255) - 1)
    x = _ed25519_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _ED25519_P)


def _ed25519_points_equal(
    p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]
) -> bool:
    return (
        (p1[0] * p2[2] - p2[0] * p1[2]) % _ED25519_P == 0
        and (p1[1] * p2[2] - p2[1] * p1[2]) % _ED25519_P == 0
    )


def ed25519_verify(pk_bytes: bytes, msg: bytes, sig_bytes: bytes) -> bool:
    """Verifies an RFC 8032 Ed25519 signature in pure Python."""
    if len(pk_bytes) != 32 or len(sig_bytes) != 64:
        return False
    r_bytes = sig_bytes[:32]
    s_int = int.from_bytes(sig_bytes[32:], "little")
    if s_int >= _ED25519_L:
        return False
    a_pt = _ed25519_decode_point(pk_bytes)
    r_pt = _ed25519_decode_point(r_bytes)
    if a_pt is None or r_pt is None:
        return False
    k = int.from_bytes(hashlib.sha512(r_bytes + pk_bytes + msg).digest(), "little") % _ED25519_L
    lhs = _ed25519_scalar_mul(s_int, _ED25519_B)
    rhs = _ed25519_point_add(r_pt, _ed25519_scalar_mul(k, a_pt))
    return _ed25519_points_equal(lhs, rhs)


# Short Weierstrass curve helpers for NIST P-256 and secp256k1
def _sw_add(
    p1: tuple[int, int] | None,
    p2: tuple[int, int] | None,
    a: int,
    p: int,
) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        lam = ((3 * x1 * x1 + a) * pow(2 * y1, -1, p)) % p
    else:
        lam = ((y2 - y1) * pow(x2 - x1, -1, p)) % p
    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3)


def _sw_mul(
    k: int, pt: tuple[int, int], a: int, p: int
) -> tuple[int, int] | None:
    res: tuple[int, int] | None = None
    addend: tuple[int, int] | None = pt
    while k > 0:
        if k & 1:
            res = _sw_add(res, addend, a, p)
        addend = _sw_add(addend, addend, a, p)
        k >>= 1
    return res


_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = _P256_P - 3
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)


def ecdsa_p256_verify(pk_uncompressed: bytes, msg_hash32: bytes, sig64: bytes) -> bool:
    """Verifies a raw r||s NIST P-256 ECDSA signature over a 32-byte digest."""
    if len(pk_uncompressed) != 65 or pk_uncompressed[0] != 0x04 or len(msg_hash32) != 32 or len(sig64) != 64:
        return False
    qx = int.from_bytes(pk_uncompressed[1:33], "big")
    qy = int.from_bytes(pk_uncompressed[33:65], "big")
    if qx >= _P256_P or qy >= _P256_P:
        return False
    if (qy * qy - (qx * qx * qx + _P256_A * qx + _P256_B)) % _P256_P != 0:
        return False
    r = int.from_bytes(sig64[:32], "big")
    s = int.from_bytes(sig64[32:], "big")
    if not (1 <= r < _P256_N and 1 <= s < _P256_N):
        return False
    z = int.from_bytes(msg_hash32, "big")
    w = pow(s, -1, _P256_N)
    u1 = (z * w) % _P256_N
    u2 = (r * w) % _P256_N
    pt = _sw_add(
        _sw_mul(u1, _P256_G, _P256_A, _P256_P),
        _sw_mul(u2, (qx, qy), _P256_A, _P256_P),
        _P256_A,
        _P256_P,
    )
    if pt is None:
        return False
    return (pt[0] % _P256_N) == r


def verify_webauthn_p256_assertion(
    pk_uncompressed: bytes,
    expected_challenge_hex: str,
    authenticator_data: bytes,
    client_data_json: bytes,
    sig64: bytes,
) -> bool:
    """Verifies a WebAuthn / FIDO2 P-256 assertion bound to expected_challenge_hex."""
    if len(authenticator_data) < 37 or not client_data_json:
        return False
    # WebAuthn user-present flag (bit 0) must be set in authenticatorData[32]
    if (authenticator_data[32] & 0x01) == 0:
        return False
    try:
        cd = json.loads(client_data_json.decode("utf-8"))
    except Exception:
        return False
    if not isinstance(cd, dict) or cd.get("type") != "webauthn.get":
        return False
    expected_b64 = (
        base64.urlsafe_b64encode(bytes.fromhex(expected_challenge_hex))
        .rstrip(b"=")
        .decode("ascii")
    )
    if not isinstance(cd.get("challenge"), str) or not hmac.compare_digest(
        cd["challenge"], expected_b64
    ):
        return False
    client_hash = hashlib.sha256(client_data_json).digest()
    verify_hash = hashlib.sha256(authenticator_data + client_hash).digest()
    return ecdsa_p256_verify(pk_uncompressed, verify_hash, sig64)


_SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP256K1_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def compute_approver_eip712_digest(
    chain_id: int,
    scenario_id: str,
    payload_hash_hex: str,
    sequence_number: int,
    authority_epoch: int,
    expires_at_unix_secs: int,
) -> bytes:
    """Computes EIP-712 typed-data digest for Decern by PriviNet human approval."""
    domain_typehash = keccak256(APPROVER_EIP712_DOMAIN_TYPEHASH_STR)
    domain_sep = keccak256(
        domain_typehash
        + keccak256(PRODUCT_BRAND.encode("utf-8"))
        + keccak256(b"1.5")
        + chain_id.to_bytes(32, "big")
    )
    struct_typehash = keccak256(APPROVER_EIP712_STRUCT_TYPEHASH_STR)
    struct_hash = keccak256(
        struct_typehash
        + keccak256(scenario_id.encode("utf-8"))
        + bytes.fromhex(payload_hash_hex)
        + sequence_number.to_bytes(32, "big")
        + authority_epoch.to_bytes(32, "big")
        + expires_at_unix_secs.to_bytes(32, "big")
    )
    return keccak256(b"\x19\x01" + domain_sep + struct_hash)


def eip712_ecrecover_address(digest32: bytes, sig65: bytes) -> str | None:
    """Recovers lowercase 0x-prefixed Ethereum address from a 65-byte r||s||v signature."""
    if len(digest32) != 32 or len(sig65) != 65:
        return None
    r = int.from_bytes(sig65[:32], "big")
    s = int.from_bytes(sig65[32:64], "big")
    v = sig65[64]
    if v in (27, 28):
        rec_id = v - 27
    elif v in (0, 1):
        rec_id = v
    else:
        return None
    if not (1 <= r < _SECP256K1_N and 1 <= s < _SECP256K1_N):
        return None
    if r >= _SECP256K1_P:
        return None
    y2 = (pow(r, 3, _SECP256K1_P) + 7) % _SECP256K1_P
    y = pow(y2, (_SECP256K1_P + 1) // 4, _SECP256K1_P)
    if (y * y) % _SECP256K1_P != y2:
        return None
    if (y & 1) != rec_id:
        y = _SECP256K1_P - y
    z = int.from_bytes(digest32, "big")
    r_inv = pow(r, -1, _SECP256K1_N)
    u1 = (-z * r_inv) % _SECP256K1_N
    u2 = (s * r_inv) % _SECP256K1_N
    q_pt = _sw_add(
        _sw_mul(u1, _SECP256K1_G, 0, _SECP256K1_P),
        _sw_mul(u2, (r, y), 0, _SECP256K1_P),
        0,
        _SECP256K1_P,
    )
    if q_pt is None:
        return None
    pub64 = q_pt[0].to_bytes(32, "big") + q_pt[1].to_bytes(32, "big")
    return "0x" + keccak256(pub64)[-20:].hex()


# ===========================================================================
# Raw EVM Calldata, Safe EIP-712 & Canonical EIP-1559 RLP Reconstruction
# ===========================================================================

def _decode_abi_address(word: bytes, *, allow_zero: bool = False) -> str:
    if len(word) != 32 or word[:12] != b"\x00" * 12:
        raise VerificationError("malformed ABI address word padding")
    addr = word[12:]
    if not allow_zero and addr == b"\x00" * 20:
        raise VerificationError("zero ABI target/recipient address forbidden")
    return "0x" + addr.hex()


def _decode_abi_u128(word: bytes) -> int:
    if len(word) != 32:
        raise VerificationError("malformed ABI uint256 word length")
    if word[:16] != b"\x00" * 16:
        raise VerificationError("uint256 ABI amount exceeds u128 institutional bound")
    return int.from_bytes(word[16:], "big")


def _decode_institutional_calldata(calldata: bytes) -> tuple[str, str | None, str | None]:
    """Returns (operation, recipient_or_target_hex, amount_base_units_str)."""
    if len(calldata) < 4 or len(calldata) > MAX_WIRE_HEX_BYTES:
        raise VerificationError("malformed EVM calldata length")
    sel = calldata[:4]
    args = calldata[4:]
    if sel == SELECTOR_ERC20_TRANSFER:
        if len(args) != 64:
            raise VerificationError("ERC-20 transfer ABI args must be 64 bytes")
        rcpt = _decode_abi_address(args[:32])
        amt = _decode_abi_u128(args[32:64])
        return "erc20_transfer", rcpt, str(amt)
    if sel == SELECTOR_ERC20_MINT:
        if len(args) != 64:
            raise VerificationError("ERC-20 mint ABI args must be 64 bytes")
        rcpt = _decode_abi_address(args[:32])
        amt = _decode_abi_u128(args[32:64])
        return "token_mint", rcpt, str(amt)
    if sel == SELECTOR_ERC20_BURN:
        if len(args) != 32:
            raise VerificationError("ERC-20 burn ABI args must be 32 bytes")
        amt = _decode_abi_u128(args)
        return "token_burn", None, str(amt)
    if sel == SELECTOR_PAUSE:
        if len(args) != 0:
            raise VerificationError("pause() ABI args must be empty")
        return "contract_pause", None, None
    if sel == SELECTOR_UPGRADE_TO:
        if len(args) != 32:
            raise VerificationError("upgradeTo ABI args must be 32 bytes")
        impl = _decode_abi_address(args)
        return "proxy_upgrade_to", impl, None
    if sel == SELECTOR_SET_GUARD:
        if len(args) != 32:
            raise VerificationError("setGuard ABI args must be 32 bytes")
        guard = _decode_abi_address(args, allow_zero=True)
        return "safe_set_guard", guard, None
    raise VerificationError(f"unsupported EVM function selector: 0x{sel.hex()}")


def _compute_safe_tx_hash(
    chain_id: int,
    safe_addr: bytes,
    to_addr: bytes,
    value_word: bytes,
    data_bytes: bytes,
    operation_u8: int,
    safe_tx_gas_word: bytes,
    base_gas_word: bytes,
    gas_price_word: bytes,
    gas_token: bytes,
    refund_receiver: bytes,
    safe_nonce_word: bytes,
) -> str:
    domain_typehash = keccak256(SAFE_DOMAIN_TYPEHASH_STR)
    domain_sep = keccak256(
        domain_typehash
        + chain_id.to_bytes(32, "big")
        + (b"\x00" * 12 + safe_addr)
    )
    safe_tx_typehash = keccak256(SAFE_TX_TYPEHASH_STR)
    data_hash = keccak256(data_bytes)
    struct_hash = keccak256(
        safe_tx_typehash
        + (b"\x00" * 12 + to_addr)
        + value_word
        + data_hash
        + operation_u8.to_bytes(32, "big")
        + safe_tx_gas_word
        + base_gas_word
        + gas_price_word
        + (b"\x00" * 12 + gas_token)
        + (b"\x00" * 12 + refund_receiver)
        + safe_nonce_word
    )
    return "0x" + keccak256(b"\x19\x01" + domain_sep + struct_hash).hex()


def _decode_rlp_item(buf: bytes) -> tuple[tuple[str, bytes], bytes]:
    if not buf:
        raise VerificationError("truncated RLP input")
    prefix = buf[0]
    rest = buf[1:]
    if prefix <= 0x7F:
        return (("bytes", buf[:1]), rest)
    if prefix <= 0xB7:
        ln = prefix - 0x80
        if len(rest) < ln:
            raise VerificationError("truncated short RLP byte string")
        payload = rest[:ln]
        if ln == 1 and payload[0] < 0x80:
            raise VerificationError("non-canonical single-byte RLP encoding")
        return (("bytes", payload), rest[ln:])
    if prefix <= 0xBF:
        len_of_len = prefix - 0xB7
        if len_of_len > 4 or len(rest) < len_of_len or rest[0] == 0:
            raise VerificationError("non-canonical RLP long-string length")
        ln = int.from_bytes(rest[:len_of_len], "big")
        after = rest[len_of_len:]
        if ln < 56 or len(after) < ln:
            raise VerificationError("non-canonical or truncated RLP long string")
        return (("bytes", after[:ln]), after[ln:])
    if prefix <= 0xF7:
        ln = prefix - 0xC0
        if len(rest) < ln:
            raise VerificationError("truncated short RLP list")
        return (("list", rest[:ln]), rest[ln:])
    len_of_len = prefix - 0xF7
    if len_of_len > 4 or len(rest) < len_of_len or rest[0] == 0:
        raise VerificationError("non-canonical RLP long-list length")
    ln = int.from_bytes(rest[:len_of_len], "big")
    after = rest[len_of_len:]
    if ln < 56 or len(after) < ln:
        raise VerificationError("non-canonical or truncated RLP long list")
    return (("list", after[:ln]), after[ln:])


def _rlp_uint(item: tuple[str, bytes], max_bytes: int, label: str) -> int:
    kind, raw = item
    if kind != "bytes" or len(raw) > max_bytes or (len(raw) > 0 and raw[0] == 0):
        raise VerificationError(f"malformed canonical RLP integer: {label}")
    return int.from_bytes(raw, "big") if raw else 0


def _validate_eip2930_access_list(list_bytes: bytes) -> None:
    cur = list_bytes
    entry_count = 0
    while cur:
        entry_count += 1
        if entry_count > MAX_EIP2930_ACCESS_LIST_ENTRIES:
            raise VerificationError(
                f"EIP-2930 accessList exceeds policy cap of {MAX_EIP2930_ACCESS_LIST_ENTRIES} entries"
            )
        entry, cur = _decode_rlp_item(cur)
        if entry[0] != "list":
            raise VerificationError("invalid EIP-2930 accessList entry")
        addr_item, after_addr = _decode_rlp_item(entry[1])
        keys_item, after_keys = _decode_rlp_item(after_addr)
        if after_keys or addr_item[0] != "bytes" or len(addr_item[1]) != 20 or keys_item[0] != "list":
            raise VerificationError("invalid EIP-2930 accessList tuple")
        kcur = keys_item[1]
        key_count = 0
        while kcur:
            key_count += 1
            if key_count > MAX_EIP2930_STORAGE_KEYS_PER_ENTRY:
                raise VerificationError(
                    f"EIP-2930 accessList entry exceeds policy cap of {MAX_EIP2930_STORAGE_KEYS_PER_ENTRY} storage keys"
                )
            k_item, kcur = _decode_rlp_item(kcur)
            if k_item[0] != "bytes" or len(k_item[1]) != 32:
                raise VerificationError("invalid EIP-2930 storage key")


def _verify_wire_proof_v2(
    wire_proof: dict[str, Any],
    action: dict[str, Any],
    verdict: str,
) -> None:
    """Independently recomputes EVM ABI + Keccak-256 signing digest from wire_proof."""
    _require_dict_exact_keys(wire_proof, WIRE_PROOF_KEYS_V2, "receipt.wire_proof")
    w_kind = _clean_token(wire_proof.get("envelope_kind"), "wire_proof.envelope_kind")
    if w_kind != action["envelope_kind"]:
        raise VerificationError(
            "wire_proof.envelope_kind does not match action.envelope_kind"
        )

    if w_kind == "safe_eip712_tx":
        if wire_proof.get("unsigned_eip1559_rlp_hex") is not None:
            raise VerificationError(
                "safe_eip712_tx wire_proof must have unsigned_eip1559_rlp_hex == null"
            )
        safe_tx = _require_dict_exact_keys(
            wire_proof.get("safe_tx"), SAFE_TX_WIRE_KEYS_V2, "wire_proof.safe_tx"
        )
        safe_addr_hex = _validate_0x_lower_hex(
            safe_tx.get("safe_address_hex"), 20, "wire_proof.safe_tx.safe_address_hex"
        )
        to_hex = _validate_0x_lower_hex(
            safe_tx.get("to_hex"), 20, "wire_proof.safe_tx.to_hex"
        )
        val_hex = _validate_0x_lower_hex(
            safe_tx.get("value_wei_word_hex"), 32, "wire_proof.safe_tx.value_wei_word_hex"
        )
        data_bytes = _validate_0x_variable_lower_hex(
            safe_tx.get("data_hex"), 4, MAX_WIRE_HEX_BYTES, "wire_proof.safe_tx.data_hex"
        )
        op_u8 = _require_uint(safe_tx.get("operation_u8"), 1, "wire_proof.safe_tx.operation_u8")
        stx_gas_hex = _validate_0x_lower_hex(
            safe_tx.get("safe_tx_gas_word_hex"), 32, "wire_proof.safe_tx.safe_tx_gas_word_hex"
        )
        base_gas_hex = _validate_0x_lower_hex(
            safe_tx.get("base_gas_word_hex"), 32, "wire_proof.safe_tx.base_gas_word_hex"
        )
        gas_price_hex = _validate_0x_lower_hex(
            safe_tx.get("gas_price_word_hex"), 32, "wire_proof.safe_tx.gas_price_word_hex"
        )
        gas_tok_hex = _validate_0x_lower_hex(
            safe_tx.get("gas_token_hex"), 20, "wire_proof.safe_tx.gas_token_hex"
        )
        refund_hex = _validate_0x_lower_hex(
            safe_tx.get("refund_receiver_hex"), 20, "wire_proof.safe_tx.refund_receiver_hex"
        )
        snonce_hex = _validate_0x_lower_hex(
            safe_tx.get("safe_nonce_word_hex"), 32, "wire_proof.safe_tx.safe_nonce_word_hex"
        )

        if safe_addr_hex == ZERO_ADDRESS_HEX or to_hex == ZERO_ADDRESS_HEX:
            raise VerificationError("SafeTx zero safe_address or target contract forbidden")
        if (
            val_hex != ZERO_DIGEST_HEX
            or stx_gas_hex != ZERO_DIGEST_HEX
            or base_gas_hex != ZERO_DIGEST_HEX
            or gas_price_hex != ZERO_DIGEST_HEX
            or gas_tok_hex != ZERO_ADDRESS_HEX
            or refund_hex != ZERO_ADDRESS_HEX
        ):
            raise VerificationError(
                "SafeTx non-zero native value or gas-refund drain parameters forbidden"
            )
        if verdict == "authorized" and op_u8 != 0:
            raise VerificationError("authorized SafeTx wire_proof must have operation_u8 == 0")

        decoded_op, decoded_rcpt, decoded_amt = _decode_institutional_calldata(data_bytes)
        expected_safe_op = "call" if op_u8 == 0 else "delegate_call"
        recomputed_digest = _compute_safe_tx_hash(
            SEPOLIA_CHAIN_ID,
            bytes.fromhex(safe_addr_hex[2:]),
            bytes.fromhex(to_hex[2:]),
            bytes.fromhex(val_hex[2:]),
            data_bytes,
            op_u8,
            bytes.fromhex(stx_gas_hex[2:]),
            bytes.fromhex(base_gas_hex[2:]),
            bytes.fromhex(gas_price_hex[2:]),
            bytes.fromhex(gas_tok_hex[2:]),
            bytes.fromhex(refund_hex[2:]),
            bytes.fromhex(snonce_hex[2:]),
        )
        if (
            safe_addr_hex != action["signer_subject_hex"]
            or to_hex != action["target_contract_hex"]
            or decoded_op != action["operation"]
            or expected_safe_op != action["safe_operation"]
            or decoded_rcpt != action["recipient_or_target_hex"]
            or decoded_amt != action["amount_base_units"]
            or not hmac.compare_digest(recomputed_digest, action["signable_digest_hex"])
        ):
            raise VerificationError(
                "wire_proof SafeTx ABI or EIP-712 safeTxHash does not match receipt action"
            )
        return

    if w_kind == "unsigned_eip1559_tx":
        if wire_proof.get("safe_tx") is not None:
            raise VerificationError("unsigned_eip1559_tx wire_proof must have safe_tx == null")
        raw_tx = _validate_0x_variable_lower_hex(
            wire_proof.get("unsigned_eip1559_rlp_hex"),
            2,
            MAX_RLP_TX_BYTES,
            "wire_proof.unsigned_eip1559_rlp_hex",
        )
        if raw_tx[0] != 0x02:
            raise VerificationError("unsigned EIP-1559 tx must begin with type byte 0x02")
        top, rem = _decode_rlp_item(raw_tx[1:])
        if rem or top[0] != "list":
            raise VerificationError("malformed top-level unsigned EIP-1559 RLP list")
        items: list[tuple[str, bytes]] = []
        cur = top[1]
        while cur:
            it, cur = _decode_rlp_item(cur)
            items.append(it)
            if len(items) > 9:
                raise VerificationError("signed 12-field or oversized EIP-1559 RLP rejected")
        if len(items) != 9:
            raise VerificationError("unsigned EIP-1559 RLP must contain exactly 9 fields")

        tx_chain = _rlp_uint(items[0], 8, "chain_id")
        _ = _rlp_uint(items[1], 8, "nonce")
        max_prio = _rlp_uint(items[2], 32, "maxPriorityFeePerGas")
        max_fee = _rlp_uint(items[3], 32, "maxFeePerGas")
        gas_lim = _rlp_uint(items[4], 8, "gasLimit")
        if tx_chain != SEPOLIA_CHAIN_ID:
            raise VerificationError("unsigned EIP-1559 RLP chain_id is not Sepolia")
        if max_prio > max_fee or gas_lim == 0:
            raise VerificationError("invalid unsigned EIP-1559 fee ordering or zero gasLimit")
        if verdict == "authorized":
            if max_fee > MAX_EIP1559_MAX_FEE_PER_GAS_WEI:
                raise VerificationError(
                    f"authorized unsigned EIP-1559 maxFeePerGas {max_fee} exceeds policy cap {MAX_EIP1559_MAX_FEE_PER_GAS_WEI}"
                )
            if gas_lim > MAX_EIP1559_GAS_LIMIT:
                raise VerificationError(
                    f"authorized unsigned EIP-1559 gasLimit {gas_lim} exceeds policy cap {MAX_EIP1559_GAS_LIMIT}"
                )
        if items[5][0] != "bytes" or len(items[5][1]) != 20 or items[5][1] == b"\x00" * 20:
            raise VerificationError("invalid unsigned EIP-1559 target contract address")
        to_hex = "0x" + items[5][1].hex()
        val_wei = _rlp_uint(items[6], 32, "value")
        if val_wei != 0:
            raise VerificationError("non-zero ETH value forbidden on institutional token/admin tx")
        if items[7][0] != "bytes" or items[8][0] != "list":
            raise VerificationError("malformed EIP-1559 calldata or accessList RLP")
        _validate_eip2930_access_list(items[8][1])

        decoded_op, decoded_rcpt, decoded_amt = _decode_institutional_calldata(items[7][1])
        recomputed_digest = "0x" + keccak256(raw_tx).hex()
        if (
            action["signer_subject_hex"] == ZERO_ADDRESS_HEX
            or to_hex != action["target_contract_hex"]
            or decoded_op != action["operation"]
            or action["safe_operation"] is not None
            or decoded_rcpt != action["recipient_or_target_hex"]
            or decoded_amt != action["amount_base_units"]
            or not hmac.compare_digest(recomputed_digest, action["signable_digest_hex"])
        ):
            raise VerificationError(
                "wire_proof EIP-1559 RLP or Keccak-256 digest does not match receipt action"
            )
        return

    if w_kind == "unparsed_or_rejected_envelope":
        if verdict == "authorized":
            raise VerificationError("authorized receipt cannot use unparsed_or_rejected_envelope")
        if (
            wire_proof.get("safe_tx") is not None
            or wire_proof.get("unsigned_eip1559_rlp_hex") is not None
        ):
            raise VerificationError("unparsed_or_rejected_envelope must omit wire_proof payloads")
        if (
            action["signer_subject_hex"] != ZERO_ADDRESS_HEX
            or action["target_contract_hex"] != ZERO_ADDRESS_HEX
            or action["signable_digest_hex"] != ZERO_DIGEST_HEX
            or action["safe_operation"] is not None
            or action["recipient_or_target_hex"] is not None
            or action["amount_base_units"] is not None
        ):
            raise VerificationError(
                "unparsed_or_rejected_envelope must carry zeroed fallback action fields"
            )
        return

    raise VerificationError(f"unsupported wire_proof.envelope_kind: {w_kind}")


def _verify_wire_proof_v3(
    wire_proof: dict[str, Any],
    action: dict[str, Any],
    verdict: str,
) -> None:
    """Verifies raw wire proofs for v3 (v1.5) across Safe EVM, EIP-1559, Fireblocks, and REST Webhook."""
    _require_dict_exact_keys(wire_proof, WIRE_PROOF_KEYS_V3, "receipt.wire_proof")
    w_kind = _clean_token(wire_proof.get("envelope_kind"), "wire_proof.envelope_kind")
    if w_kind != action["envelope_kind"]:
        raise VerificationError(
            f"wire_proof.envelope_kind ({w_kind}) does not match action.envelope_kind ({action['envelope_kind']})"
        )

    if w_kind in ("safe_eip712_tx", "unsigned_eip1559_tx", "unparsed_or_rejected_envelope"):
        if (
            wire_proof.get("fireblocks_callback_json_hex") is not None
            or wire_proof.get("rest_webhook_payload_json_hex") is not None
        ):
            raise VerificationError(
                f"{w_kind} wire_proof must omit fireblocks and rest webhook payloads"
            )
        v2_wire = {
            "envelope_kind": w_kind,
            "safe_tx": wire_proof.get("safe_tx"),
            "unsigned_eip1559_rlp_hex": wire_proof.get("unsigned_eip1559_rlp_hex"),
        }
        _verify_wire_proof_v2(v2_wire, action, verdict)
        return

    if w_kind == "fireblocks_cosigner_callback":
        if (
            wire_proof.get("safe_tx") is not None
            or wire_proof.get("unsigned_eip1559_rlp_hex") is not None
            or wire_proof.get("rest_webhook_payload_json_hex") is not None
        ):
            raise VerificationError(
                "fireblocks_cosigner_callback wire_proof must contain only fireblocks_callback_json_hex"
            )
        raw_bytes = _validate_0x_variable_lower_hex(
            wire_proof.get("fireblocks_callback_json_hex"),
            2,
            MAX_WIRE_HEX_BYTES,
            "wire_proof.fireblocks_callback_json_hex",
        )
        cb = _parse_hardened_json(raw_bytes.decode("utf-8"), "fireblocks_callback_json")
        if not isinstance(cb, dict):
            raise VerificationError("fireblocks callback payload must be a JSON object")
        fb_signer = _validate_0x_lower_hex(cb.get("vaultAccountAddress"), 20, "fb.vaultAccountAddress")
        fb_contract = _validate_0x_lower_hex(cb.get("assetContract"), 20, "fb.assetContract")
        fb_dest = _validate_0x_lower_hex(cb.get("destinationAddress"), 20, "fb.destinationAddress")
        fb_amt = _validate_u128_decimal_str(cb.get("amountBaseUnits"), "fb.amountBaseUnits")
        fb_op = _clean_token(cb.get("operation"), "fb.operation")
        recomputed_digest = "0x" + hashlib.sha256(raw_bytes).hexdigest()
        if (
            fb_signer != action["signer_subject_hex"]
            or fb_contract != action["target_contract_hex"]
            or fb_dest != action["recipient_or_target_hex"]
            or fb_amt != action["amount_base_units"]
            or fb_op != action["operation"]
            or not hmac.compare_digest(recomputed_digest, action["signable_digest_hex"])
        ):
            raise VerificationError(
                "wire_proof Fireblocks cosigner callback payload or SHA-256 digest does not match receipt action"
            )
        return

    if w_kind == "enterprise_rest_webhook":
        if (
            wire_proof.get("safe_tx") is not None
            or wire_proof.get("unsigned_eip1559_rlp_hex") is not None
            or wire_proof.get("fireblocks_callback_json_hex") is not None
        ):
            raise VerificationError(
                "enterprise_rest_webhook wire_proof must contain only rest_webhook_payload_json_hex"
            )
        raw_bytes = _validate_0x_variable_lower_hex(
            wire_proof.get("rest_webhook_payload_json_hex"),
            2,
            MAX_WIRE_HEX_BYTES,
            "wire_proof.rest_webhook_payload_json_hex",
        )
        wh = _parse_hardened_json(raw_bytes.decode("utf-8"), "rest_webhook_payload_json")
        if not isinstance(wh, dict):
            raise VerificationError("enterprise REST webhook payload must be a JSON object")
        wh_caller = _validate_0x_lower_hex(wh.get("callerSubjectHex"), 20, "wh.callerSubjectHex")
        wh_endpoint = _validate_0x_lower_hex(wh.get("endpointIdHex"), 20, "wh.endpointIdHex")
        wh_target = _validate_0x_lower_hex(wh.get("targetResourceHex"), 20, "wh.targetResourceHex")
        wh_amt = _validate_u128_decimal_str(wh.get("impactUnits"), "wh.impactUnits")
        wh_op = _clean_token(wh.get("actionOperation"), "wh.actionOperation")
        recomputed_digest = "0x" + hashlib.sha256(raw_bytes).hexdigest()
        if (
            wh_caller != action["signer_subject_hex"]
            or wh_endpoint != action["target_contract_hex"]
            or wh_target != action["recipient_or_target_hex"]
            or wh_amt != action["amount_base_units"]
            or wh_op != action["operation"]
            or not hmac.compare_digest(recomputed_digest, action["signable_digest_hex"])
        ):
            raise VerificationError(
                "wire_proof enterprise REST webhook payload or SHA-256 digest does not match receipt action"
            )
        return

    raise VerificationError(f"unsupported v3 wire_proof.envelope_kind: {w_kind}")


def compute_approver_challenge_sha256(
    *,
    scenario_id: str,
    policy_id: str,
    policy_sha256: str,
    signable_digest_hex: str,
    authority_epoch: int,
    replay_nonce_hex: str,
    sequence_number: int,
) -> str:
    """Computes the canonical 32-byte approval challenge digest signed by human approvers."""
    canonical = (
        f"{APPROVER_ATTESTATION_DOMAIN_TAG_V3}\n"
        f"scenario_id={scenario_id}\n"
        f"policy_id={policy_id}\n"
        f"policy_sha256={policy_sha256}\n"
        f"signable_digest_hex={signable_digest_hex}\n"
        f"authority_epoch={authority_epoch}\n"
        f"replay_nonce_hex={replay_nonce_hex}\n"
        f"sequence_number={sequence_number}"
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_approvers_roster(path: pathlib.Path | None) -> dict[str, dict[str, str]] | None:
    """Loads an external authorized_approvers.json roster mapping approver_id -> {scheme, public_key_or_address}."""
    if path is None:
        return None
    raw = _read_bounded_text(path, "authorized approvers roster JSON")
    doc = _parse_hardened_json(raw, str(path))
    if not isinstance(doc, dict) or not isinstance(doc.get("approvers"), list):
        raise VerificationError("approvers roster JSON must be an object containing an 'approvers' array")
    roster: dict[str, dict[str, str]] = {}
    for entry in doc["approvers"]:
        if not isinstance(entry, dict):
            raise VerificationError("approvers roster entry must be a JSON object")
        aid = _clean_token(entry.get("approver_id"), "roster.approver_id")
        scheme = _clean_token(entry.get("scheme"), "roster.scheme")
        if scheme not in ALLOWED_ATTESTATION_SCHEMES:
            raise VerificationError(f"unsupported scheme in approvers roster: {scheme}")
        pk = entry.get("public_key_or_address")
        if type(pk) is not str or not pk:
            raise VerificationError(f"invalid public_key_or_address for approver {aid}")
        if aid in roster:
            raise VerificationError(f"duplicate approver_id in roster: {aid}")
        roster[aid] = {"scheme": scheme, "public_key_or_address": pk.lower()}
    if not roster:
        raise VerificationError("approvers roster cannot be empty")
    return roster


def _verify_approver_attestations_v3(
    *,
    attestations: Any,
    verdict: str,
    threshold: int,
    chain_id: int,
    scenario_id: str,
    policy_id: str,
    policy_sha256: str,
    signable_digest_hex: str,
    authority_epoch: int,
    replay_nonce_hex: str,
    sequence_number: int,
    evaluated_at_unix_secs: int,
    approvers_roster: dict[str, dict[str, str]] | None,
) -> int:
    """Verifies embedded human approver signatures (Ed25519, WebAuthn P-256, EIP-712) fail-closed."""
    if not isinstance(attestations, list):
        raise VerificationError("approver_attestations must be a JSON array")
    if len(attestations) > MAX_APPROVERS:
        raise VerificationError("approver_attestations exceeds MAX_APPROVERS")

    expected_challenge = compute_approver_challenge_sha256(
        scenario_id=scenario_id,
        policy_id=policy_id,
        policy_sha256=policy_sha256,
        signable_digest_hex=signable_digest_hex,
        authority_epoch=authority_epoch,
        replay_nonce_hex=replay_nonce_hex,
        sequence_number=sequence_number,
    )
    seen_approver_ids: set[str] = set()
    valid_verified = 0

    for idx, att in enumerate(attestations):
        _require_dict_exact_keys(att, ATTESTATION_KEYS_V3, f"approver_attestations[{idx}]")
        aid = _clean_token(att.get("approver_id"), f"approver_attestations[{idx}].approver_id")
        if aid in seen_approver_ids:
            raise VerificationError(f"duplicate approver_id in approver_attestations: {aid}")
        seen_approver_ids.add(aid)

        scheme = _clean_token(att.get("scheme"), f"approver_attestations[{idx}].scheme")
        if scheme not in ALLOWED_ATTESTATION_SCHEMES:
            raise VerificationError(f"unsupported approver attestation scheme: {scheme}")

        pk_str = att.get("public_key_or_address")
        if type(pk_str) is not str:
            raise VerificationError(f"invalid public_key_or_address in approver_attestations[{idx}]")

        if approvers_roster is not None:
            roster_entry = approvers_roster.get(aid)
            if roster_entry is None:
                raise VerificationError(
                    f"unauthorized approver {aid!r} is not in authorized_approvers.json roster"
                )
            if roster_entry["scheme"] != scheme or not hmac.compare_digest(
                roster_entry["public_key_or_address"], pk_str.lower()
            ):
                raise VerificationError(
                    f"approver {aid!r} key or scheme does not match authorized_approvers.json roster"
                )

        signed_payload = _validate_lower_hex(
            att.get("signed_payload_sha256"),
            64,
            f"approver_attestations[{idx}].signed_payload_sha256",
        )
        if not hmac.compare_digest(signed_payload, expected_challenge):
            raise VerificationError(
                f"approver_attestations[{idx}] signed_payload_sha256 does not match receipt approval challenge"
            )

        signed_at = _require_uint(
            att.get("signed_at_unix_secs"),
            U64_MAX,
            f"approver_attestations[{idx}].signed_at_unix_secs",
        )
        expires_at = _require_uint(
            att.get("expires_at_unix_secs"),
            U64_MAX,
            f"approver_attestations[{idx}].expires_at_unix_secs",
        )
        if expires_at < signed_at:
            raise VerificationError(
                f"approver_attestations[{idx}] expires_at_unix_secs precedes signed_at_unix_secs"
            )
        if verdict == "authorized":
            if signed_at > evaluated_at_unix_secs + MAX_FUTURE_SKEW_SECS:
                raise VerificationError(
                    f"approver_attestations[{idx}] signed_at_unix_secs is in the future"
                )
            if evaluated_at_unix_secs > expires_at:
                raise VerificationError(
                    f"expired approver attestation for {aid!r}: evaluated_at {evaluated_at_unix_secs} > expires_at {expires_at}"
                )

        if scheme == "ed25519":
            pk_hex = _validate_lower_hex(pk_str, 64, f"approver_attestations[{idx}].public_key_or_address")
            sig_hex = _validate_lower_hex(
                att.get("signature_hex"), 128, f"approver_attestations[{idx}].signature_hex"
            )
            if att.get("authenticator_data_hex") is not None or att.get("client_data_json_hex") is not None:
                raise VerificationError("ed25519 attestation must omit WebAuthn fields")
            msg_bytes = f"{APPROVER_ATTESTATION_DOMAIN_TAG_V3}\n{signed_payload}".encode("ascii")
            if not ed25519_verify(bytes.fromhex(pk_hex), msg_bytes, bytes.fromhex(sig_hex)):
                raise VerificationError(f"Ed25519 approver signature verification failed for {aid!r}")
        elif scheme == "ecdsa_p256_webauthn":
            pk_hex = _validate_lower_hex(pk_str, 130, f"approver_attestations[{idx}].public_key_or_address")
            sig_hex = _validate_lower_hex(
                att.get("signature_hex"), 128, f"approver_attestations[{idx}].signature_hex"
            )
            auth_data = _validate_0x_variable_lower_hex(
                att.get("authenticator_data_hex"),
                37,
                4096,
                f"approver_attestations[{idx}].authenticator_data_hex",
            )
            client_data = _validate_0x_variable_lower_hex(
                att.get("client_data_json_hex"),
                2,
                8192,
                f"approver_attestations[{idx}].client_data_json_hex",
            )
            if not verify_webauthn_p256_assertion(
                bytes.fromhex(pk_hex), signed_payload, auth_data, client_data, bytes.fromhex(sig_hex)
            ):
                raise VerificationError(
                    f"ECDSA P-256 WebAuthn approver signature verification failed for {aid!r}"
                )
        elif scheme == "eip712":
            addr_hex = _validate_0x_lower_hex(
                pk_str, 20, f"approver_attestations[{idx}].public_key_or_address"
            )
            sig_hex = _validate_lower_hex(
                att.get("signature_hex"), 130, f"approver_attestations[{idx}].signature_hex"
            )
            if att.get("authenticator_data_hex") is not None or att.get("client_data_json_hex") is not None:
                raise VerificationError("eip712 attestation must omit WebAuthn fields")
            eip712_digest = compute_approver_eip712_digest(
                chain_id=chain_id,
                scenario_id=scenario_id,
                payload_hash_hex=signed_payload,
                sequence_number=sequence_number,
                authority_epoch=authority_epoch,
                expires_at_unix_secs=expires_at,
            )
            recovered = eip712_ecrecover_address(eip712_digest, bytes.fromhex(sig_hex))
            if recovered is None or not hmac.compare_digest(recovered, addr_hex):
                raise VerificationError(
                    f"EIP-712 approver signature verification failed for {aid!r} (expected {addr_hex}, recovered {recovered})"
                )

        valid_verified += 1

    if verdict == "authorized" and (
        valid_verified < threshold or valid_verified < MIN_QUORUM_THRESHOLD
    ):
        raise VerificationError(
            f"authorized v3 receipt requires >= {max(threshold, MIN_QUORUM_THRESHOLD)} valid approver_attestations (got {valid_verified})"
        )
    return valid_verified


# ===========================================================================
# Stage-0 Receipt Integrity, Policy & Seen-Sessions Verification
# ===========================================================================

def compute_receipt_v2_integrity_sha256(receipt: dict[str, Any]) -> str:
    """Recomputes the length-prefixed canonical SHA-256 commitment over all 41 v2 fields."""
    _enforce_exact_json_types(receipt)
    _require_dict_exact_keys(receipt, RECEIPT_KEYS_V2, "receipt")
    action = _require_dict_exact_keys(receipt.get("action"), ACTION_KEYS, "receipt.action")
    wire_proof = _require_dict_exact_keys(
        receipt.get("wire_proof"), WIRE_PROOF_KEYS_V2, "receipt.wire_proof"
    )
    iso = _require_dict_exact_keys(
        receipt.get("isolation_and_replay"), ISOLATION_KEYS_V2, "receipt.isolation_and_replay"
    )
    quorum = _require_dict_exact_keys(receipt.get("quorum"), QUORUM_KEYS, "receipt.quorum")

    schema = _clean_token(receipt.get("schema"), "schema")
    stage_notice = _validate_stage_notice(receipt.get("stage_notice"), STAGE0_PROTOTYPE_NOTICE_V2)
    scenario_id = _clean_token(receipt.get("scenario_id"), "scenario_id")
    evaluated_at = _require_uint(
        receipt.get("evaluated_at_unix_secs"), U64_MAX, "evaluated_at_unix_secs"
    )
    network_id = _clean_token(receipt.get("network_id"), "network_id")
    chain_id = _require_uint(receipt.get("chain_id"), U64_MAX, "chain_id")
    asset_id = _clean_token(receipt.get("asset_id"), "asset_id")
    policy_id = _clean_token(receipt.get("policy_id"), "policy_id")
    verdict = _clean_token(receipt.get("verdict"), "verdict")
    signing_attempts = _require_uint(receipt.get("signing_attempts"), U8_MAX, "signing_attempts")
    reason_code = _clean_token(receipt.get("reason_code"), "reason_code")

    a_env = _clean_token(action.get("envelope_kind"), "action.envelope_kind")
    a_signer = _validate_0x_lower_hex(
        action.get("signer_subject_hex"), 20, "action.signer_subject_hex"
    )
    a_target = _validate_0x_lower_hex(
        action.get("target_contract_hex"), 20, "action.target_contract_hex"
    )
    a_op = _clean_token(action.get("operation"), "action.operation")
    raw_safe_op = action.get("safe_operation")
    if raw_safe_op is None:
        a_safe_op = "none"
    else:
        a_safe_op = _clean_token(raw_safe_op, "action.safe_operation")
        if a_safe_op not in ("call", "delegate_call"):
            raise VerificationError("action.safe_operation must be 'call', 'delegate_call', or null")
    a_rcpt = (
        "none"
        if action.get("recipient_or_target_hex") is None
        else _validate_0x_lower_hex(
            action.get("recipient_or_target_hex"), 20, "action.recipient_or_target_hex"
        )
    )
    a_amt = (
        "none"
        if action.get("amount_base_units") is None
        else _validate_u128_decimal_str(action.get("amount_base_units"), "action.amount_base_units")
    )
    a_dig = _validate_0x_lower_hex(
        action.get("signable_digest_hex"), 32, "action.signable_digest_hex"
    )

    w_env = _clean_token(wire_proof.get("envelope_kind"), "wire_proof.envelope_kind")
    safe_tx = wire_proof.get("safe_tx")
    if safe_tx is not None:
        _require_dict_exact_keys(safe_tx, SAFE_TX_WIRE_KEYS_V2, "wire_proof.safe_tx")
        _validate_0x_lower_hex(
            safe_tx.get("safe_address_hex"), 20, "wire_proof.safe_tx.safe_address_hex"
        )
        _validate_0x_lower_hex(safe_tx.get("to_hex"), 20, "wire_proof.safe_tx.to_hex")
        _validate_0x_lower_hex(
            safe_tx.get("value_wei_word_hex"), 32, "wire_proof.safe_tx.value_wei_word_hex"
        )
        _validate_0x_variable_lower_hex(
            safe_tx.get("data_hex"), 4, MAX_WIRE_HEX_BYTES, "wire_proof.safe_tx.data_hex"
        )
        _require_uint(safe_tx.get("operation_u8"), 1, "wire_proof.safe_tx.operation_u8")
        _validate_0x_lower_hex(
            safe_tx.get("safe_tx_gas_word_hex"), 32, "wire_proof.safe_tx.safe_tx_gas_word_hex"
        )
        _validate_0x_lower_hex(
            safe_tx.get("base_gas_word_hex"), 32, "wire_proof.safe_tx.base_gas_word_hex"
        )
        _validate_0x_lower_hex(
            safe_tx.get("gas_price_word_hex"), 32, "wire_proof.safe_tx.gas_price_word_hex"
        )
        _validate_0x_lower_hex(
            safe_tx.get("gas_token_hex"), 20, "wire_proof.safe_tx.gas_token_hex"
        )
        _validate_0x_lower_hex(
            safe_tx.get("refund_receiver_hex"), 20, "wire_proof.safe_tx.refund_receiver_hex"
        )
        _validate_0x_lower_hex(
            safe_tx.get("safe_nonce_word_hex"), 32, "wire_proof.safe_tx.safe_nonce_word_hex"
        )
    raw_rlp = wire_proof.get("unsigned_eip1559_rlp_hex")
    if raw_rlp is None:
        rlp_str = "none"
    else:
        _validate_0x_variable_lower_hex(
            raw_rlp, 2, MAX_RLP_TX_BYTES, "wire_proof.unsigned_eip1559_rlp_hex"
        )
        rlp_str = str(raw_rlp)

    iso_mode = _clean_token(
        iso.get("approver_isolation_mode"), "isolation_and_replay.approver_isolation_mode"
    )
    iso_store = _clean_token(
        iso.get("durable_replay_store"), "isolation_and_replay.durable_replay_store"
    )
    iso_epoch = _require_uint(iso.get("authority_epoch"), U64_MAX, "authority_epoch")
    iso_sess = _validate_lower_hex(iso.get("session_id_hex"), 32, "session_id_hex")
    iso_nonce = _validate_lower_hex(iso.get("replay_nonce_hex"), 64, "replay_nonce_hex")

    q_alg = _clean_token(quorum.get("algorithm"), "quorum.algorithm")
    threshold = _require_uint(
        quorum.get("threshold_required"), MAX_APPROVERS, "threshold_required"
    )
    valid_count = _require_uint(
        quorum.get("valid_approvals_verified"), MAX_APPROVERS, "valid_approvals_verified"
    )
    approvers = _validate_approver_ids(quorum.get("approved_approver_ids_hex"), valid_count)

    fields: list[tuple[str, str]] = [
        ("schema", schema),
        ("stage_notice", stage_notice),
        ("scenario_id", scenario_id),
        ("evaluated_at_unix_secs", str(evaluated_at)),
        ("network_id", network_id),
        ("chain_id", str(chain_id)),
        ("asset_id", asset_id),
        ("policy_id", policy_id),
        ("verdict", verdict),
        ("signing_attempts", str(signing_attempts)),
        ("reason_code", reason_code),
        ("action.envelope_kind", a_env),
        ("action.signer_subject_hex", a_signer),
        ("action.target_contract_hex", a_target),
        ("action.operation", a_op),
        ("action.safe_operation", a_safe_op),
        ("action.recipient_or_target_hex", a_rcpt),
        ("action.amount_base_units", a_amt),
        ("action.signable_digest_hex", a_dig),
        ("wire.envelope_kind", w_env),
        ("wire.safe_address_hex", "none" if safe_tx is None else str(safe_tx["safe_address_hex"])),
        ("wire.to_hex", "none" if safe_tx is None else str(safe_tx["to_hex"])),
        (
            "wire.value_wei_word_hex",
            "none" if safe_tx is None else str(safe_tx["value_wei_word_hex"]),
        ),
        ("wire.data_hex", "none" if safe_tx is None else str(safe_tx["data_hex"])),
        ("wire.operation_u8", "none" if safe_tx is None else str(safe_tx["operation_u8"])),
        (
            "wire.safe_tx_gas_word_hex",
            "none" if safe_tx is None else str(safe_tx["safe_tx_gas_word_hex"]),
        ),
        (
            "wire.base_gas_word_hex",
            "none" if safe_tx is None else str(safe_tx["base_gas_word_hex"]),
        ),
        (
            "wire.gas_price_word_hex",
            "none" if safe_tx is None else str(safe_tx["gas_price_word_hex"]),
        ),
        ("wire.gas_token_hex", "none" if safe_tx is None else str(safe_tx["gas_token_hex"])),
        (
            "wire.refund_receiver_hex",
            "none" if safe_tx is None else str(safe_tx["refund_receiver_hex"]),
        ),
        (
            "wire.safe_nonce_word_hex",
            "none" if safe_tx is None else str(safe_tx["safe_nonce_word_hex"]),
        ),
        ("wire.unsigned_eip1559_rlp_hex", rlp_str),
        ("iso.approver_isolation_mode", iso_mode),
        ("iso.durable_replay_store", iso_store),
        ("iso.authority_epoch", str(iso_epoch)),
        ("iso.session_id_hex", iso_sess),
        ("iso.replay_nonce_hex", iso_nonce),
        ("quorum.algorithm", q_alg),
        ("quorum.threshold_required", str(threshold)),
        ("quorum.valid_approvals_verified", str(valid_count)),
        ("quorum.approved_approver_ids_csv", ",".join(approvers)),
    ]

    hasher = hashlib.sha256()
    hasher.update(f"{RECEIPT_SCHEMA_V2}\n".encode("utf-8"))
    for k, v in fields:
        vb = v.encode("utf-8")
        hasher.update(f"{k}={len(vb)}:".encode("ascii"))
        hasher.update(vb)
        hasher.update(b"\n")
    return hasher.hexdigest()


def compute_receipt_v3_integrity_sha256(receipt: dict[str, Any]) -> str:
    """Recomputes the length-prefixed canonical SHA-256 commitment over all v3 (v1.5) fields."""
    _enforce_exact_json_types(receipt)
    _require_dict_exact_keys(receipt, RECEIPT_KEYS_V3, "receipt")
    action = _require_dict_exact_keys(receipt.get("action"), ACTION_KEYS, "receipt.action")
    wire_proof = _require_dict_exact_keys(
        receipt.get("wire_proof"), WIRE_PROOF_KEYS_V3, "receipt.wire_proof"
    )
    iso = _require_dict_exact_keys(
        receipt.get("isolation_and_replay"), ISOLATION_KEYS_V2, "receipt.isolation_and_replay"
    )
    quorum = _require_dict_exact_keys(receipt.get("quorum"), QUORUM_KEYS, "receipt.quorum")

    schema = _clean_token(receipt.get("schema"), "schema")
    issuer = receipt.get("issuer")
    if type(issuer) is not str or issuer != PRODUCT_BRAND:
        raise VerificationError(f"v3 receipt issuer must be {PRODUCT_BRAND!r}")
    stage_notice = _validate_stage_notice(receipt.get("stage_notice"), STAGE0_PROTOTYPE_NOTICE_V3)
    scenario_id = _clean_token(receipt.get("scenario_id"), "scenario_id")
    evaluated_at = _require_uint(
        receipt.get("evaluated_at_unix_secs"), U64_MAX, "evaluated_at_unix_secs"
    )
    seq_num = _require_uint(receipt.get("sequence_number"), U64_MAX, "sequence_number")
    if seq_num < 1:
        raise VerificationError("sequence_number must be >= 1")
    prev_sha = _validate_lower_hex(
        receipt.get("previous_receipt_sha256"), 64, "previous_receipt_sha256"
    )
    policy_sha = _validate_lower_hex(receipt.get("policy_sha256"), 64, "policy_sha256")
    if policy_sha == ZERO_NONCE_HEX:
        raise VerificationError("policy_sha256 cannot be all-zero")
    network_id = _clean_token(receipt.get("network_id"), "network_id")
    chain_id = _require_uint(receipt.get("chain_id"), U64_MAX, "chain_id")
    asset_id = _clean_token(receipt.get("asset_id"), "asset_id")
    policy_id = _clean_token(receipt.get("policy_id"), "policy_id")
    verdict = _clean_token(receipt.get("verdict"), "verdict")
    signing_attempts = _require_uint(receipt.get("signing_attempts"), U8_MAX, "signing_attempts")
    reason_code = _clean_token(receipt.get("reason_code"), "reason_code")

    a_env = _clean_token(action.get("envelope_kind"), "action.envelope_kind")
    a_signer = _validate_0x_lower_hex(
        action.get("signer_subject_hex"), 20, "action.signer_subject_hex"
    )
    a_target = _validate_0x_lower_hex(
        action.get("target_contract_hex"), 20, "action.target_contract_hex"
    )
    a_op = _clean_token(action.get("operation"), "action.operation")
    raw_safe_op = action.get("safe_operation")
    if raw_safe_op is None:
        a_safe_op = "none"
    else:
        a_safe_op = _clean_token(raw_safe_op, "action.safe_operation")
        if a_safe_op not in ("call", "delegate_call"):
            raise VerificationError("action.safe_operation must be 'call', 'delegate_call', or null")
    a_rcpt = (
        "none"
        if action.get("recipient_or_target_hex") is None
        else _validate_0x_lower_hex(
            action.get("recipient_or_target_hex"), 20, "action.recipient_or_target_hex"
        )
    )
    a_amt = (
        "none"
        if action.get("amount_base_units") is None
        else _validate_u128_decimal_str(action.get("amount_base_units"), "action.amount_base_units")
    )
    a_dig = _validate_0x_lower_hex(
        action.get("signable_digest_hex"), 32, "action.signable_digest_hex"
    )

    w_env = _clean_token(wire_proof.get("envelope_kind"), "wire_proof.envelope_kind")
    safe_tx = wire_proof.get("safe_tx")
    if safe_tx is not None:
        _require_dict_exact_keys(safe_tx, SAFE_TX_WIRE_KEYS_V2, "wire_proof.safe_tx")
    rlp_str = "none" if wire_proof.get("unsigned_eip1559_rlp_hex") is None else str(wire_proof["unsigned_eip1559_rlp_hex"])
    fb_str = "none" if wire_proof.get("fireblocks_callback_json_hex") is None else str(wire_proof["fireblocks_callback_json_hex"])
    wh_str = "none" if wire_proof.get("rest_webhook_payload_json_hex") is None else str(wire_proof["rest_webhook_payload_json_hex"])

    iso_mode = _clean_token(iso.get("approver_isolation_mode"), "isolation_and_replay.approver_isolation_mode")
    iso_store = _clean_token(iso.get("durable_replay_store"), "isolation_and_replay.durable_replay_store")
    iso_epoch = _require_uint(iso.get("authority_epoch"), U64_MAX, "authority_epoch")
    iso_sess = _validate_lower_hex(iso.get("session_id_hex"), 32, "session_id_hex")
    iso_nonce = _validate_lower_hex(iso.get("replay_nonce_hex"), 64, "replay_nonce_hex")

    q_alg = _clean_token(quorum.get("algorithm"), "quorum.algorithm")
    threshold = _require_uint(quorum.get("threshold_required"), MAX_APPROVERS, "threshold_required")
    valid_count = _require_uint(quorum.get("valid_approvals_verified"), MAX_APPROVERS, "valid_approvals_verified")
    approvers = _validate_approver_ids(quorum.get("approved_approver_ids_hex"), valid_count)

    attestations = receipt.get("approver_attestations")
    if not isinstance(attestations, list):
        raise VerificationError("approver_attestations must be a JSON array")

    fields: list[tuple[str, str]] = [
        ("schema", schema),
        ("issuer", issuer),
        ("stage_notice", stage_notice),
        ("scenario_id", scenario_id),
        ("evaluated_at_unix_secs", str(evaluated_at)),
        ("sequence_number", str(seq_num)),
        ("previous_receipt_sha256", prev_sha),
        ("policy_sha256", policy_sha),
        ("network_id", network_id),
        ("chain_id", str(chain_id)),
        ("asset_id", asset_id),
        ("policy_id", policy_id),
        ("verdict", verdict),
        ("signing_attempts", str(signing_attempts)),
        ("reason_code", reason_code),
        ("action.envelope_kind", a_env),
        ("action.signer_subject_hex", a_signer),
        ("action.target_contract_hex", a_target),
        ("action.operation", a_op),
        ("action.safe_operation", a_safe_op),
        ("action.recipient_or_target_hex", a_rcpt),
        ("action.amount_base_units", a_amt),
        ("action.signable_digest_hex", a_dig),
        ("wire.envelope_kind", w_env),
        ("wire.safe_address_hex", "none" if safe_tx is None else str(safe_tx["safe_address_hex"])),
        ("wire.to_hex", "none" if safe_tx is None else str(safe_tx["to_hex"])),
        ("wire.value_wei_word_hex", "none" if safe_tx is None else str(safe_tx["value_wei_word_hex"])),
        ("wire.data_hex", "none" if safe_tx is None else str(safe_tx["data_hex"])),
        ("wire.operation_u8", "none" if safe_tx is None else str(safe_tx["operation_u8"])),
        ("wire.safe_tx_gas_word_hex", "none" if safe_tx is None else str(safe_tx["safe_tx_gas_word_hex"])),
        ("wire.base_gas_word_hex", "none" if safe_tx is None else str(safe_tx["base_gas_word_hex"])),
        ("wire.gas_price_word_hex", "none" if safe_tx is None else str(safe_tx["gas_price_word_hex"])),
        ("wire.gas_token_hex", "none" if safe_tx is None else str(safe_tx["gas_token_hex"])),
        ("wire.refund_receiver_hex", "none" if safe_tx is None else str(safe_tx["refund_receiver_hex"])),
        ("wire.safe_nonce_word_hex", "none" if safe_tx is None else str(safe_tx["safe_nonce_word_hex"])),
        ("wire.unsigned_eip1559_rlp_hex", rlp_str),
        ("wire.fireblocks_callback_json_hex", fb_str),
        ("wire.rest_webhook_payload_json_hex", wh_str),
        ("iso.approver_isolation_mode", iso_mode),
        ("iso.durable_replay_store", iso_store),
        ("iso.authority_epoch", str(iso_epoch)),
        ("iso.session_id_hex", iso_sess),
        ("iso.replay_nonce_hex", iso_nonce),
        ("quorum.algorithm", q_alg),
        ("quorum.threshold_required", str(threshold)),
        ("quorum.valid_approvals_verified", str(valid_count)),
        ("quorum.approved_approver_ids_csv", ",".join(approvers)),
        ("approver_attestations.count", str(len(attestations))),
    ]
    for idx, att in enumerate(attestations):
        _require_dict_exact_keys(att, ATTESTATION_KEYS_V3, f"approver_attestations[{idx}]")
        fields.extend(
            [
                (f"att.{idx}.approver_id", str(att["approver_id"])),
                (f"att.{idx}.scheme", str(att["scheme"])),
                (f"att.{idx}.public_key_or_address", str(att["public_key_or_address"])),
                (f"att.{idx}.signed_payload_sha256", str(att["signed_payload_sha256"])),
                (f"att.{idx}.signature_hex", str(att["signature_hex"])),
                (f"att.{idx}.authenticator_data_hex", "none" if att["authenticator_data_hex"] is None else str(att["authenticator_data_hex"])),
                (f"att.{idx}.client_data_json_hex", "none" if att["client_data_json_hex"] is None else str(att["client_data_json_hex"])),
                (f"att.{idx}.signed_at_unix_secs", str(att["signed_at_unix_secs"])),
                (f"att.{idx}.expires_at_unix_secs", str(att["expires_at_unix_secs"])),
            ]
        )

    hasher = hashlib.sha256()
    hasher.update(f"{RECEIPT_SCHEMA_V3}\n".encode("utf-8"))
    for k, v in fields:
        vb = v.encode("utf-8")
        hasher.update(f"{k}={len(vb)}:".encode("ascii"))
        hasher.update(vb)
        hasher.update(b"\n")
    return hasher.hexdigest()


def compute_receipt_integrity_sha256(receipt: dict[str, Any]) -> str:
    """Computes receipt integrity SHA-256 (supports v3, v2 default, and legacy v1 schema)."""
    _enforce_exact_json_types(receipt)
    if type(receipt) is dict and receipt.get("schema") == RECEIPT_SCHEMA_V3:
        return compute_receipt_v3_integrity_sha256(receipt)
    if type(receipt) is dict and receipt.get("schema") == RECEIPT_SCHEMA_V2:
        return compute_receipt_v2_integrity_sha256(receipt)

    _require_dict_exact_keys(receipt, RECEIPT_KEYS_V1, "receipt")
    action = _require_dict_exact_keys(receipt.get("action"), ACTION_KEYS, "receipt.action")
    quorum = _require_dict_exact_keys(receipt.get("quorum"), QUORUM_KEYS, "receipt.quorum")

    schema = _clean_token(receipt.get("schema"), "schema")
    stage_notice = _validate_stage_notice(receipt.get("stage_notice"), STAGE0_PROTOTYPE_NOTICE_V1)
    scenario_id = _clean_token(receipt.get("scenario_id"), "scenario_id")
    evaluated_at = _require_uint(
        receipt.get("evaluated_at_unix_secs"), U64_MAX, "evaluated_at_unix_secs"
    )
    network_id = _clean_token(receipt.get("network_id"), "network_id")
    chain_id = _require_uint(receipt.get("chain_id"), U64_MAX, "chain_id")
    asset_id = _clean_token(receipt.get("asset_id"), "asset_id")
    policy_id = _clean_token(receipt.get("policy_id"), "policy_id")
    verdict = _clean_token(receipt.get("verdict"), "verdict")
    signing_attempts = _require_uint(receipt.get("signing_attempts"), U8_MAX, "signing_attempts")
    reason_code = _clean_token(receipt.get("reason_code"), "reason_code")

    envelope_kind = _clean_token(action.get("envelope_kind"), "action.envelope_kind")
    signer_subject = _validate_0x_lower_hex(
        action.get("signer_subject_hex"), 20, "action.signer_subject_hex"
    )
    target_contract = _validate_0x_lower_hex(
        action.get("target_contract_hex"), 20, "action.target_contract_hex"
    )
    operation = _clean_token(action.get("operation"), "action.operation")
    raw_safe_op = action.get("safe_operation")
    if raw_safe_op is None:
        safe_op = "none"
    else:
        safe_op = _clean_token(raw_safe_op, "action.safe_operation")
        if safe_op not in ("call", "delegate_call"):
            raise VerificationError("action.safe_operation must be 'call', 'delegate_call', or null")
    recipient = (
        "none"
        if action.get("recipient_or_target_hex") is None
        else _validate_0x_lower_hex(
            action.get("recipient_or_target_hex"), 20, "action.recipient_or_target_hex"
        )
    )
    amount = (
        "none"
        if action.get("amount_base_units") is None
        else _validate_u128_decimal_str(action.get("amount_base_units"), "action.amount_base_units")
    )
    digest = _validate_0x_lower_hex(
        action.get("signable_digest_hex"), 32, "action.signable_digest_hex"
    )

    q_alg = _clean_token(quorum.get("algorithm"), "quorum.algorithm")
    threshold = _require_uint(
        quorum.get("threshold_required"), MAX_APPROVERS, "threshold_required"
    )
    valid_count = _require_uint(
        quorum.get("valid_approvals_verified"), MAX_APPROVERS, "valid_approvals_verified"
    )
    approvers = _validate_approver_ids(quorum.get("approved_approver_ids_hex"), valid_count)

    canonical = "\n".join(
        [
            schema,
            f"stage_notice={stage_notice}",
            f"scenario_id={scenario_id}",
            f"evaluated_at_unix_secs={evaluated_at}",
            f"network_id={network_id}",
            f"chain_id={chain_id}",
            f"asset_id={asset_id}",
            f"policy_id={policy_id}",
            f"verdict={verdict}",
            f"signing_attempts={signing_attempts}",
            f"reason_code={reason_code}",
            f"envelope_kind={envelope_kind}",
            f"signer_subject_hex={signer_subject}",
            f"target_contract_hex={target_contract}",
            f"operation={operation}",
            f"safe_operation={safe_op}",
            f"recipient_or_target_hex={recipient}",
            f"amount_base_units={amount}",
            f"signable_digest_hex={digest}",
            f"quorum_algorithm={q_alg}",
            f"threshold_required={threshold}",
            f"valid_approvals_verified={valid_count}",
            f"approved_approver_ids_csv={','.join(approvers)}",
        ]
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _enforce_authorized_action_and_policy(
    *,
    asset_id: str,
    policy_id: str,
    envelope_kind: str,
    operation: str,
    safe_op: str | None,
    signer_subject_hex: str,
    target_contract_hex: str,
    recipient_hex: str | None,
    amount_str: str | None,
    require_stage0_policy: bool,
) -> None:
    if signer_subject_hex == ZERO_ADDRESS_HEX:
        raise VerificationError("authorized receipt signer_subject_hex cannot be zero address")
    if target_contract_hex == ZERO_ADDRESS_HEX:
        raise VerificationError("authorized receipt target_contract_hex cannot be zero address")
    if operation != "safe_set_guard" and target_contract_hex == signer_subject_hex:
        raise VerificationError(
            f"authorized {operation} forbids self-targeting signer_subject_hex as target_contract_hex"
        )

    if envelope_kind == "safe_eip712_tx":
        if safe_op != "call":
            raise VerificationError(
                f"authorized safe_eip712_tx must have safe_operation == 'call' (got {safe_op!r})"
            )
    elif envelope_kind == "unsigned_eip1559_tx":
        if safe_op is not None:
            raise VerificationError("unsigned_eip1559_tx must have safe_operation == null")

    if operation in ("erc20_transfer", "token_mint", "fireblocks_transfer", "webhook_action_execute"):
        if recipient_hex is None or recipient_hex == ZERO_ADDRESS_HEX:
            raise VerificationError(
                f"authorized {operation} requires non-zero recipient_or_target_hex"
            )
        if recipient_hex == target_contract_hex:
            raise VerificationError(
                f"authorized {operation} forbids token contract address as recipient_or_target_hex"
            )
        if amount_str is None or int(amount_str) <= 0:
            raise VerificationError(f"authorized {operation} requires positive amount_base_units")
    elif operation == "token_burn":
        if recipient_hex is not None:
            raise VerificationError(
                "authorized token_burn must have recipient_or_target_hex == null"
            )
        if amount_str is None or int(amount_str) <= 0:
            raise VerificationError("authorized token_burn requires positive amount_base_units")
    elif operation == "contract_pause":
        if recipient_hex is not None or amount_str is not None:
            raise VerificationError("authorized contract_pause must have null recipient and amount")
    elif operation in ("proxy_upgrade_to", "safe_set_guard"):
        if recipient_hex is None or recipient_hex == ZERO_ADDRESS_HEX:
            raise VerificationError(f"authorized {operation} requires non-zero target address")
        if amount_str is not None:
            raise VerificationError(f"authorized {operation} must have amount_base_units == null")

    policy_spec = STAGE0_POLICY_SPECS.get(policy_id)
    if policy_spec is None:
        if require_stage0_policy:
            raise VerificationError(
                f"unrecognized Stage-0 policy_id {policy_id!r} on authorized receipt"
            )
        return

    if asset_id != policy_spec.asset_id:
        raise VerificationError(
            f"policy {policy_id} asset_id mismatch: expected {policy_spec.asset_id}, got {asset_id}"
        )
    if operation != policy_spec.permitted_operation:
        raise VerificationError(
            f"policy {policy_id} forbids operation {operation!r} "
            f"(expected {policy_spec.permitted_operation!r})"
        )
    if target_contract_hex != policy_spec.allowed_contract_hex:
        raise VerificationError(
            f"policy {policy_id} target_contract_hex {target_contract_hex} is not allowlisted"
        )
    if recipient_hex not in policy_spec.allowed_targets_hex:
        raise VerificationError(
            f"policy {policy_id} recipient_or_target_hex {recipient_hex!r} is not allowlisted"
        )
    if amount_str is None or int(amount_str) > policy_spec.max_amount_base_units:
        raise VerificationError(
            f"policy {policy_id} amount_base_units {amount_str!r} exceeds cap "
            f"{policy_spec.max_amount_base_units}"
        )


@dataclasses.dataclass(frozen=True)
class SeenSessionsStore:
    """Replay lookup table keeping scenario_id case-sensitive while normalizing 16B/32B hex IDs."""

    exact_tokens: frozenset[str]
    hex32_digests: frozenset[str]
    hex16_sessions: frozenset[str] = frozenset()


def _parse_seen_entry(raw_item: str) -> tuple[str, str | None, str | None]:
    entry = raw_item.strip()
    if not entry:
        raise VerificationError("empty entry forbidden in seen-sessions JSON array")
    entry = _clean_token(entry, "seen_session_entry")
    if entry.startswith(("0x", "0X")):
        body = entry[2:]
        if len(body) == 64 and all(ch in HEX_ANY_CHARS for ch in body):
            return entry, body.lower(), None
        if len(body) == 32 and all(ch in HEX_ANY_CHARS for ch in body):
            return entry, None, body.lower()
        raise VerificationError(
            f"malformed 0x-prefixed hex entry in seen-sessions file: {entry!r}"
        )
    if len(entry) == 64 and all(ch in HEX_ANY_CHARS for ch in entry):
        return entry, entry.lower(), None
    if len(entry) == 32 and all(ch in HEX_ANY_CHARS for ch in entry):
        return entry, None, entry.lower()
    return entry, None, None


def _normalize_seen_sessions(
    seen_sessions: SeenSessionsStore | set[str] | frozenset[str] | None,
) -> SeenSessionsStore | None:
    if seen_sessions is None:
        return None
    raw_items: list[Any]
    if isinstance(seen_sessions, SeenSessionsStore):
        if type(seen_sessions) is not SeenSessionsStore:
            raise VerificationError("seen_sessions must be an exact SeenSessionsStore")
        raw_items = []
        for bucket in (
            seen_sessions.exact_tokens,
            seen_sessions.hex32_digests,
            seen_sessions.hex16_sessions,
        ):
            if not isinstance(bucket, (set, frozenset, list, tuple)):
                raise VerificationError("SeenSessionsStore fields must be string collections")
            raw_items.extend(bucket)
    elif isinstance(seen_sessions, (set, frozenset)):
        raw_items = list(seen_sessions)
    else:
        raise VerificationError(
            "seen_sessions must be None, SeenSessionsStore, set[str], or frozenset[str]"
        )
    exact: set[str] = set()
    hex32: set[str] = set()
    hex16: set[str] = set()
    for raw_item in raw_items:
        if type(raw_item) is not str:
            raise VerificationError("seen_sessions entry must be a string")
        tok, h32, h16 = _parse_seen_entry(raw_item)
        exact.add(tok)
        if h32 is not None:
            hex32.add(h32)
        if h16 is not None:
            hex16.add(h16)
    return SeenSessionsStore(frozenset(exact), frozenset(hex32), frozenset(hex16))


def _verify_mldsa_seal(
    seal: dict[str, Any],
    expected_domain_tag: str,
    integrity_hex: str,
    pinned_pubkey_sha256: str | None,
) -> None:
    seal_alg = _clean_token(seal.get("algorithm"), "receipt_seal.algorithm")
    seal_tag = _clean_token(seal.get("domain_tag"), "receipt_seal.domain_tag")
    if seal_alg != "ml-dsa-65" or seal_tag != expected_domain_tag:
        raise VerificationError("invalid receipt_seal algorithm or domain_tag")

    seal_pk_sha256 = _validate_lower_hex(
        seal.get("public_key_sha256"), 64, "receipt_seal.public_key_sha256"
    )
    pk_hex = _validate_lower_hex(
        seal.get("public_key_hex"), ML_DSA_65_PK_HEX_LEN, "receipt_seal.public_key_hex"
    )
    sig_hex = _validate_lower_hex(
        seal.get("signature_hex"), ML_DSA_65_SIG_HEX_LEN, "receipt_seal.signature_hex"
    )

    pk_bytes = bytes.fromhex(pk_hex)
    sig_bytes = bytes.fromhex(sig_hex)
    actual_pk_sha256 = hashlib.sha256(pk_bytes).hexdigest()
    if not hmac.compare_digest(actual_pk_sha256, seal_pk_sha256):
        raise VerificationError("ML-DSA-65 public_key_sha256 does not match SHA-256(public_key_hex)")
    if pinned_pubkey_sha256 is not None and not hmac.compare_digest(
        actual_pk_sha256, pinned_pubkey_sha256
    ):
        raise VerificationError(
            f"untrusted ML-DSA-65 signer {actual_pk_sha256} does not match pinned key {pinned_pubkey_sha256}"
        )

    seal_msg = f"{expected_domain_tag}\n{integrity_hex}".encode("ascii")
    if not ml_dsa_65_verify(pk_bytes, seal_msg, sig_bytes):
        raise VerificationError("ML-DSA-65 cryptographic signature verification failed")


def _verify_slh_backup_seal(
    seal: dict[str, Any],
    expected_domain_tag: str,
    integrity_hex: str,
    pinned_slh_pubkey_sha256: str | None,
) -> None:
    seal_alg = _clean_token(seal.get("algorithm"), "pq_backup_seal.algorithm")
    seal_tag = _clean_token(seal.get("domain_tag"), "pq_backup_seal.domain_tag")
    if seal_alg != SLH_DSA_128S_ALG or seal_tag != expected_domain_tag:
        raise VerificationError("invalid pq_backup_seal algorithm or domain_tag")

    seal_pk_sha256 = _validate_lower_hex(
        seal.get("public_key_sha256"), 64, "pq_backup_seal.public_key_sha256"
    )
    pk_hex = _validate_lower_hex(
        seal.get("public_key_hex"), SLH_DSA_128S_PK_HEX_LEN, "pq_backup_seal.public_key_hex"
    )
    sig_hex = _validate_lower_hex(
        seal.get("signature_hex"), SLH_DSA_128S_SIG_HEX_LEN, "pq_backup_seal.signature_hex"
    )

    pk_bytes = bytes.fromhex(pk_hex)
    sig_bytes = bytes.fromhex(sig_hex)
    actual_pk_sha256 = hashlib.sha256(pk_bytes).hexdigest()
    if not hmac.compare_digest(actual_pk_sha256, seal_pk_sha256):
        raise VerificationError(
            "SLH-DSA-SHA2-128s public_key_sha256 does not match SHA-256(public_key_hex)"
        )
    if pinned_slh_pubkey_sha256 is not None and not hmac.compare_digest(
        actual_pk_sha256, pinned_slh_pubkey_sha256
    ):
        raise VerificationError(
            f"untrusted SLH-DSA-SHA2-128s backup signer {actual_pk_sha256} does not match pinned key {pinned_slh_pubkey_sha256}"
        )

    seal_msg = f"{expected_domain_tag}\n{integrity_hex}".encode("ascii")
    if not slh_dsa_sha2_128s_verify(pk_bytes, seal_msg, sig_bytes):
        raise VerificationError("SLH-DSA-SHA2-128s backup signature verification failed")


def _validate_api_pin(raw_pin: Any, flag_name: str) -> str:
    if (
        type(raw_pin) is not str
        or not raw_pin.isascii()
        or len(raw_pin) != 64
        or any(ch not in HEX_ANY_CHARS for ch in raw_pin)
    ):
        raise VerificationError(
            f"invalid {flag_name}: expected 64-character hexadecimal SHA-256 digest"
        )
    return raw_pin.lower()


def verify_single_receipt(
    receipt: Any,
    pinned_pubkey_sha256: str | None = DEFAULT_STAGE0_MLDSA65_PUBKEY_SHA256,
    *,
    pinned_slh_pubkey_sha256: str | None = DEFAULT_STAGE0_SLH_PUBKEY_SHA256,
    allow_custom_signer: bool = False,
    now_unix_secs: int | None = None,
    max_age_secs: int = DEFAULT_MAX_AGE_SECS,
    min_authority_epoch: int = 1,
    seen_sessions: SeenSessionsStore | set[str] | frozenset[str] | None = None,
    require_stage0_policy: bool = True,
    allow_legacy_v1: bool = False,
    approvers_roster: dict[str, dict[str, str]] | None = None,
) -> None:
    """Validates one Stage-0 counterparty receipt (v3 / v2 default, v1 gated), failing closed."""
    if type(allow_custom_signer) is not bool:
        raise VerificationError("allow_custom_signer must be a bool")
    if type(require_stage0_policy) is not bool:
        raise VerificationError("require_stage0_policy must be a bool")
    if type(allow_legacy_v1) is not bool:
        raise VerificationError("allow_legacy_v1 must be a bool")
    if type(max_age_secs) is not int or max_age_secs < 1 or max_age_secs > U64_MAX:
        raise VerificationError("max_age_secs must be an integer in [1, 2^64 - 1]")
    if (
        type(min_authority_epoch) is not int
        or min_authority_epoch < 1
        or min_authority_epoch > U64_MAX
    ):
        raise VerificationError("min_authority_epoch must be an integer in [1, 2^64 - 1]")
    if now_unix_secs is not None and (
        type(now_unix_secs) is not int or now_unix_secs < 0 or now_unix_secs > U64_MAX
    ):
        raise VerificationError("now_unix_secs must be None or an integer in [0, 2^64 - 1]")

    _enforce_exact_json_types(receipt)
    if type(receipt) is not dict:
        raise VerificationError("receipt must be a JSON object")
    schema = _clean_token(receipt.get("schema"), "schema")
    if schema == RECEIPT_SCHEMA_V3:
        is_v3 = True
        is_v2 = False
    elif schema == RECEIPT_SCHEMA_V2:
        is_v3 = False
        is_v2 = True
    elif schema == RECEIPT_SCHEMA_V1:
        if not allow_legacy_v1:
            raise VerificationError(
                "legacy single-seal v1 receipts are rejected by default in v1.5.0; "
                "pass --allow-legacy-v1-receipt only when checking archival v1 fixtures"
            )
        is_v3 = False
        is_v2 = False
    else:
        raise VerificationError(f"unsupported receipt schema: {schema}")

    is_dual_pq = is_v3 or is_v2

    if allow_custom_signer:
        if pinned_pubkey_sha256 is not None or pinned_slh_pubkey_sha256 is not None:
            raise VerificationError(
                "cannot combine allow_custom_signer=True with non-None key pins"
            )
        eff_mldsa_pin: str | None = None
        eff_slh_pin: str | None = None
    else:
        if pinned_pubkey_sha256 is None:
            raise VerificationError(
                "pinned_pubkey_sha256 cannot be None unless allow_custom_signer=True"
            )
        eff_mldsa_pin = _validate_api_pin(pinned_pubkey_sha256, "pinned_pubkey_sha256")
        if is_dual_pq:
            if pinned_slh_pubkey_sha256 is None:
                raise VerificationError(
                    "pinned_slh_pubkey_sha256 cannot be None on dual-PQ receipt unless allow_custom_signer=True"
                )
            eff_slh_pin = _validate_api_pin(pinned_slh_pubkey_sha256, "pinned_slh_pubkey_sha256")
        else:
            eff_slh_pin = None

    seen_store = _normalize_seen_sessions(seen_sessions)
    if is_v3:
        _require_dict_exact_keys(receipt, RECEIPT_KEYS_V3, "receipt")
        if receipt.get("issuer") != PRODUCT_BRAND:
            raise VerificationError(f"v3 receipt issuer must be {PRODUCT_BRAND!r}")
        _validate_stage_notice(receipt.get("stage_notice"), STAGE0_PROTOTYPE_NOTICE_V3)
        seq_num = _require_uint(receipt.get("sequence_number"), U64_MAX, "sequence_number")
        if seq_num < 1:
            raise VerificationError("sequence_number must be >= 1")
        prev_sha = _validate_lower_hex(
            receipt.get("previous_receipt_sha256"), 64, "previous_receipt_sha256"
        )
        if seq_num == 1 and prev_sha != ZERO_NONCE_HEX:
            raise VerificationError("genesis sequence_number == 1 must have all-zero previous_receipt_sha256")
        if seq_num > 1 and prev_sha == ZERO_NONCE_HEX:
            raise VerificationError("non-genesis sequence_number > 1 cannot have all-zero previous_receipt_sha256")
        policy_sha = _validate_lower_hex(receipt.get("policy_sha256"), 64, "policy_sha256")
        if policy_sha == ZERO_NONCE_HEX:
            raise VerificationError("policy_sha256 cannot be all-zero")
        wire_proof = _require_dict_exact_keys(
            receipt.get("wire_proof"), WIRE_PROOF_KEYS_V3, "receipt.wire_proof"
        )
        iso = _require_dict_exact_keys(
            receipt.get("isolation_and_replay"), ISOLATION_KEYS_V2, "receipt.isolation_and_replay"
        )
        backup_seal = _require_dict_exact_keys(
            receipt.get("pq_backup_seal"), SEAL_KEYS, "receipt.pq_backup_seal"
        )
    elif is_v2:
        _require_dict_exact_keys(receipt, RECEIPT_KEYS_V2, "receipt")
        _validate_stage_notice(receipt.get("stage_notice"), STAGE0_PROTOTYPE_NOTICE_V2)
        seq_num = 0
        policy_sha = ZERO_NONCE_HEX
        wire_proof = _require_dict_exact_keys(
            receipt.get("wire_proof"), WIRE_PROOF_KEYS_V2, "receipt.wire_proof"
        )
        iso = _require_dict_exact_keys(
            receipt.get("isolation_and_replay"), ISOLATION_KEYS_V2, "receipt.isolation_and_replay"
        )
        backup_seal = _require_dict_exact_keys(
            receipt.get("pq_backup_seal"), SEAL_KEYS, "receipt.pq_backup_seal"
        )
    else:
        _require_dict_exact_keys(receipt, RECEIPT_KEYS_V1, "receipt")
        _validate_stage_notice(receipt.get("stage_notice"), STAGE0_PROTOTYPE_NOTICE_V1)
        seq_num = 0
        policy_sha = ZERO_NONCE_HEX
        wire_proof = None
        iso = None
        backup_seal = None

    action = _require_dict_exact_keys(receipt.get("action"), ACTION_KEYS, "receipt.action")
    quorum = _require_dict_exact_keys(receipt.get("quorum"), QUORUM_KEYS, "receipt.quorum")
    seal = _require_dict_exact_keys(receipt.get("receipt_seal"), SEAL_KEYS, "receipt.receipt_seal")

    scenario_id = _clean_token(receipt.get("scenario_id"), "scenario_id")
    evaluated_at = _require_uint(
        receipt.get("evaluated_at_unix_secs"), U64_MAX, "evaluated_at_unix_secs"
    )
    if evaluated_at < MIN_VALID_UNIX_SECS or evaluated_at > MAX_VALID_UNIX_SECS:
        raise VerificationError(
            f"evaluated_at_unix_secs out of valid range [{MIN_VALID_UNIX_SECS}, {MAX_VALID_UNIX_SECS}]"
        )
    if now_unix_secs is not None:
        if evaluated_at > now_unix_secs + MAX_FUTURE_SKEW_SECS:
            raise VerificationError("receipt evaluated_at_unix_secs is too far in the future")
        if now_unix_secs - evaluated_at > max_age_secs:
            raise VerificationError(
                f"stale or expired receipt: age {now_unix_secs - evaluated_at}s exceeds max_age_secs {max_age_secs}s"
            )

    network_id = _clean_token(receipt.get("network_id"), "network_id")
    chain_id = _require_uint(receipt.get("chain_id"), U64_MAX, "chain_id")
    if is_v3:
        if network_id not in (SEPOLIA_NETWORK_ID, "fireblocks-sandbox", "enterprise-webhook-api"):
            raise VerificationError(f"unsupported v3 network_id: {network_id}")
        if network_id == SEPOLIA_NETWORK_ID and chain_id != SEPOLIA_CHAIN_ID:
            raise VerificationError("Sepolia receipt must carry chain_id 11155111")
    else:
        if network_id != SEPOLIA_NETWORK_ID or chain_id != SEPOLIA_CHAIN_ID:
            raise VerificationError("non-Sepolia network or chain_id rejected")

    asset_id = _clean_token(receipt.get("asset_id"), "asset_id")
    policy_id = _clean_token(receipt.get("policy_id"), "policy_id")
    verdict = _clean_token(receipt.get("verdict"), "verdict")
    attempts = _require_uint(receipt.get("signing_attempts"), U8_MAX, "signing_attempts")
    reason_code = _clean_token(receipt.get("reason_code"), "reason_code")
    q_alg = _clean_token(quorum.get("algorithm"), "quorum.algorithm")
    if q_alg != "ml-dsa-65":
        raise VerificationError(f"unsupported quorum.algorithm: {q_alg}")

    threshold = _require_uint(
        quorum.get("threshold_required"), MAX_APPROVERS, "threshold_required"
    )
    if threshold < MIN_QUORUM_THRESHOLD:
        raise VerificationError(
            f"quorum.threshold_required must be >= {MIN_QUORUM_THRESHOLD} (got {threshold})"
        )
    valid_count = _require_uint(
        quorum.get("valid_approvals_verified"), MAX_APPROVERS, "valid_approvals_verified"
    )
    approvers = _validate_approver_ids(quorum.get("approved_approver_ids_hex"), valid_count)

    envelope_kind = _clean_token(action.get("envelope_kind"), "action.envelope_kind")
    operation = _clean_token(action.get("operation"), "action.operation")

    raw_safe_op = action.get("safe_operation")
    if raw_safe_op is None:
        safe_op: str | None = None
    else:
        safe_op = _clean_token(raw_safe_op, "action.safe_operation")
        if safe_op not in ("call", "delegate_call"):
            raise VerificationError("action.safe_operation must be 'call', 'delegate_call', or null")

    if envelope_kind == "unsigned_eip1559_tx" and safe_op is not None:
        raise VerificationError("unsigned_eip1559_tx cannot specify a non-null safe_operation")

    signer_subject_hex = _validate_0x_lower_hex(
        action.get("signer_subject_hex"), 20, "action.signer_subject_hex"
    )
    target_contract_hex = _validate_0x_lower_hex(
        action.get("target_contract_hex"), 20, "action.target_contract_hex"
    )
    recipient_hex: str | None = None
    if action.get("recipient_or_target_hex") is not None:
        recipient_hex = _validate_0x_lower_hex(
            action.get("recipient_or_target_hex"), 20, "action.recipient_or_target_hex"
        )
    amount_str: str | None = None
    if action.get("amount_base_units") is not None:
        amount_str = _validate_u128_decimal_str(
            action.get("amount_base_units"), "action.amount_base_units"
        )
    digest_hex = _validate_0x_lower_hex(
        action.get("signable_digest_hex"), 32, "action.signable_digest_hex"
    )

    session_id_hex: str | None = None
    replay_nonce_hex: str | None = None
    iso_epoch = 0
    if is_dual_pq:
        assert iso is not None and wire_proof is not None
        iso_mode = _clean_token(
            iso.get("approver_isolation_mode"), "isolation_and_replay.approver_isolation_mode"
        )
        if iso_mode not in ("subprocess_sealed_store", "in_process_test"):
            raise VerificationError(f"unsupported approver_isolation_mode: {iso_mode}")
        if require_stage0_policy and iso_mode != "subprocess_sealed_store":
            raise VerificationError(
                "Stage-0 policy requires approver_isolation_mode == 'subprocess_sealed_store'"
            )
        iso_store = _clean_token(
            iso.get("durable_replay_store"), "isolation_and_replay.durable_replay_store"
        )
        if iso_store != "redb_acid_v1":
            raise VerificationError(f"unsupported durable_replay_store: {iso_store}")
        iso_epoch = _require_uint(iso.get("authority_epoch"), U64_MAX, "authority_epoch")
        session_id_hex = _validate_lower_hex(iso.get("session_id_hex"), 32, "session_id_hex")
        replay_nonce_hex = _validate_lower_hex(iso.get("replay_nonce_hex"), 64, "replay_nonce_hex")

    allowed_auth_env = ALLOWED_V3_AUTHORIZED_ENVELOPES if is_v3 else ALLOWED_AUTHORIZED_ENVELOPES
    allowed_blk_env = ALLOWED_V3_BLOCKED_ENVELOPES if is_v3 else ALLOWED_BLOCKED_ENVELOPES
    allowed_ops = ALLOWED_V3_OPERATIONS if is_v3 else ALLOWED_OPERATIONS

    if verdict == "blocked_pre_signing":
        if envelope_kind not in allowed_blk_env:
            raise VerificationError(f"unsupported action.envelope_kind: {envelope_kind}")
        if envelope_kind != "unparsed_or_rejected_envelope" and operation not in allowed_ops:
            raise VerificationError(f"unsupported action.operation: {operation}")
        if attempts != 0:
            raise VerificationError("blocked_pre_signing receipt must have signing_attempts == 0")
        if reason_code == "authorized_quorum_and_policy_verified":
            raise VerificationError("blocked receipt carries authorized reason_code")
        if valid_count != 0 and valid_count < threshold:
            raise VerificationError(
                "blocked_pre_signing receipt has contradictory partial quorum count "
                f"(valid_approvals_verified={valid_count} < threshold_required={threshold})"
            )
    elif verdict == "authorized":
        if envelope_kind not in allowed_auth_env:
            raise VerificationError(f"unsupported authorized envelope_kind: {envelope_kind}")
        if operation not in allowed_ops:
            raise VerificationError(f"unsupported action.operation: {operation}")
        if attempts != 1:
            raise VerificationError("authorized receipt must have signing_attempts == 1")
        if reason_code != "authorized_quorum_and_policy_verified":
            raise VerificationError("authorized receipt missing authorized reason_code")
        if (
            threshold < MIN_QUORUM_THRESHOLD
            or valid_count < MIN_QUORUM_THRESHOLD
            or valid_count < threshold
            or len(approvers) != valid_count
            or len(approvers) < MIN_QUORUM_THRESHOLD
        ):
            raise VerificationError(
                "authorized receipt failed minimum 2-of-3 quorum invariant"
            )
        if digest_hex == ZERO_DIGEST_HEX:
            raise VerificationError(
                "authorized receipt missing non-zero 32-byte signable_digest_hex"
            )
        if is_dual_pq:
            assert iso is not None and session_id_hex is not None and replay_nonce_hex is not None
            if (
                iso_epoch == 0
                or session_id_hex == ZERO_SESSION_HEX
                or replay_nonce_hex == ZERO_NONCE_HEX
            ):
                raise VerificationError(
                    "authorized dual-PQ receipt cannot carry zero authority_epoch, session_id, or replay_nonce"
                )
            if iso_epoch < min_authority_epoch:
                raise VerificationError(
                    f"authorized dual-PQ receipt authority_epoch {iso_epoch} is below required min_authority_epoch {min_authority_epoch}"
                )
        _enforce_authorized_action_and_policy(
            asset_id=asset_id,
            policy_id=policy_id,
            envelope_kind=envelope_kind,
            operation=operation,
            safe_op=safe_op,
            signer_subject_hex=signer_subject_hex,
            target_contract_hex=target_contract_hex,
            recipient_hex=recipient_hex,
            amount_str=amount_str,
            require_stage0_policy=require_stage0_policy,
        )
    else:
        raise VerificationError(f"unknown verdict: {verdict}")

    if is_dual_pq:
        assert wire_proof is not None
        normalized_action = {
            "envelope_kind": envelope_kind,
            "signer_subject_hex": signer_subject_hex,
            "target_contract_hex": target_contract_hex,
            "operation": operation,
            "safe_operation": safe_op,
            "recipient_or_target_hex": recipient_hex,
            "amount_base_units": amount_str,
            "signable_digest_hex": digest_hex,
        }
        if is_v3:
            _verify_wire_proof_v3(wire_proof, normalized_action, verdict)
            assert replay_nonce_hex is not None
            _verify_approver_attestations_v3(
                attestations=receipt.get("approver_attestations"),
                verdict=verdict,
                threshold=threshold,
                chain_id=chain_id,
                scenario_id=scenario_id,
                policy_id=policy_id,
                policy_sha256=policy_sha,
                signable_digest_hex=digest_hex,
                authority_epoch=iso_epoch,
                replay_nonce_hex=replay_nonce_hex,
                sequence_number=seq_num,
                evaluated_at_unix_secs=evaluated_at,
                approvers_roster=approvers_roster,
            )
        else:
            _verify_wire_proof_v2(wire_proof, normalized_action, verdict)

    expected_integrity = _validate_lower_hex(
        receipt.get("receipt_integrity_sha256"), 64, "receipt_integrity_sha256"
    )
    if expected_integrity == ZERO_NONCE_HEX:
        raise VerificationError("zero receipt_integrity_sha256 digest forbidden")
    recomputed = (
        compute_receipt_v3_integrity_sha256(receipt)
        if is_v3
        else (
            compute_receipt_v2_integrity_sha256(receipt)
            if is_v2
            else compute_receipt_integrity_sha256(receipt)
        )
    )
    if not hmac.compare_digest(expected_integrity, recomputed):
        raise VerificationError(
            f"SHA-256 integrity mismatch for {scenario_id}: "
            f"expected {expected_integrity}, recomputed {recomputed}"
        )

    if seen_store is not None:
        digest_replayed = (
            digest_hex != ZERO_DIGEST_HEX and digest_hex[2:] in seen_store.hex32_digests
        )
        nonce_replayed = (
            replay_nonce_hex is not None
            and replay_nonce_hex != ZERO_NONCE_HEX
            and replay_nonce_hex in seen_store.hex32_digests
        )
        sess_replayed = (
            session_id_hex is not None
            and session_id_hex != ZERO_SESSION_HEX
            and session_id_hex in seen_store.hex16_sessions
        )
        if (
            scenario_id in seen_store.exact_tokens
            or expected_integrity in seen_store.hex32_digests
            or digest_replayed
            or nonce_replayed
            or sess_replayed
        ):
            raise VerificationError(f"replayed session_id / receipt rejected: {scenario_id}")

    seal_pk_sha = _validate_lower_hex(
        seal.get("public_key_sha256"), 64, "receipt_seal.public_key_sha256"
    )
    if seal_pk_sha == ZERO_NONCE_HEX or seal_pk_sha in approvers:
        raise VerificationError(
            "key-role separation violation: receipt_seal signer key cannot be zero or appear in approver quorum"
        )
    if is_dual_pq:
        assert backup_seal is not None
        b_pk_sha = _validate_lower_hex(
            backup_seal.get("public_key_sha256"), 64, "pq_backup_seal.public_key_sha256"
        )
        if (
            b_pk_sha == ZERO_NONCE_HEX
            or b_pk_sha in approvers
            or hmac.compare_digest(b_pk_sha, seal_pk_sha)
        ):
            raise VerificationError(
                "key-role separation violation: pq_backup_seal signer key cannot collide with primary signer or approver quorum"
            )
        mldsa_tag = MLDSA_DOMAIN_TAG_V3 if is_v3 else MLDSA_DOMAIN_TAG_V2
        slh_tag = SLH_DOMAIN_TAG_V3 if is_v3 else SLH_DOMAIN_TAG_V2
        _verify_mldsa_seal(seal, mldsa_tag, expected_integrity, eff_mldsa_pin)
        _verify_slh_backup_seal(backup_seal, slh_tag, expected_integrity, eff_slh_pin)
    else:
        _verify_mldsa_seal(seal, SEAL_DOMAIN_TAG_V1, expected_integrity, eff_mldsa_pin)


def verify_receipt_batch(
    receipts: list[dict[str, Any]],
    pinned_pubkey_sha256: str | None = DEFAULT_STAGE0_MLDSA65_PUBKEY_SHA256,
    *,
    pinned_slh_pubkey_sha256: str | None = DEFAULT_STAGE0_SLH_PUBKEY_SHA256,
    allow_custom_signer: bool = False,
    now_unix_secs: int | None = None,
    max_age_secs: int = DEFAULT_MAX_AGE_SECS,
    min_authority_epoch: int = 1,
    seen_sessions: SeenSessionsStore | set[str] | frozenset[str] | None = None,
    require_stage0_policy: bool = True,
    approvers_roster: dict[str, dict[str, str]] | None = None,
) -> None:
    """Verifies a multi-receipt v3 batch, enforcing unbroken sequence_number and previous_receipt_sha256 chain links."""
    if not isinstance(receipts, list) or not receipts:
        raise VerificationError("receipt batch must be a non-empty list")
    prev_seq: int | None = None
    prev_integrity: str | None = None
    seen_scenarios: set[str] = set()
    seen_integrities: set[str] = set()
    seen_auth_nonces: set[str] = set()
    seen_auth_sessions: set[str] = set()

    for idx, item in enumerate(receipts):
        if type(item) is not dict or item.get("schema") != RECEIPT_SCHEMA_V3:
            raise VerificationError(f"batch item {idx} must be a {RECEIPT_SCHEMA_V3} object")
        verify_single_receipt(
            item,
            pinned_pubkey_sha256,
            pinned_slh_pubkey_sha256=pinned_slh_pubkey_sha256,
            allow_custom_signer=allow_custom_signer,
            now_unix_secs=now_unix_secs,
            max_age_secs=max_age_secs,
            min_authority_epoch=min_authority_epoch,
            seen_sessions=seen_sessions,
            require_stage0_policy=require_stage0_policy,
            approvers_roster=approvers_roster,
        )
        seq = item["sequence_number"]
        p_sha = item["previous_receipt_sha256"]
        r_int = item["receipt_integrity_sha256"]
        sid = item["scenario_id"]

        if sid in seen_scenarios:
            raise VerificationError(f"replayed duplicate scenario_id in batch: {sid}")
        seen_scenarios.add(sid)
        if r_int in seen_integrities:
            raise VerificationError(f"replayed duplicate receipt_integrity_sha256 in batch: {r_int}")
        seen_integrities.add(r_int)

        if item["verdict"] == "authorized":
            r_nonce = item["isolation_and_replay"]["replay_nonce_hex"]
            if r_nonce in seen_auth_nonces:
                raise VerificationError(f"replayed duplicate authorized replay_nonce_hex in batch: {r_nonce}")
            seen_auth_nonces.add(r_nonce)
            r_sess = item["isolation_and_replay"]["session_id_hex"]
            if r_sess in seen_auth_sessions:
                raise VerificationError(f"replayed duplicate authorized session_id_hex in batch: {r_sess}")
            seen_auth_sessions.add(r_sess)

        if prev_seq is not None:
            if seq != prev_seq + 1:
                raise VerificationError(
                    f"missing or non-monotonic sequence_number in batch at index {idx}: "
                    f"expected {prev_seq + 1}, got {seq}"
                )
            assert prev_integrity is not None
            if not hmac.compare_digest(p_sha, prev_integrity):
                raise VerificationError(
                    f"broken previous_receipt_sha256 hash chain at sequence_number {seq}: "
                    f"expected {prev_integrity}, got {p_sha}"
                )
        prev_seq = seq
        prev_integrity = r_int


def run_tamper_self_test(
    receipt: dict[str, Any],
    mldsa_pin: str | None,
    *,
    slh_pin: str | None = None,
    allow_custom_signer: bool = False,
    now_unix_secs: int | None,
    max_age_secs: int,
    require_stage0_policy: bool,
    allow_legacy_v1: bool = False,
) -> None:
    """Mutates timestamp, wire calldata, ML-DSA-65 sig, and SLH-DSA-128s sig and asserts rejection."""
    tampered_ts = copy.deepcopy(receipt)
    tampered_ts["evaluated_at_unix_secs"] = receipt["evaluated_at_unix_secs"] + 1
    try:
        verify_single_receipt(
            tampered_ts,
            mldsa_pin,
            pinned_slh_pubkey_sha256=slh_pin,
            allow_custom_signer=allow_custom_signer,
            now_unix_secs=now_unix_secs,
            max_age_secs=max_age_secs,
            require_stage0_policy=require_stage0_policy,
            allow_legacy_v1=allow_legacy_v1,
        )
    except VerificationError:
        pass
    else:
        raise VerificationError("self-test failed: mutated timestamp receipt was accepted")

    tampered_sig = copy.deepcopy(receipt)
    sig_hex = tampered_sig["receipt_seal"]["signature_hex"]
    tampered_sig["receipt_seal"]["signature_hex"] = (
        sig_hex[:-1] + f"{int(sig_hex[-1], 16) ^ 1:x}"
    )
    try:
        verify_single_receipt(
            tampered_sig,
            mldsa_pin,
            pinned_slh_pubkey_sha256=slh_pin,
            allow_custom_signer=allow_custom_signer,
            now_unix_secs=now_unix_secs,
            max_age_secs=max_age_secs,
            require_stage0_policy=require_stage0_policy,
            allow_legacy_v1=allow_legacy_v1,
        )
    except VerificationError:
        pass
    else:
        raise VerificationError("self-test failed: 1-bit flipped ML-DSA-65 signature was accepted")

    if receipt.get("schema") in (RECEIPT_SCHEMA_V2, RECEIPT_SCHEMA_V3):
        tampered_slh = copy.deepcopy(receipt)
        slh_hex = tampered_slh["pq_backup_seal"]["signature_hex"]
        tampered_slh["pq_backup_seal"]["signature_hex"] = (
            slh_hex[:-1] + f"{int(slh_hex[-1], 16) ^ 1:x}"
        )
        try:
            verify_single_receipt(
                tampered_slh,
                mldsa_pin,
                pinned_slh_pubkey_sha256=slh_pin,
                allow_custom_signer=allow_custom_signer,
                now_unix_secs=now_unix_secs,
                max_age_secs=max_age_secs,
                require_stage0_policy=require_stage0_policy,
                allow_legacy_v1=allow_legacy_v1,
            )
        except VerificationError:
            return
        raise VerificationError(
            "self-test failed: 1-bit flipped SLH-DSA-SHA2-128s backup signature was accepted"
        )


def _resolve_cli_pins(
    raw_mldsa_pin: str | None,
    raw_slh_pin: str | None,
    allow_custom_signer: bool,
    *,
    is_legacy_v1_target: bool = False,
) -> tuple[str | None, str | None]:
    if allow_custom_signer and (raw_mldsa_pin is not None or raw_slh_pin is not None):
        raise VerificationError(
            "cannot combine --allow-custom-signer with --pin-pubkey-sha256 or --pin-slh-pubkey-sha256"
        )
    if allow_custom_signer:
        return None, None

    default_mldsa = (
        LEGACY_V1_STAGE0_MLDSA65_PUBKEY_SHA256
        if is_legacy_v1_target
        else DEFAULT_STAGE0_MLDSA65_PUBKEY_SHA256
    )
    eff_mldsa = default_mldsa if raw_mldsa_pin is None else raw_mldsa_pin
    if (
        not isinstance(eff_mldsa, str)
        or not eff_mldsa.isascii()
        or len(eff_mldsa) != 64
        or any(ch not in HEX_ANY_CHARS for ch in eff_mldsa)
    ):
        raise VerificationError(
            "invalid --pin-pubkey-sha256: expected 64-character hexadecimal SHA-256 digest"
        )

    eff_slh = DEFAULT_STAGE0_SLH_PUBKEY_SHA256 if raw_slh_pin is None else raw_slh_pin
    if (
        not isinstance(eff_slh, str)
        or not eff_slh.isascii()
        or len(eff_slh) != 64
        or any(ch not in HEX_ANY_CHARS for ch in eff_slh)
    ):
        raise VerificationError(
            "invalid --pin-slh-pubkey-sha256: expected 64-character hexadecimal SHA-256 digest"
        )
    return eff_mldsa.lower(), (None if is_legacy_v1_target else eff_slh.lower())


def _parse_cli_uint(raw_val: str | None, name: str, minimum: int = 0) -> int | None:
    if raw_val is None:
        return None
    if not raw_val.isascii() or not raw_val.isdigit():
        raise VerificationError(f"invalid {name}: expected non-negative ASCII integer")
    if len(raw_val) > MAX_INT_DIGITS:
        raise VerificationError(f"out-of-range {name}: exceeds max digits ({MAX_INT_DIGITS})")
    val = int(raw_val)
    if val < minimum or val > U64_MAX:
        raise VerificationError(f"out-of-range {name}: {val}")
    return val


def _load_seen_sessions(path: pathlib.Path | None) -> SeenSessionsStore:
    if path is None:
        return SeenSessionsStore(frozenset(), frozenset(), frozenset())
    raw = _read_bounded_text(path, "seen-sessions file", allow_empty=True)
    stripped = raw.strip()
    if not stripped:
        return SeenSessionsStore(frozenset(), frozenset(), frozenset())
    exact: set[str] = set()
    hex32: set[str] = set()
    hex16: set[str] = set()
    if stripped[0] == "[":
        parsed = _parse_hardened_json(stripped, str(path))
        if not isinstance(parsed, list) or not all(isinstance(x, str) for x in parsed):
            raise VerificationError("seen-sessions JSON file must be an array of strings")
        for item in parsed:
            tok, h32, h16 = _parse_seen_entry(item)
            exact.add(tok)
            if h32 is not None:
                hex32.add(h32)
            if h16 is not None:
                hex16.add(h16)
        return SeenSessionsStore(frozenset(exact), frozenset(hex32), frozenset(hex16))
    if stripped[0] in ("{", '"'):
        raise VerificationError(
            "seen-sessions JSON file must be a JSON array of strings, not an object or scalar"
        )
    for line in raw.splitlines():
        item = line.strip()
        if not item or item.startswith("#"):
            continue
        tok, h32, h16 = _parse_seen_entry(item)
        exact.add(tok)
        if h32 is not None:
            hex32.add(h32)
        if h16 is not None:
            hex16.add(h16)
    return SeenSessionsStore(frozenset(exact), frozenset(hex32), frozenset(hex16))


def main() -> int:
    parser = _FailClosedArgumentParser(
        description=(
            f"Verify {PRODUCT_BRAND} receipt or hash-chained bundle (v{VERIFIER_VERSION}, "
            "raw wire proof + pluggable approver attestations + dual-PQ ML-DSA-65 & SLH-DSA-SHA2-128s)."
        )
    )
    parser.add_argument("path", type=pathlib.Path, help="Path to Stage-0 receipt or bundle JSON")
    parser.add_argument(
        "--approvers-roster",
        type=pathlib.Path,
        default=None,
        help="Optional authorized_approvers.json roster for verifying v3 approver_attestations[]",
    )
    parser.add_argument(
        "--pin-pubkey-sha256",
        default=None,
        help=(
            "Expected 64-char SHA-256 hex of the primary ML-DSA-65 signer key "
            f"(defaults to {DEFAULT_STAGE0_MLDSA65_PUBKEY_SHA256})"
        ),
    )
    parser.add_argument(
        "--pin-slh-pubkey-sha256",
        default=None,
        help=(
            "Expected 64-char SHA-256 hex of the backup SLH-DSA-SHA2-128s signer key "
            f"(defaults to {DEFAULT_STAGE0_SLH_PUBKEY_SHA256})"
        ),
    )
    parser.add_argument(
        "--allow-custom-signer",
        action="store_true",
        help="Explicitly allow non-default signer keys (for external test runs only)",
    )
    parser.add_argument(
        "--allow-custom-policy",
        action="store_true",
        help="Explicitly allow non-Stage-0 policy_id or in_process_test isolation (external harnesses only)",
    )
    parser.add_argument(
        "--allow-legacy-v1-receipt",
        action="store_true",
        help="Explicitly allow legacy single-seal v1 receipts without SLH-DSA backup or wire proof",
    )
    parser.add_argument(
        "--now-unix-secs",
        default=None,
        help="Optional Unix timestamp (UTC seconds) to enforce receipt freshness",
    )
    parser.add_argument(
        "--max-age-secs",
        default=None,
        help="Maximum receipt age in seconds (requires --now-unix-secs; default when omitted: 86400)",
    )
    parser.add_argument(
        "--min-authority-epoch",
        default=None,
        help="Minimum accepted authority_epoch floor for authorized v2 receipts (default: 1)",
    )
    parser.add_argument(
        "--seen-sessions-file",
        type=pathlib.Path,
        default=None,
        help="Optional file listing previously consumed scenario_ids / session_ids / digests to reject replays",
    )
    parser.add_argument(
        "--self-test-tamper",
        action="store_true",
        help="Also verify that mutated timestamp and 1-bit flipped ML-DSA-65 / SLH-DSA-128s signatures fail closed",
    )

    try:
        args = parser.parse_args()
        require_stage0_policy = not args.allow_custom_policy
        now_unix_secs = _parse_cli_uint(args.now_unix_secs, "--now-unix-secs")
        if args.max_age_secs is not None and now_unix_secs is None:
            raise VerificationError(
                "--max-age-secs requires --now-unix-secs (refusing silent freshness no-op)"
            )
        max_age_secs = (
            DEFAULT_MAX_AGE_SECS
            if args.max_age_secs is None
            else _parse_cli_uint(args.max_age_secs, "--max-age-secs", minimum=1)
        )
        assert max_age_secs is not None
        min_authority_epoch = (
            1
            if args.min_authority_epoch is None
            else _parse_cli_uint(args.min_authority_epoch, "--min-authority-epoch", minimum=1)
        )
        assert min_authority_epoch is not None
        # Validate CLI pin flags up front even if file does not exist or fails parsing
        _ = _resolve_cli_pins(
            args.pin_pubkey_sha256,
            args.pin_slh_pubkey_sha256,
            args.allow_custom_signer,
            is_legacy_v1_target=False,
        )
        seen_sessions = _load_seen_sessions(args.seen_sessions_file)
        approvers_roster = load_approvers_roster(args.approvers_roster)

        raw = _read_bounded_text(args.path, "receipt JSON")
        doc = _parse_hardened_json(raw, str(args.path))
        if not isinstance(doc, dict):
            raise VerificationError("JSON root must be an object")

        doc_schema = doc.get("schema")
        is_legacy_target = doc_schema in (RECEIPT_SCHEMA_V1, BUNDLE_SCHEMA_V1)
        if is_legacy_target and not args.allow_legacy_v1_receipt:
            raise VerificationError(
                "legacy single-seal v1 receipts/bundles are rejected by default in v1.5.0; "
                "pass --allow-legacy-v1-receipt only when checking archival v1 fixtures"
            )
        if is_legacy_target and args.pin_slh_pubkey_sha256 is not None:
            raise VerificationError(
                "cannot pass --pin-slh-pubkey-sha256 on legacy v1 receipt/bundle without pq_backup_seal"
            )
        if is_legacy_target and args.min_authority_epoch is not None:
            raise VerificationError(
                "cannot pass --min-authority-epoch on legacy v1 receipt/bundle without authority_epoch"
            )

        mldsa_pin, slh_pin = _resolve_cli_pins(
            args.pin_pubkey_sha256,
            args.pin_slh_pubkey_sha256,
            args.allow_custom_signer,
            is_legacy_v1_target=is_legacy_target,
        )

        if "receipts" in doc or doc_schema in (BUNDLE_SCHEMA_V3, BUNDLE_SCHEMA_V2, BUNDLE_SCHEMA_V1):
            if doc_schema == BUNDLE_SCHEMA_V3:
                _require_dict_exact_keys(doc, BUNDLE_KEYS_V3, "bundle")
                if doc.get("issuer") != PRODUCT_BRAND:
                    raise VerificationError(f"v3 bundle issuer must be {PRODUCT_BRAND!r}")
                b_mldsa = _validate_lower_hex(
                    doc.get("mldsa65_signer_pubkey_sha256"), 64, "mldsa65_signer_pubkey_sha256"
                )
                b_slh = _validate_lower_hex(
                    doc.get("slh_dsa_128s_signer_pubkey_sha256"),
                    64,
                    "slh_dsa_128s_signer_pubkey_sha256",
                )
                if mldsa_pin is not None and not hmac.compare_digest(b_mldsa, mldsa_pin):
                    raise VerificationError(
                        f"bundle mldsa65_signer_pubkey_sha256 {b_mldsa} does not match pinned key {mldsa_pin}"
                    )
                if slh_pin is not None and not hmac.compare_digest(b_slh, slh_pin):
                    raise VerificationError(
                        f"bundle slh_dsa_128s_signer_pubkey_sha256 {b_slh} does not match pinned key {slh_pin}"
                    )
                receipts = doc.get("receipts")
                if not isinstance(receipts, list) or not receipts:
                    raise VerificationError("empty receipts array in v3 bundle")
                verify_receipt_batch(
                    receipts,
                    b_mldsa,
                    pinned_slh_pubkey_sha256=b_slh,
                    allow_custom_signer=False,
                    now_unix_secs=now_unix_secs,
                    max_age_secs=max_age_secs,
                    min_authority_epoch=min_authority_epoch,
                    seen_sessions=seen_sessions,
                    require_stage0_policy=require_stage0_policy,
                    approvers_roster=approvers_roster,
                )
                print(
                    f"VERIFY_OK ({PRODUCT_BRAND} v{VERIFIER_VERSION}): {len(receipts)}/{len(receipts)} "
                    f"hash-chained v3 receipts verified (sequence_number + previous_receipt_sha256 + "
                    f"approver_attestations + dual-PQ ML-DSA-65 & SLH-DSA-SHA2-128s valid)"
                )
                return 0

            if doc_schema == BUNDLE_SCHEMA_V2:
                _require_dict_exact_keys(doc, BUNDLE_KEYS_V2, "bundle")
                b_mldsa = _validate_lower_hex(
                    doc.get("mldsa65_signer_pubkey_sha256"), 64, "mldsa65_signer_pubkey_sha256"
                )
                b_slh = _validate_lower_hex(
                    doc.get("slh_dsa_128s_signer_pubkey_sha256"),
                    64,
                    "slh_dsa_128s_signer_pubkey_sha256",
                )
                if mldsa_pin is not None and not hmac.compare_digest(b_mldsa, mldsa_pin):
                    raise VerificationError(
                        f"bundle mldsa65_signer_pubkey_sha256 {b_mldsa} does not match pinned key {mldsa_pin}"
                    )
                if slh_pin is not None and not hmac.compare_digest(b_slh, slh_pin):
                    raise VerificationError(
                        f"bundle slh_dsa_128s_signer_pubkey_sha256 {b_slh} does not match pinned key {slh_pin}"
                    )
            elif doc_schema == BUNDLE_SCHEMA_V1:
                _require_dict_exact_keys(doc, BUNDLE_KEYS_V1, "bundle")
                b_mldsa = _validate_lower_hex(
                    doc.get("receipt_signer_pubkey_sha256"), 64, "receipt_signer_pubkey_sha256"
                )
                b_slh = None
                if mldsa_pin is not None and not hmac.compare_digest(b_mldsa, mldsa_pin):
                    raise VerificationError(
                        f"bundle receipt_signer_pubkey_sha256 {b_mldsa} does not match pinned key {mldsa_pin}"
                    )
            else:
                raise VerificationError(f"unsupported bundle schema: {doc_schema!r}")

            receipts = doc.get("receipts")
            if not isinstance(receipts, list) or not receipts:
                raise VerificationError("empty receipts array in Stage-0 bundle")

            bundle_scenarios: set[str] = set()
            bundle_integrities: set[str] = set()
            bundle_authorized_digests: set[str] = set()
            bundle_authorized_nonces: set[str] = set()
            bundle_authorized_sessions: set[str] = set()
            expected_item_schema = (
                RECEIPT_SCHEMA_V2 if doc_schema == BUNDLE_SCHEMA_V2 else RECEIPT_SCHEMA_V1
            )
            allow_v1_in_bundle = doc_schema == BUNDLE_SCHEMA_V1
            for item in receipts:
                if type(item) is not dict:
                    raise VerificationError("bundle receipt element must be a JSON object")
                if item.get("schema") != expected_item_schema:
                    raise VerificationError(
                        f"heterogeneous or downgraded receipt schema {item.get('schema')!r} "
                        f"forbidden inside {doc_schema}"
                    )
                verify_single_receipt(
                    item,
                    b_mldsa,
                    pinned_slh_pubkey_sha256=b_slh,
                    allow_custom_signer=False,
                    now_unix_secs=now_unix_secs,
                    max_age_secs=max_age_secs,
                    min_authority_epoch=min_authority_epoch,
                    seen_sessions=seen_sessions,
                    require_stage0_policy=require_stage0_policy,
                    allow_legacy_v1=allow_v1_in_bundle,
                )
                sid = item["scenario_id"]
                if sid in bundle_scenarios:
                    raise VerificationError(f"replayed duplicate scenario_id in bundle: {sid}")
                bundle_scenarios.add(sid)
                r_int = item["receipt_integrity_sha256"]
                if r_int in bundle_integrities:
                    raise VerificationError(
                        f"replayed duplicate receipt_integrity_sha256 in bundle: {r_int}"
                    )
                bundle_integrities.add(r_int)
                if item["verdict"] == "authorized" or doc_schema == BUNDLE_SCHEMA_V1:
                    s_digest = item["action"]["signable_digest_hex"]
                    if s_digest != ZERO_DIGEST_HEX:
                        if s_digest in bundle_authorized_digests:
                            raise VerificationError(
                                f"replayed duplicate authorized signable_digest_hex in bundle: {s_digest}"
                            )
                        bundle_authorized_digests.add(s_digest)
                if item["verdict"] == "authorized" and doc_schema == BUNDLE_SCHEMA_V2:
                    r_nonce = item["isolation_and_replay"]["replay_nonce_hex"]
                    if r_nonce in bundle_authorized_nonces:
                        raise VerificationError(
                            f"replayed duplicate authorized replay_nonce_hex in bundle: {r_nonce}"
                        )
                    bundle_authorized_nonces.add(r_nonce)
                    r_sess = item["isolation_and_replay"]["session_id_hex"]
                    if r_sess in bundle_authorized_sessions:
                        raise VerificationError(
                            f"replayed duplicate authorized session_id_hex in bundle: {r_sess}"
                        )
                    bundle_authorized_sessions.add(r_sess)

            if args.self_test_tamper:
                run_tamper_self_test(
                    receipts[-1],
                    b_mldsa,
                    slh_pin=b_slh,
                    allow_custom_signer=False,
                    now_unix_secs=now_unix_secs,
                    max_age_secs=max_age_secs,
                    require_stage0_policy=require_stage0_policy,
                    allow_legacy_v1=allow_v1_in_bundle,
                )

            if mldsa_pin is not None:
                if doc_schema == BUNDLE_SCHEMA_V2:
                    seal_status = (
                        f"pinned dual-PQ ML-DSA-65 + SLH-DSA-SHA2-128s seals + EVM wire proofs valid, "
                        f"mldsa_pin={mldsa_pin}, slh_pin={slh_pin}"
                    )
                else:
                    seal_status = f"pinned legacy-v1 ML-DSA-65 seal valid, pin={mldsa_pin}"
            else:
                seal_status = (
                    f"custom-signer cryptographic seals valid (key pinning disabled), "
                    f"mldsa_pubkey_sha256={b_mldsa}"
                )
            if args.allow_custom_policy:
                seal_status += ", custom-policy"
            print(
                f"VERIFY_OK (v{VERIFIER_VERSION}): {len(receipts)}/{len(receipts)} Stage-0 Sepolia "
                f"receipts verified ({seal_status})"
            )
            return 0

        if doc_schema in (RECEIPT_SCHEMA_V3, RECEIPT_SCHEMA_V2, RECEIPT_SCHEMA_V1):
            verify_single_receipt(
                doc,
                mldsa_pin,
                pinned_slh_pubkey_sha256=slh_pin,
                allow_custom_signer=args.allow_custom_signer,
                now_unix_secs=now_unix_secs,
                max_age_secs=max_age_secs,
                min_authority_epoch=min_authority_epoch,
                seen_sessions=seen_sessions,
                require_stage0_policy=require_stage0_policy,
                allow_legacy_v1=args.allow_legacy_v1_receipt,
                approvers_roster=approvers_roster,
            )
            if args.self_test_tamper:
                run_tamper_self_test(
                    doc,
                    mldsa_pin,
                    slh_pin=slh_pin,
                    allow_custom_signer=args.allow_custom_signer,
                    now_unix_secs=now_unix_secs,
                    max_age_secs=max_age_secs,
                    require_stage0_policy=require_stage0_policy,
                    allow_legacy_v1=args.allow_legacy_v1_receipt,
                )
            if mldsa_pin is not None:
                if doc_schema in (RECEIPT_SCHEMA_V3, RECEIPT_SCHEMA_V2):
                    sig_status = (
                        f"pinned dual-PQ ML-DSA-65 + SLH-DSA-SHA2-128s + wire proof valid, "
                        f"mldsa_pin={mldsa_pin}, slh_pin={slh_pin}"
                    )
                else:
                    sig_status = f"pinned legacy-v1 ML-DSA-65 signature valid, pin={mldsa_pin}"
            else:
                actual_signer = doc["receipt_seal"]["public_key_sha256"]
                sig_status = (
                    "custom-signer cryptographic signature valid "
                    f"(key pinning disabled), signer_pubkey_sha256={actual_signer}"
                )
            if args.allow_custom_policy:
                sig_status += ", custom-policy"
            print(
                f"VERIFY_OK ({PRODUCT_BRAND} v{VERIFIER_VERSION}): receipt {doc.get('scenario_id')} ({doc.get('verdict')}) "
                f"verified (SHA-256 + {sig_status})"
            )
            return 0

        raise VerificationError("JSON root is neither a Stage-0 receipt nor a Stage-0 bundle")
    except VerificationError as exc:
        print(f"VERIFY_FAILED: {_sanitize_terminal_text(str(exc))}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        print(
            f"VERIFY_FAILED: unexpected internal error: {_sanitize_terminal_text(str(exc))}",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
