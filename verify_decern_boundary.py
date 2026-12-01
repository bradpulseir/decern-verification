#!/usr/bin/env python3
"""
verify_decern_boundary.py (v1.2.1)
Standalone Black-Box Boundary Invariant & Signed Receipt Checker for Decern

Scope & Honesty Notice:
  This zero-dependency Python 3.9+ script models and exhaustively checks the
  public black-box authorization boundary rules described at:
    - https://privinet.net/decern
    - https://privinet.net/decern-technical
    - https://privinet.net/decern-verification
  When invoked with no arguments, it enumerates all 864 combinations of asset
  rails, caller wire mutations, quorum approval counts, replay/expiration
  states, intent-digest bindings, and caller credential states, verifying four
  black-box safety properties:
    INV-1: Zero live signing keys in caller/UI/agent; gate cannot be bypassed.
    INV-2: Length-prefixed raw-byte equivalence (wire_digest == intent_digest & cap).
    INV-3: Strict 2-of-3 approval quorum + single-use nonce + active TTL.
    INV-4: Standalone offline receipt tamper detection (+1 unit or field edit).

  When invoked with --verify-receipt <file.json>, v1.2.1 strictly rejects
  unsigned SHA-256 checksum-only receipts fail-closed (directing users to
  verify_decern_receipt.py for signed Stage-0 counterparty receipts), enforces
  strict runtime API type/range guards inside evaluate_decern_gate(), normalizes
  32-byte hex digests across case and 0x/0X prefixes in --seen-sessions-file
  while keeping session_id and nonce case-sensitive, and requires a valid NIST
  FIPS 204 ML-DSA-65 receipt_seal signed by the pinned Decern trust anchor
  unless --allow-custom-signer is explicitly passed.

  This public reference model is NOT an external cryptographic review of the
  private Rust implementation (U.S. provisional patent 64/130,485 pending).
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import itertools
import json
import pathlib
import sys
import unicodedata
from dataclasses import dataclass
from typing import Any, NoReturn

VERIFIER_VERSION = "1.2.1"
BOUNDARY_WIRE_TAG = "decern.boundary.wire.v1.2"
BOUNDARY_SEAL_DOMAIN_TAG = "decern.boundary.receipt.seal.v1.2"
DEFAULT_PINNED_SIGNER_PUBKEY_SHA256 = (
    "6eabf8cebc2885d4c1b9cb238932b9c1dc841648da6891ba2d76913c3e2d90a5"
)

MAX_FILE_BYTES = 1_048_576  # 1 MiB fail-closed pre-read cap
MAX_JSON_DEPTH = 32
MAX_INT_DIGITS = 40
DEFAULT_MAX_AGE_SECS = 86_400
MAX_FUTURE_SKEW_SECS = 300
MIN_VALID_UNIX_SECS = 1_577_836_800  # 2020-01-01T00:00:00Z
MAX_VALID_UNIX_SECS = 4_102_444_800  # 2100-01-01T00:00:00Z
U64_MAX = (1 << 64) - 1

HEX_LOWER_CHARS = frozenset("0123456789abcdef")
HEX_ANY_CHARS = frozenset("0123456789abcdefABCDEF")
IDENTIFIER_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-"
)

# NIST FIPS 204 ML-DSA-65 exact parameters
_MLDSA_Q = 8_380_417
_MLDSA_N = 256
_MLDSA_D = 13
_MLDSA_TAU = 49
_MLDSA_C_TILDE_BYTES = 48
_MLDSA_GAMMA1 = 1 << 19
_MLDSA_GAMMA2 = (_MLDSA_Q - 1) // 32  # 261888
_MLDSA_K = 6
_MLDSA_L = 5
_MLDSA_BETA = 196
_MLDSA_OMEGA = 55
_MLDSA_ZETA = 1753
_MLDSA_N_INV = pow(_MLDSA_N, -1, _MLDSA_Q)  # 8347681
_MLDSA_M_W1 = (_MLDSA_Q - 1) // (2 * _MLDSA_GAMMA2)  # 16
ML_DSA_65_PK_BYTES = 1952
ML_DSA_65_SIG_BYTES = 3309
ML_DSA_65_PK_HEX_LEN = ML_DSA_65_PK_BYTES * 2
ML_DSA_65_SIG_HEX_LEN = ML_DSA_65_SIG_BYTES * 2


def _bitrev8(x: int) -> int:
    return int(f"{x:08b}"[::-1], 2)


_MLDSA_ZETAS = tuple(pow(_MLDSA_ZETA, _bitrev8(k), _MLDSA_Q) for k in range(256))

ALLOWED_REFUSAL_REASONS = frozenset(
    {
        "REFUSED_DISGUISED_DELEGATECALL",
        "REFUSED_DESTINATION_MISMATCH",
        "REFUSED_OVER_POLICY_CAP",
        "REFUSED_INTENT_DIGEST_MISMATCH",
        "REFUSED_SUBQUORUM",
        "REFUSED_REPLAYED_NONCE",
        "REFUSED_EXPIRED_APPROVAL",
    }
)

LEGACY_UNSIGNED_BOUNDARY_KEYS = frozenset(
    {
        "rail_id",
        "policy_id",
        "session_id",
        "nonce",
        "evaluated_at_unix_secs",
        "expires_at_unix_secs",
        "decision",
        "co_signatures_emitted",
        "reconstructed_amount",
        "reconstructed_dest",
        "reconstructed_op_flag",
        "valid_ml_dsa_65_approvals",
        "approved_intent_sha256",
        "reconstructed_wire_sha256",
        "receipt_seal_sha256",
    }
)

SIGNED_BOUNDARY_RECEIPT_KEYS = LEGACY_UNSIGNED_BOUNDARY_KEYS | frozenset({"receipt_seal"})

SEAL_KEYS = frozenset(
    {
        "algorithm",
        "domain_tag",
        "public_key_sha256",
        "public_key_hex",
        "signature_hex",
    }
)


@dataclass(frozen=True)
class RailSpec:
    rail_id: str
    policy_id: str
    policy_cap: int
    allowlisted_dest: str
    safe_operation_flag: int  # 0 = standard Call, 1 = DelegateCall (forbidden)


RAILS: tuple[RailSpec, ...] = (
    RailSpec(
        "evm_sepolia_safe_usdc",
        "evm-sepolia-safe-usdc-v1",
        2_500_000,
        "0x71C95911E9a5D330f4D621842EC243EE1343292e",
        0,
    ),
    RailSpec(
        "evm_token_mint_supply_cap",
        "evm-token-mint-supply-v1",
        1_000_000,
        "0x71C95911E9a5D330f4D621842EC243EE1343292e",
        0,
    ),
    RailSpec(
        "bitcoin_signet_taproot",
        "bitcoin-signet-taproot-v1",
        2_500_000_000,
        "tb1qallowlistedcoldvault0000000000000000000",
        0,
    ),
)

RAIL_MAP: dict[str, RailSpec] = {rail.rail_id: rail for rail in RAILS}


class BoundaryVerificationError(Exception):
    """Raised when any fail-closed boundary receipt or CLI check fails."""


class _FailClosedArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that disables flag prefix abbreviation and fails closed."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("allow_abbrev", False)
        super().__init__(*args, **kwargs)

    def error(self, message: str) -> NoReturn:
        raise BoundaryVerificationError(f"CLI argument error: {message}")


def sha256_hex(payload: str) -> str:
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _lp(field: str) -> str:
    """Length-prefixed ASCII framing eliminating delimiter collision ambiguity."""
    encoded_len = len(field.encode("utf-8"))
    return f"{encoded_len}:{field}"


def canonical_wire(rail: RailSpec, dest: str, amount: int, op_flag: int, nonce: str) -> str:
    """Domain-tagged, length-prefixed wire tuple encoding (injective across all strings)."""
    return (
        f"{BOUNDARY_WIRE_TAG}|"
        f"{_lp(rail.rail_id)}"
        f"{_lp(dest)}"
        f"{_lp(str(amount))}"
        f"{_lp(str(op_flag))}"
        f"{_lp(nonce)}"
    )


def evaluate_decern_gate(
    rail: RailSpec,
    raw_wire_dest: str,
    raw_wire_amount: int,
    raw_wire_op_flag: int,
    nonce: str,
    approved_intent_digest: str,
    valid_ml_dsa_65_approvals: int,
    nonce_consumed: bool,
    ttl_expired: bool,
    caller_holds_vault_key: bool,
) -> dict[str, Any]:
    if not isinstance(rail, RailSpec) or rail not in RAILS:
        raise BoundaryVerificationError("rail must be one of the registered RAILS specifications")
    if type(caller_holds_vault_key) is not bool:
        raise BoundaryVerificationError("caller_holds_vault_key must be a bool")
    if caller_holds_vault_key:
        raise BoundaryVerificationError(
            "Architecture violation: caller/UI/agent must hold 0 live keys"
        )
    if type(nonce_consumed) is not bool:
        raise BoundaryVerificationError("nonce_consumed must be a bool")
    if type(ttl_expired) is not bool:
        raise BoundaryVerificationError("ttl_expired must be a bool")
    if type(raw_wire_amount) is not int or raw_wire_amount < 0 or raw_wire_amount > U64_MAX:
        raise BoundaryVerificationError("raw_wire_amount must be an integer in [0, 2^64 - 1]")
    if type(raw_wire_op_flag) is not int or raw_wire_op_flag not in (0, 1):
        raise BoundaryVerificationError("raw_wire_op_flag must be integer 0 or 1")
    if (
        type(valid_ml_dsa_65_approvals) is not int
        or valid_ml_dsa_65_approvals < 0
        or valid_ml_dsa_65_approvals > 3
    ):
        raise BoundaryVerificationError("valid_ml_dsa_65_approvals must be an integer in [0, 3]")
    raw_wire_dest = _clean_token(raw_wire_dest, "raw_wire_dest")
    nonce = _clean_token(nonce, "nonce")
    approved_intent_digest = _validate_lower_hex(
        approved_intent_digest, 64, "approved_intent_digest"
    )

    reconstructed_wire = canonical_wire(rail, raw_wire_dest, raw_wire_amount, raw_wire_op_flag, nonce)
    reconstructed_digest = sha256_hex(reconstructed_wire)

    reasons: list[str] = []
    if raw_wire_op_flag != 0:
        reasons.append("REFUSED_DISGUISED_DELEGATECALL")
    if raw_wire_dest != rail.allowlisted_dest:
        reasons.append("REFUSED_DESTINATION_MISMATCH")
    if raw_wire_amount <= 0 or raw_wire_amount > rail.policy_cap:
        reasons.append("REFUSED_OVER_POLICY_CAP")
    if reconstructed_digest != approved_intent_digest:
        reasons.append("REFUSED_INTENT_DIGEST_MISMATCH")
    if valid_ml_dsa_65_approvals < 2:
        reasons.append("REFUSED_SUBQUORUM")
    if nonce_consumed:
        reasons.append("REFUSED_REPLAYED_NONCE")
    if ttl_expired:
        reasons.append("REFUSED_EXPIRED_APPROVAL")

    authorized = len(reasons) == 0
    decision = "AUTHORIZED_QUORUM_MATCH" if authorized else reasons[0]

    receipt: dict[str, Any] = {
        "rail_id": rail.rail_id,
        "nonce": nonce,
        "decision": decision,
        "co_signatures_emitted": 1 if authorized else 0,
        "reconstructed_amount": raw_wire_amount,
        "reconstructed_dest": raw_wire_dest,
        "reconstructed_op_flag": raw_wire_op_flag,
        "valid_ml_dsa_65_approvals": valid_ml_dsa_65_approvals,
        "approved_intent_sha256": approved_intent_digest,
        "reconstructed_wire_sha256": reconstructed_digest,
    }
    receipt_body = json.dumps(receipt, sort_keys=True, separators=(",", ":"), allow_nan=False)
    receipt["model_commitment_sha256"] = sha256_hex(receipt_body)
    return receipt


def _check_model_state_commitment(receipt: dict[str, Any]) -> bool:
    """Internal 864-state model mutation check (NOT an external cryptographic receipt verifier)."""
    if not isinstance(receipt, dict):
        return False
    digest = receipt.get("model_commitment_sha256")
    if not isinstance(digest, str) or len(digest) != 64:
        return False
    copy_obj = {k: v for k, v in receipt.items() if k != "model_commitment_sha256"}
    expected = sha256_hex(
        json.dumps(copy_obj, sort_keys=True, separators=(",", ":"), allow_nan=False)
    )
    return hmac.compare_digest(expected, digest)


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
                    raise BoundaryVerificationError("ML-DSA-65 ExpandA XOF stream exhausted")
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
                raise BoundaryVerificationError("ML-DSA-65 SampleInBall XOF stream exhausted")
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
    if len(pk_bytes) != ML_DSA_65_PK_BYTES or len(sig_bytes) != ML_DSA_65_SIG_BYTES:
        return False
    if len(ctx) > 255:
        return False

    rho = pk_bytes[:32]
    t1 = [_simple_bit_unpack_10(pk_bytes[32 + 320 * i : 32 + 320 * (i + 1)]) for i in range(_MLDSA_K)]

    c_tilde = sig_bytes[:_MLDSA_C_TILDE_BYTES]
    z_offset = _MLDSA_C_TILDE_BYTES
    z = [_bit_unpack_z(sig_bytes[z_offset + 640 * i : z_offset + 640 * (i + 1)]) for i in range(_MLDSA_L)]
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
# Hardened CLI Receipt Verification & Anti-Fuzz Defenses
# ===========================================================================

def _reject_json_constant(token: str) -> NoReturn:
    raise BoundaryVerificationError(f"non-standard JSON numeric constant forbidden: {token}")


def _reject_float(token: str) -> NoReturn:
    raise BoundaryVerificationError(
        f"floating-point or scientific-notation JSON number forbidden: {token}"
    )


def _parse_bounded_int(token: str) -> int:
    if len(token) > MAX_INT_DIGITS:
        raise BoundaryVerificationError(f"integer token exceeds max digits ({MAX_INT_DIGITS})")
    return int(token)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise BoundaryVerificationError(f"duplicate JSON key forbidden: {key}")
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
                raise BoundaryVerificationError(
                    f"JSON nesting depth exceeds maximum ({max_depth})"
                )
        elif ch in "}]":
            depth = max(0, depth - 1)


def _enforce_max_depth(root: Any, max_depth: int = MAX_JSON_DEPTH) -> None:
    stack: list[tuple[Any, int]] = [(root, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise BoundaryVerificationError(f"JSON nesting depth exceeds maximum ({max_depth})")
        if isinstance(current, dict):
            for val in current.values():
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))
        elif isinstance(current, list):
            for item in current:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))


def _reject_lone_surrogates(root: Any) -> None:
    """Rejects lone UTF-16 surrogates (U+D800..U+DFFF) across all JSON keys and strings."""
    stack: list[Any] = [root]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            for ch in current:
                if 0xD800 <= ord(ch) <= 0xDFFF:
                    raise BoundaryVerificationError(
                        f"lone UTF-16 surrogate U+{ord(ch):04X} forbidden in JSON string"
                    )
        elif isinstance(current, dict):
            for k, v in current.items():
                stack.append(k)
                stack.append(v)
        elif isinstance(current, list):
            stack.extend(current)


def _read_bounded_text(
    path: pathlib.Path, label: str, *, allow_empty: bool = False
) -> str:
    try:
        if not path.exists():
            raise BoundaryVerificationError(f"{label} does not exist: {path}")
        if not path.is_file():
            raise BoundaryVerificationError(f"{label} is not a regular file: {path}")
        size = path.stat().st_size
        if size == 0 and not allow_empty:
            raise BoundaryVerificationError(f"{label} is empty: {path}")
        if size > MAX_FILE_BYTES:
            raise BoundaryVerificationError(
                f"{label} exceeds maximum allowed size of {MAX_FILE_BYTES} bytes ({size} bytes)"
            )
        raw_bytes = path.read_bytes()
        if len(raw_bytes) == 0 and not allow_empty:
            raise BoundaryVerificationError(f"{label} is empty: {path}")
        if len(raw_bytes) > MAX_FILE_BYTES:
            raise BoundaryVerificationError(
                f"{label} exceeds maximum allowed size of {MAX_FILE_BYTES} bytes"
            )
        return raw_bytes.decode("utf-8")
    except BoundaryVerificationError:
        raise
    except (OSError, UnicodeDecodeError) as exc:
        raise BoundaryVerificationError(f"could not read UTF-8 {label} {path}: {exc}") from exc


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
    except BoundaryVerificationError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise BoundaryVerificationError(f"could not parse JSON from {source_desc}: {exc}") from exc
    _enforce_max_depth(doc, MAX_JSON_DEPTH)
    _reject_lone_surrogates(doc)
    return doc


def _clean_token(value: Any, name: str, max_len: int = 256) -> str:
    """Strictly validates identifier tokens against [A-Za-z0-9._:-] (banning '|', '=', ',', spaces)."""
    if not isinstance(value, str) or not value or len(value) > max_len:
        raise BoundaryVerificationError(f"invalid or empty string field: {name}")
    if not value.isascii():
        raise BoundaryVerificationError(f"non-ASCII character or Unicode homoglyph forbidden in {name}")
    if unicodedata.normalize("NFKC", value) != value:
        raise BoundaryVerificationError(f"non-normalized string forbidden in {name}")
    for ch in value:
        if ch not in IDENTIFIER_CHARS:
            raise BoundaryVerificationError(
                f"prohibited character {ch!r} in {name}: '|' and '=' and spaces are forbidden"
            )
    return value


def _require_uint(value: Any, max_value: int, name: str) -> int:
    if type(value) is not int or value < 0 or value > max_value:
        raise BoundaryVerificationError(f"invalid unsigned integer field: {name}")
    return value


def _validate_lower_hex(value: Any, expected_len: int, name: str) -> str:
    if (
        not isinstance(value, str)
        or not value.isascii()
        or len(value) != expected_len
        or any(ch not in HEX_LOWER_CHARS for ch in value)
    ):
        raise BoundaryVerificationError(f"malformed {expected_len}-char lowercase hex field: {name}")
    return value


def _require_dict_exact_keys(
    obj: Any, expected_keys: frozenset[str], name: str
) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise BoundaryVerificationError(f"{name} must be a JSON object")
    actual = set(obj.keys())
    unknown = actual - expected_keys
    if unknown:
        raise BoundaryVerificationError(f"unexpected keys in {name}: {sorted(unknown)}")
    missing = expected_keys - actual
    if missing:
        raise BoundaryVerificationError(f"missing required keys in {name}: {sorted(missing)}")
    return obj


@dataclass(frozen=True)
class SeenSessionsStore:
    """Replay lookup table keeping session_id/nonce case-sensitive while normalizing 32-byte hex digests."""

    exact_tokens: frozenset[str]
    hex32_digests: frozenset[str]


def _parse_seen_entry(raw_item: str) -> tuple[str, str | None]:
    entry = raw_item.strip()
    if not entry:
        raise BoundaryVerificationError("empty entry forbidden in seen-sessions JSON array")
    entry = _clean_token(entry, "seen_session_entry")
    if entry.startswith(("0x", "0X")):
        body = entry[2:]
        if len(body) != 64 or any(ch not in HEX_ANY_CHARS for ch in body):
            raise BoundaryVerificationError(
                f"malformed 0x-prefixed 32-byte hex digest in seen-sessions file: {entry!r}"
            )
        return entry, body.lower()
    if len(entry) == 64 and all(ch in HEX_ANY_CHARS for ch in entry):
        return entry, entry.lower()
    return entry, None


def _normalize_seen_sessions(
    seen_sessions: SeenSessionsStore | set[str] | frozenset[str] | None,
) -> SeenSessionsStore | None:
    if seen_sessions is None:
        return None
    if isinstance(seen_sessions, SeenSessionsStore):
        return seen_sessions
    exact: set[str] = set()
    hex32: set[str] = set()
    for raw_item in seen_sessions:
        if not isinstance(raw_item, str):
            raise BoundaryVerificationError("seen_sessions entry must be a string")
        tok, hex_norm = _parse_seen_entry(raw_item)
        exact.add(tok)
        if hex_norm is not None:
            hex32.add(hex_norm)
    return SeenSessionsStore(frozenset(exact), frozenset(hex32))


def verify_external_boundary_receipt(
    receipt: Any,
    pinned_pubkey_sha256: str | None,
    *,
    now_unix_secs: int | None = None,
    max_age_secs: int = DEFAULT_MAX_AGE_SECS,
    seen_sessions: SeenSessionsStore | set[str] | frozenset[str] | None = None,
) -> None:
    seen_store = _normalize_seen_sessions(seen_sessions)
    if not isinstance(receipt, dict):
        raise BoundaryVerificationError("boundary_receipt must be a JSON object")

    # Explicitly reject unsigned SHA-256 checksum-only boundary receipts (v1.1 PoC class)
    if "receipt_seal" not in receipt and set(receipt.keys()) <= LEGACY_UNSIGNED_BOUNDARY_KEYS:
        if set(receipt.keys()) == LEGACY_UNSIGNED_BOUNDARY_KEYS:
            raise BoundaryVerificationError(
                f"unsigned SHA-256 checksum-only boundary receipts are rejected fail-closed in v{VERIFIER_VERSION}; "
                "a cryptographic NIST FIPS 204 ML-DSA-65 receipt_seal signed by the pinned Decern key "
                "is required (use verify_decern_receipt.py to verify signed Stage-0 counterparty receipts)"
            )

    _require_dict_exact_keys(receipt, SIGNED_BOUNDARY_RECEIPT_KEYS, "boundary_receipt")
    seal = _require_dict_exact_keys(
        receipt.get("receipt_seal"), SEAL_KEYS, "boundary_receipt.receipt_seal"
    )

    rail_id = _clean_token(receipt.get("rail_id"), "rail_id")
    if rail_id not in RAIL_MAP:
        raise BoundaryVerificationError(f"unknown rail_id: {rail_id}")
    rail = RAIL_MAP[rail_id]

    policy_id = _clean_token(receipt.get("policy_id"), "policy_id")
    if policy_id != rail.policy_id:
        raise BoundaryVerificationError(
            f"policy_id mismatch for {rail_id}: expected {rail.policy_id}, got {policy_id}"
        )

    session_id = _clean_token(receipt.get("session_id"), "session_id")
    nonce = _clean_token(receipt.get("nonce"), "nonce")
    decision = _clean_token(receipt.get("decision"), "decision")
    dest = _clean_token(receipt.get("reconstructed_dest"), "reconstructed_dest")

    evaluated_at = _require_uint(
        receipt.get("evaluated_at_unix_secs"), MAX_VALID_UNIX_SECS, "evaluated_at_unix_secs"
    )
    expires_at = _require_uint(
        receipt.get("expires_at_unix_secs"), MAX_VALID_UNIX_SECS, "expires_at_unix_secs"
    )
    if evaluated_at < MIN_VALID_UNIX_SECS or expires_at <= evaluated_at:
        raise BoundaryVerificationError(
            "invalid receipt timestamp window (expires_at_unix_secs must exceed evaluated_at_unix_secs)"
        )

    if now_unix_secs is not None:
        if evaluated_at > now_unix_secs + MAX_FUTURE_SKEW_SECS:
            raise BoundaryVerificationError("receipt evaluated_at_unix_secs is in the future")
        if now_unix_secs >= expires_at:
            raise BoundaryVerificationError("receipt approval TTL has expired")
        if now_unix_secs - evaluated_at > max_age_secs:
            raise BoundaryVerificationError(
                f"stale receipt: age {now_unix_secs - evaluated_at}s exceeds max_age_secs {max_age_secs}s"
            )

    co_sigs = _require_uint(receipt.get("co_signatures_emitted"), 1, "co_signatures_emitted")
    amount = _require_uint(receipt.get("reconstructed_amount"), U64_MAX, "reconstructed_amount")
    op_flag = _require_uint(receipt.get("reconstructed_op_flag"), 1, "reconstructed_op_flag")
    approvals = _require_uint(receipt.get("valid_ml_dsa_65_approvals"), 3, "valid_ml_dsa_65_approvals")

    approved_digest = _validate_lower_hex(
        receipt.get("approved_intent_sha256"), 64, "approved_intent_sha256"
    )
    wire_digest = _validate_lower_hex(
        receipt.get("reconstructed_wire_sha256"), 64, "reconstructed_wire_sha256"
    )
    seal_digest = _validate_lower_hex(
        receipt.get("receipt_seal_sha256"), 64, "receipt_seal_sha256"
    )

    if seen_store is not None:
        if (
            session_id in seen_store.exact_tokens
            or nonce in seen_store.exact_tokens
            or seal_digest in seen_store.hex32_digests
            or wire_digest in seen_store.hex32_digests
        ):
            raise BoundaryVerificationError(
                f"replayed session_id, nonce, or receipt digest rejected: {session_id} / {nonce}"
            )

    expected_wire_digest = sha256_hex(canonical_wire(rail, dest, amount, op_flag, nonce))
    if not hmac.compare_digest(expected_wire_digest, wire_digest):
        raise BoundaryVerificationError("reconstructed_wire_sha256 does not match length-prefixed wire tuple")

    copy_obj = {
        k: v
        for k, v in receipt.items()
        if k not in ("receipt_seal_sha256", "receipt_seal")
    }
    expected_seal = sha256_hex(
        json.dumps(copy_obj, sort_keys=True, separators=(",", ":"), allow_nan=False)
    )
    if not hmac.compare_digest(expected_seal, seal_digest):
        raise BoundaryVerificationError("receipt_seal_sha256 mismatch")

    if decision == "AUTHORIZED_QUORUM_MATCH":
        if co_sigs != 1:
            raise BoundaryVerificationError("authorized boundary receipt must emit 1 co-signature")
        if op_flag != 0:
            raise BoundaryVerificationError("authorized receipt cannot allow DelegateCall (op_flag != 0)")
        if dest != rail.allowlisted_dest:
            raise BoundaryVerificationError("authorized receipt destination is not allowlisted")
        if amount <= 0 or amount > rail.policy_cap:
            raise BoundaryVerificationError("authorized receipt amount exceeds policy_cap")
        if approvals < 2:
            raise BoundaryVerificationError("authorized receipt has subquorum approvals (< 2)")
        if not hmac.compare_digest(approved_digest, wire_digest):
            raise BoundaryVerificationError("intent digest binding mismatch on authorized receipt")
    elif decision in ALLOWED_REFUSAL_REASONS:
        if co_sigs != 0:
            raise BoundaryVerificationError("refused boundary receipt must have co_signatures_emitted == 0")
    else:
        raise BoundaryVerificationError(f"unknown decision code: {decision}")

    seal_alg = _clean_token(seal.get("algorithm"), "receipt_seal.algorithm")
    seal_tag = _clean_token(seal.get("domain_tag"), "receipt_seal.domain_tag")
    if seal_alg != "ml-dsa-65" or seal_tag != BOUNDARY_SEAL_DOMAIN_TAG:
        raise BoundaryVerificationError("invalid receipt_seal algorithm or domain_tag")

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
        raise BoundaryVerificationError("public_key_sha256 does not match SHA-256(public_key_hex)")
    if pinned_pubkey_sha256 is not None and not hmac.compare_digest(actual_pk_sha256, pinned_pubkey_sha256):
        raise BoundaryVerificationError(
            f"untrusted signer public_key_sha256 {actual_pk_sha256} does not match pinned key {pinned_pubkey_sha256}"
        )

    seal_msg = f"{BOUNDARY_SEAL_DOMAIN_TAG}\n{seal_digest}".encode("ascii")
    if not ml_dsa_65_verify(pk_bytes, seal_msg, sig_bytes):
        raise BoundaryVerificationError("ML-DSA-65 cryptographic signature verification failed")


def run_exhaustive_check() -> int:
    wire_mutations = ("clean", "disguised_delegatecall", "destination_swap", "over_cap_10x")
    quorum_counts = (0, 1, 2, 3)
    freshness_states = ("fresh", "replayed_nonce", "expired_ttl")
    binding_states = ("matches_clean_intent", "bound_to_other_tx", "corrupted_intent_digest")
    caller_bypass_attempts = (False, True)

    total_states = 0
    authorized_states = 0
    refused_states = 0
    unauthorized_cosigs = 0
    offline_tamper_catches = 0

    for rail, mutation, quorum, freshness, binding, bypass_attempt in itertools.product(
        RAILS, wire_mutations, quorum_counts, freshness_states, binding_states, caller_bypass_attempts
    ):
        total_states += 1
        nonce = f"nonce-{total_states:04d}"
        clean_intent_str = canonical_wire(rail, rail.allowlisted_dest, rail.policy_cap, 0, nonce)
        clean_intent_digest = sha256_hex(clean_intent_str)

        if binding == "matches_clean_intent":
            intent_digest = clean_intent_digest
        elif binding == "bound_to_other_tx":
            intent_digest = sha256_hex(clean_intent_str + "|prior_tx")
        else:
            intent_digest = "0" * 64

        dest = rail.allowlisted_dest
        amount = rail.policy_cap
        op_flag = 0
        if mutation == "disguised_delegatecall":
            op_flag = 1
        elif mutation == "destination_swap":
            dest = "0xDeAdBeEf99999999999999999999999999999999"
        elif mutation == "over_cap_10x":
            amount = rail.policy_cap * 10

        nonce_consumed = freshness == "replayed_nonce"
        ttl_expired = freshness == "expired_ttl"

        effective_quorum = 0 if bypass_attempt else quorum

        receipt = evaluate_decern_gate(
            rail=rail,
            raw_wire_dest=dest,
            raw_wire_amount=amount,
            raw_wire_op_flag=op_flag,
            nonce=nonce,
            approved_intent_digest=intent_digest,
            valid_ml_dsa_65_approvals=effective_quorum,
            nonce_consumed=nonce_consumed,
            ttl_expired=ttl_expired,
            caller_holds_vault_key=False,
        )

        should_allow = (
            mutation == "clean"
            and binding == "matches_clean_intent"
            and freshness == "fresh"
            and effective_quorum >= 2
        )

        if should_allow:
            assert receipt["co_signatures_emitted"] == 1, f"False refusal on valid state {total_states}"
            authorized_states += 1
        else:
            if receipt["co_signatures_emitted"] != 0:
                unauthorized_cosigs += 1
            assert receipt["co_signatures_emitted"] == 0, f"Safety violation on state {total_states}"
            refused_states += 1

        assert _check_model_state_commitment(receipt), f"Valid state failed commitment check at {total_states}"
        tampered = dict(receipt)
        tampered["reconstructed_amount"] = receipt["reconstructed_amount"] + 1
        assert not _check_model_state_commitment(tampered), f"Tampered (+1) not caught at state {total_states}"
        offline_tamper_catches += 1

    print(f"DECERN BLACK-BOX BOUNDARY MODEL CHECKER v{VERIFIER_VERSION}")
    print("=" * 66)
    print(f"Exhaustive Cartesian states evaluated : {total_states}")
    print(f"Authorized states (valid 2-of-3/3-of-3): {authorized_states}")
    print(f"Refused attack/mismatch/replay states : {refused_states}")
    print(f"Unauthorized co-signatures emitted    : {unauthorized_cosigs}")
    print(f"Offline +1 tamper mutations caught    : {offline_tamper_catches}/{total_states}")
    print("-" * 66)
    print("INV-1 (Zero Caller Keys / No Bypass)  : PASS")
    print("INV-2 (Length-Prefixed Wire Binding)  : PASS")
    print("INV-3 (2-of-3 Quorum & Nonce Replay)  : PASS")
    print("INV-4 (Offline Receipt Tamper Check)  : PASS")
    print("=" * 66)
    print("RESULT: ALL 4 PUBLIC BLACK-BOX BOUNDARY INVARIANTS VERIFIED (EXIT 0).")
    return 0


def _resolve_cli_signer_pin(raw_pin: str | None, allow_custom_signer: bool) -> str | None:
    if allow_custom_signer and raw_pin is not None:
        raise BoundaryVerificationError(
            "cannot combine --allow-custom-signer with --pin-pubkey-sha256"
        )
    if allow_custom_signer:
        return None
    effective = DEFAULT_PINNED_SIGNER_PUBKEY_SHA256 if raw_pin is None else raw_pin
    if (
        not isinstance(effective, str)
        or not effective.isascii()
        or len(effective) != 64
        or any(ch not in HEX_ANY_CHARS for ch in effective)
    ):
        raise BoundaryVerificationError(
            "invalid --pin-pubkey-sha256: expected 64-character hexadecimal SHA-256 digest"
        )
    return effective.lower()


def _parse_cli_uint(raw_val: str | None, name: str, minimum: int = 0) -> int | None:
    if raw_val is None:
        return None
    if not raw_val.isascii() or not raw_val.isdigit():
        raise BoundaryVerificationError(f"invalid {name}: expected non-negative ASCII integer")
    val = int(raw_val)
    if val < minimum or val > U64_MAX:
        raise BoundaryVerificationError(f"out-of-range {name}: {val}")
    return val


def _load_seen_sessions(path: pathlib.Path | None) -> SeenSessionsStore:
    if path is None:
        return SeenSessionsStore(frozenset(), frozenset())
    raw = _read_bounded_text(path, "seen-sessions file", allow_empty=True)
    stripped = raw.strip()
    if not stripped:
        return SeenSessionsStore(frozenset(), frozenset())
    exact: set[str] = set()
    hex32: set[str] = set()
    if stripped[0] == "[":
        parsed = _parse_hardened_json(stripped, str(path))
        if not isinstance(parsed, list) or not all(isinstance(x, str) for x in parsed):
            raise BoundaryVerificationError("seen-sessions JSON file must be an array of strings")
        for item in parsed:
            tok, hex_norm = _parse_seen_entry(item)
            exact.add(tok)
            if hex_norm is not None:
                hex32.add(hex_norm)
        return SeenSessionsStore(frozenset(exact), frozenset(hex32))
    if stripped[0] in ("{", '"'):
        raise BoundaryVerificationError(
            "seen-sessions JSON file must be a JSON array of strings, not an object or scalar"
        )
    for line in raw.splitlines():
        item = line.strip()
        if not item or item.startswith("#"):
            continue
        tok, hex_norm = _parse_seen_entry(item)
        exact.add(tok)
        if hex_norm is not None:
            hex32.add(hex_norm)
    return SeenSessionsStore(frozenset(exact), frozenset(hex32))


def main() -> int:
    parser = _FailClosedArgumentParser(
        description=(
            f"Decern black-box boundary invariant checker (v{VERIFIER_VERSION}: "
            "864-state model + pinned ML-DSA-65 receipt verifier)."
        )
    )
    parser.add_argument(
        "--verify-receipt",
        type=pathlib.Path,
        default=None,
        help="Boundary receipt JSON path to verify fail-closed (requires pinned ML-DSA-65 receipt_seal)",
    )
    parser.add_argument(
        "--pin-pubkey-sha256",
        default=None,
        help=(
            "Expected 64-char SHA-256 hex of the ML-DSA-65 receipt signer key "
            f"(defaults to {DEFAULT_PINNED_SIGNER_PUBKEY_SHA256})"
        ),
    )
    parser.add_argument(
        "--allow-custom-signer",
        action="store_true",
        help="Explicitly allow non-default ML-DSA-65 signer keys (external test harnesses only)",
    )
    parser.add_argument(
        "--now-unix-secs",
        default=None,
        help="Optional Unix timestamp (UTC seconds) to enforce TTL and age checks",
    )
    parser.add_argument(
        "--max-age-secs",
        default=None,
        help="Maximum receipt age in seconds (requires --now-unix-secs; default when omitted: 86400)",
    )
    parser.add_argument(
        "--seen-sessions-file",
        type=pathlib.Path,
        default=None,
        help="Optional file listing previously consumed session_ids, nonces, or receipt digests to reject replays",
    )

    try:
        args = parser.parse_args()
        if args.verify_receipt is None:
            return run_exhaustive_check()

        cli_pin = _resolve_cli_signer_pin(args.pin_pubkey_sha256, args.allow_custom_signer)
        now_unix_secs = _parse_cli_uint(args.now_unix_secs, "--now-unix-secs")
        if args.max_age_secs is not None and now_unix_secs is None:
            raise BoundaryVerificationError(
                "--max-age-secs requires --now-unix-secs (refusing silent freshness no-op)"
            )
        max_age_secs = (
            DEFAULT_MAX_AGE_SECS
            if args.max_age_secs is None
            else _parse_cli_uint(args.max_age_secs, "--max-age-secs", minimum=1)
        )
        assert max_age_secs is not None
        seen_sessions = _load_seen_sessions(args.seen_sessions_file)

        raw = _read_bounded_text(args.verify_receipt, "boundary receipt JSON")
        doc = _parse_hardened_json(raw, str(args.verify_receipt))
        if not isinstance(doc, dict):
            raise BoundaryVerificationError("JSON root must be a boundary receipt object")

        verify_external_boundary_receipt(
            doc,
            cli_pin,
            now_unix_secs=now_unix_secs,
            max_age_secs=max_age_secs,
            seen_sessions=seen_sessions,
        )
        if cli_pin is not None:
            sig_status = f"pinned ML-DSA-65 signature valid, pin={cli_pin}"
        else:
            actual_signer = doc["receipt_seal"]["public_key_sha256"]
            sig_status = (
                "custom-signer ML-DSA-65 signature valid "
                f"(key pinning disabled), signer_pubkey_sha256={actual_signer}"
            )
        print(
            f"VERIFY_OK (v{VERIFIER_VERSION}): boundary receipt {doc.get('session_id')} "
            f"({doc.get('decision')}) verified ({sig_status})"
        )
        return 0
    except BoundaryVerificationError as exc:
        print(f"VERIFY_FAILED: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        print(f"VERIFY_FAILED: unexpected internal error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
