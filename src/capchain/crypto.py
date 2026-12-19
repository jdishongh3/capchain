"""
Zero-dependency, constant-time cryptographic primitives for `capchain`.

Built exclusively on Python stdlib (`hashlib`, `hmac`, `secrets`, `base64`, `json`) with
explicit domain separation and Encrypt-then-MAC authenticated sealing for third-party caveats.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from typing import Any


def canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic UTF-8 JSON encoding with sorted keys and minimal separators."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hmac_sha256(key: bytes, domain: bytes, message: bytes) -> bytes:
    """Domain-separated HMAC-SHA256."""
    return hmac.new(key, domain + b"|" + message, hashlib.sha256).digest()


def ct_equal(a: bytes, b: bytes) -> bool:
    """Constant-time byte comparison."""
    return hmac.compare_digest(a, b)


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64u_decode(text: str) -> bytes:
    padding = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode((text + padding).encode("ascii"))


def _ctr_keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    """Generate a pseudorandom keystream via HMAC-SHA256 in counter mode."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hmac.new(
            enc_key,
            b"capchain:v1:ctr|" + nonce + counter.to_bytes(4, "big"),
            hashlib.sha256,
        ).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def seal_envelope(key: bytes, plaintext: bytes, *, aad: bytes = b"") -> str:
    """
    Encrypt-then-MAC authenticated envelope using HMAC-SHA256-CTR + HMAC-SHA256 tag.
    Returns compact base64url string: `nonce(16) || tag(32) || ciphertext`.
    """
    nonce = secrets.token_bytes(16)
    enc_key = hmac_sha256(key, b"capchain:v1:seal-enc", nonce)
    mac_key = hmac_sha256(key, b"capchain:v1:seal-mac", nonce)
    stream = _ctr_keystream(enc_key, nonce, len(plaintext))
    ciphertext = bytes(p ^ s for p, s in zip(plaintext, stream))
    tag = hmac_sha256(mac_key, b"capchain:v1:seal-tag", nonce + aad + ciphertext)
    return b64u_encode(nonce + tag + ciphertext)


def unseal_envelope(key: bytes, token: str, *, aad: bytes = b"") -> bytes:
    """Verify MAC in constant time and decrypt an authenticated envelope."""
    raw = b64u_decode(token)
    if len(raw) < 48:
        raise ValueError("Truncated sealed envelope")
    nonce, tag, ciphertext = raw[:16], raw[16:48], raw[48:]
    enc_key = hmac_sha256(key, b"capchain:v1:seal-enc", nonce)
    mac_key = hmac_sha256(key, b"capchain:v1:seal-mac", nonce)
    expected_tag = hmac_sha256(mac_key, b"capchain:v1:seal-tag", nonce + aad + ciphertext)
    if not ct_equal(tag, expected_tag):
        raise ValueError("Envelope authentication tag mismatch")
    stream = _ctr_keystream(enc_key, nonce, len(ciphertext))
    return bytes(c ^ s for c, s in zip(ciphertext, stream))
