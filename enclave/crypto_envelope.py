"""Cryptographic primitives for the Level 1 Confidential Audit Enclave.

Wire format (flymy.tee-envelope.v1):
- Ephemeral X25519 ECDH key agreement -> HKDF-SHA256 -> 32-byte AES-256-GCM key
- 12-byte random nonce, 16-byte authentication tag, strict AAD domain separation
- Optional gzip compression signaled via explicit `content_encoding` and bounded
  decompression (64 MiB max) compatible with Python and browser/Node WebCrypto
- Ed25519 detached signatures over RFC 8785 (JCS) canonical JSON for Transparency Receipts

All enclave private keys live strictly in RAM and are never written to disk.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import math
import os
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ENVELOPE_SCHEMA = "flymy.tee-envelope.v1"
AAD_CLIENT_INPUT = b"flymy:confidential-audit:v1:input"
AAD_CLIENT_REPORT = b"flymy:confidential-audit:v1:report"
HKDF_INFO_PREFIX = b"flymy-tee-envelope-v1:"
MAX_DECOMPRESSED_BYTES = 64 * 1024 * 1024  # 64 MiB zip-bomb ceiling


def b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


def _format_jcs_float(val: float) -> str:
    """Format IEEE-754 float per RFC 8785 / ECMAScript Number::toString()."""
    if not math.isfinite(val):
        raise ValueError(f"Non-finite float not allowed in RFC 8785 canonical JSON: {val!r}")
    if val == 0.0:
        return "0"
    neg = val < 0.0
    av = -val if neg else val
    # Shortest round-trip decimal representation in Python 3.11+ (David Gay dtoa)
    s = repr(av)
    if "e" in s or "E" in s:
        mant, exp_s = s.lower().split("e")
        exp = int(exp_s)
    else:
        mant = s
        exp = 0
    if "." in mant:
        int_p, frac_p = mant.split(".")
        digits = int_p + frac_p
        exp -= len(frac_p)
    else:
        digits = mant
    digits = digits.lstrip("0") or "0"
    # Strip trailing zeros and adjust exponent
    stripped = digits.rstrip("0")
    exp += len(digits) - len(stripped)
    digits = stripped or "0"
    k = len(digits)
    n = k + exp  # position of decimal point relative to first significant digit

    sign = "-" if neg else ""
    if k <= n <= 21:
        return sign + digits + ("0" * (n - k))
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + ("0" * (-n)) + digits
    if k == 1:
        e_sign = "+" if (n - 1) >= 0 else "-"
        return f"{sign}{digits}e{e_sign}{abs(n - 1)}"
    e_sign = "+" if (n - 1) >= 0 else "-"
    return f"{sign}{digits[0]}.{digits[1:]}e{e_sign}{abs(n - 1)}"


def _serialize_jcs(obj: Any) -> str:
    """RFC 8785 JSON Canonicalization Scheme (JCS) encoder matching JS JSON.stringify."""
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if isinstance(obj, int):
        return str(obj)
    if isinstance(obj, float):
        return _format_jcs_float(obj)
    if isinstance(obj, str):
        return json.dumps(obj, ensure_ascii=False)
    if isinstance(obj, list):
        return "[" + ",".join(_serialize_jcs(v) for v in obj) + "]"
    if isinstance(obj, dict):
        # RFC 8785 orders keys by UTF-16 code units; for BMP/ASCII keys sorted() matches UTF-16 order
        items = sorted(obj.items(), key=lambda kv: kv[0].encode("utf-16-be"))
        return "{" + ",".join(f"{json.dumps(str(k), ensure_ascii=False)}:{_serialize_jcs(v)}" for k, v in items) + "}"
    raise TypeError(f"Unsupported type for JCS canonical JSON: {type(obj).__name__}")


def canonical_json_bytes(obj: Any) -> bytes:
    return _serialize_jcs(obj).encode("utf-8")


def _safe_gzip_decompress(data: bytes, max_bytes: int = MAX_DECOMPRESSED_BYTES) -> bytes:
    """Bounded gzip decompression to guard against zip bombs."""
    import io

    with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as gz:
        out = gz.read(max_bytes + 1)
    if len(out) > max_bytes:
        raise ValueError(f"Decompressed payload exceeded safety cap ({max_bytes} bytes).")
    return out


def _derive_aead_key(
    shared_secret: bytes,
    ephemeral_pub_raw: bytes,
    recipient_pub_raw: bytes,
    aad: bytes,
) -> bytes:
    salt = hashlib.sha256(ephemeral_pub_raw + recipient_pub_raw).digest()
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=HKDF_INFO_PREFIX + aad,
    )
    return hkdf.derive(shared_secret)


def encrypt_envelope(
    plaintext: bytes,
    recipient_x25519_pub_b64u: str,
    *,
    aad: bytes,
    content_encoding: str | None = None,
) -> dict[str, str]:
    """Hybrid-encrypt plaintext for a recipient X25519 public key (base64url raw 32B)."""
    recipient_raw = b64u_decode(recipient_x25519_pub_b64u)
    if len(recipient_raw) != 32:
        raise ValueError("Recipient X25519 public key must be 32 raw bytes.")
    recipient_pub = x25519.X25519PublicKey.from_public_bytes(recipient_raw)

    ephemeral_priv = x25519.X25519PrivateKey.generate()
    ephemeral_pub_raw = ephemeral_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    shared = ephemeral_priv.exchange(recipient_pub)
    key = _derive_aead_key(shared, ephemeral_pub_raw, recipient_raw, aad)
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)

    env: dict[str, str] = {
        "schema": ENVELOPE_SCHEMA,
        "alg": "X25519-HKDF-SHA256-AES256GCM",
        "aad_domain": aad.decode("ascii"),
        "epk": b64u_encode(ephemeral_pub_raw),
        "nonce": b64u_encode(nonce),
        "ciphertext": b64u_encode(ciphertext),
    }
    if content_encoding in ("identity", "gzip"):
        env["content_encoding"] = content_encoding
    return env


def decrypt_envelope(
    envelope: dict[str, Any],
    recipient_priv: x25519.X25519PrivateKey,
    *,
    expected_aad: bytes,
) -> bytes:
    """Decrypt and authenticate a flymy.tee-envelope.v1 payload."""
    if envelope.get("schema") != ENVELOPE_SCHEMA:
        raise ValueError(f"Unsupported envelope schema: {envelope.get('schema')!r}")
    if envelope.get("aad_domain") != expected_aad.decode("ascii"):
        raise ValueError("Envelope AAD domain mismatch.")

    ephemeral_raw = b64u_decode(str(envelope["epk"]))
    nonce = b64u_decode(str(envelope["nonce"]))
    ciphertext = b64u_decode(str(envelope["ciphertext"]))
    if len(ephemeral_raw) != 32 or len(nonce) != 12 or len(ciphertext) < 16:
        raise ValueError("Malformed envelope field sizes.")

    recipient_raw = recipient_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    ephemeral_pub = x25519.X25519PublicKey.from_public_bytes(ephemeral_raw)
    shared = recipient_priv.exchange(ephemeral_pub)
    key = _derive_aead_key(shared, ephemeral_raw, recipient_raw, expected_aad)
    pt = AESGCM(key).decrypt(nonce, ciphertext, expected_aad)
    enc_hint = str(envelope.get("content_encoding") or "").lower()
    if enc_hint == "gzip" or pt.startswith(b"\x1f\x8b"):
        pt = _safe_gzip_decompress(pt)
    return pt


def compute_attestation_binding_nonce(x25519_pub_b64u: str, ed25519_pub_b64u: str) -> str:
    """Deterministic 32-byte hex binding nonce embedded into hardware TEE attestation."""
    raw_enc = b64u_decode(x25519_pub_b64u)
    raw_sig = b64u_decode(ed25519_pub_b64u)
    if len(raw_enc) != 32 or len(raw_sig) != 32:
        raise ValueError("Public keys must be 32 raw bytes each.")
    return hashlib.sha256(b"flymy-audit-tee-v1:" + raw_enc + raw_sig).hexdigest()


def sign_receipt(receipt: dict[str, Any], signing_priv: ed25519.Ed25519PrivateKey) -> dict[str, Any]:
    """Attach an Ed25519 signature over RFC 8785 canonical JSON of a Transparency Receipt."""
    payload = {k: v for k, v in receipt.items() if k != "signature"}
    sig = signing_priv.sign(canonical_json_bytes(payload))
    return {
        **payload,
        "signature": {
            "alg": "Ed25519",
            "signer_pub_b64u": b64u_encode(
                signing_priv.public_key().public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                )
            ),
            "sig_b64u": b64u_encode(sig),
        },
    }


def verify_receipt_signature(signed_receipt: dict[str, Any], expected_ed25519_pub_b64u: str) -> bool:
    """Verify Ed25519 signature and signer key match on a Transparency Receipt."""
    sig_block = signed_receipt.get("signature")
    if not isinstance(sig_block, dict) or sig_block.get("alg") != "Ed25519":
        return False
    if sig_block.get("signer_pub_b64u") != expected_ed25519_pub_b64u:
        return False
    try:
        pub_raw = b64u_decode(expected_ed25519_pub_b64u)
        sig_raw = b64u_decode(str(sig_block["sig_b64u"]))
        pub = ed25519.Ed25519PublicKey.from_public_bytes(pub_raw)
        payload = {k: v for k, v in signed_receipt.items() if k != "signature"}
        pub.verify(sig_raw, canonical_json_bytes(payload))
        return True
    except (ValueError, KeyError, InvalidSignature):
        return False


@dataclass
class EnclaveKeyring:
    """RAM-only ephemeral keys generated inside the Confidential Enclave on boot."""

    _enc_priv: x25519.X25519PrivateKey | None
    _sign_priv: ed25519.Ed25519PrivateKey | None
    enc_pub_b64u: str
    sign_pub_b64u: str
    binding_nonce: str

    @classmethod
    def generate(cls) -> "EnclaveKeyring":
        enc_priv = x25519.X25519PrivateKey.generate()
        sign_priv = ed25519.Ed25519PrivateKey.generate()
        enc_pub_b64u = b64u_encode(
            enc_priv.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        )
        sign_pub_b64u = b64u_encode(
            sign_priv.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        )
        return cls(
            _enc_priv=enc_priv,
            _sign_priv=sign_priv,
            enc_pub_b64u=enc_pub_b64u,
            sign_pub_b64u=sign_pub_b64u,
            binding_nonce=compute_attestation_binding_nonce(enc_pub_b64u, sign_pub_b64u),
        )

    def decrypt_input(self, envelope: dict[str, Any]) -> dict[str, Any]:
        if self._enc_priv is None:
            raise RuntimeError("Enclave keyring has been destroyed.")
        raw = decrypt_envelope(envelope, self._enc_priv, expected_aad=AAD_CLIENT_INPUT)
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("Decrypted enclave input must be a JSON object.")
        return parsed

    def encrypt_report(self, report_payload: dict[str, Any], client_x25519_pub_b64u: str) -> dict[str, str]:
        raw = canonical_json_bytes(report_payload)
        compressed = gzip.compress(raw, compresslevel=9)
        if len(compressed) < len(raw):
            return encrypt_envelope(
                compressed,
                client_x25519_pub_b64u,
                aad=AAD_CLIENT_REPORT,
                content_encoding="gzip",
            )
        return encrypt_envelope(
            raw,
            client_x25519_pub_b64u,
            aad=AAD_CLIENT_REPORT,
            content_encoding="identity",
        )

    def sign_transparency_receipt(self, receipt: dict[str, Any]) -> dict[str, Any]:
        if self._sign_priv is None:
            raise RuntimeError("Enclave keyring has been destroyed.")
        return sign_receipt(receipt, self._sign_priv)

    def destroy(self) -> None:
        self._enc_priv = None
        self._sign_priv = None


def generate_client_keypair() -> tuple[x25519.X25519PrivateKey, str]:
    """Helper for customer CLI/tests: returns (private_key, public_key_b64u)."""
    priv = x25519.X25519PrivateKey.generate()
    pub_b64u = b64u_encode(
        priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    )
    return priv, pub_b64u


def serialize_client_privkey(priv: x25519.X25519PrivateKey) -> str:
    """Serialize raw 32-byte X25519 private key as base64url for local 0600 session recovery."""
    raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return b64u_encode(raw)


def load_client_privkey(priv_b64u: str) -> tuple[x25519.X25519PrivateKey, str]:
    """Load raw 32-byte X25519 private key from base64url and derive public key."""
    raw = b64u_decode(priv_b64u)
    if len(raw) != 32:
        raise ValueError("Serialized X25519 private key must be 32 raw bytes.")
    priv = x25519.X25519PrivateKey.from_private_bytes(raw)
    pub_b64u = b64u_encode(
        priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    )
    return priv, pub_b64u
