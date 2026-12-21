"""Hardware TEE Attestation provider for Google Confidential Space (AMD SEV-SNP / Intel TDX).

In production on GCP Confidential Space / Confidential GKE:
- Connects to the launcher Unix domain socket `/run/container_launcher/teeserver.sock`
- Requests an OIDC attestation JWT with `nonces: [binding_nonce]` (plus optional customer
  freshness challenge), binding the ephemeral RAM-only X25519 & Ed25519 public keys directly
  into the hardware quote.

In local development (`FLYMY_ENCLAVE_ALLOW_DEV_MODE=1` and no launcher socket):
- Emits an explicitly labeled `mode: "local_dev_unattested"` document that production
  `flymy-verify` clients REJECT by default (cannot ever spoof hardware attestation).
"""

from __future__ import annotations

import http.client
import json
import os
import re
import socket
import time
from typing import Any

from . import ENGINE_VERSION
from .crypto_envelope import EnclaveKeyring, b64u_decode

DEFAULT_LAUNCHER_SOCKET = "/run/container_launcher/teeserver.sock"
DEFAULT_AUDIENCE = "https://flymy.ai/confidential-audit/v1"
_NONCE_RE = re.compile(r"^[A-Za-z0-9._-]{10,74}$")


class _UnixSocketHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float = 10.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


def fetch_gcp_confidential_space_token(
    *,
    binding_nonce: str,
    customer_nonce: str | None = None,
    audience: str = DEFAULT_AUDIENCE,
    socket_path: str = DEFAULT_LAUNCHER_SOCKET,
) -> str:
    """Request a real hardware-backed OIDC attestation JWT from Confidential Space launcher."""
    nonces = [binding_nonce]
    if customer_nonce and _NONCE_RE.match(customer_nonce):
        nonces.append(customer_nonce)
    payload = json.dumps(
        {
            "audience": audience,
            "token_type": "OIDC",
            "nonces": nonces,
        }
    ).encode("utf-8")

    conn = _UnixSocketHTTPConnection(socket_path, timeout=10.0)
    try:
        conn.request(
            "POST",
            "/v1/token",
            body=payload,
            headers={"Content-Type": "application/json"},
        )
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace").strip()
        if resp.status != 200 or not body:
            raise RuntimeError(
                f"Confidential Space attestation socket returned HTTP {resp.status}: {body[:200]}"
            )
        return body
    finally:
        conn.close()


def build_attestation_bundle(
    keyring: EnclaveKeyring,
    *,
    image_digest: str | None = None,
    customer_nonce: str | None = None,
    audience: str = DEFAULT_AUDIENCE,
    socket_path: str = DEFAULT_LAUNCHER_SOCKET,
) -> dict[str, Any]:
    """Produce the public attestation bundle served at GET /attestation."""
    expected_digest = (image_digest or os.environ.get("FLYMY_ENCLAVE_IMAGE_DIGEST") or "").strip()
    clean_customer_nonce = customer_nonce if (customer_nonce and _NONCE_RE.match(customer_nonce)) else None
    now_epoch = int(time.time())

    if os.path.exists(socket_path):
        jwt_token = fetch_gcp_confidential_space_token(
            binding_nonce=keyring.binding_nonce,
            customer_nonce=clean_customer_nonce,
            audience=audience,
            socket_path=socket_path,
        )
        jwt_digest = ""
        hwmodel = ""
        try:
            parts = jwt_token.split(".")
            if len(parts) == 3:
                claims = json.loads(b64u_decode(parts[1]).decode("utf-8"))
                jwt_digest = str(((claims.get("submods") or {}).get("container") or {}).get("image_digest") or "")
                hwmodel = str(claims.get("hwmodel") or "")
        except Exception:
            jwt_digest = ""
            hwmodel = ""
        resolved_digest = jwt_digest or expected_digest
        if "TDX" in hwmodel:
            att_mode = "gcp_confidential_space_tdx"
        elif "SEV_SNP" in hwmodel:
            att_mode = "gcp_confidential_space_sev_snp"
        else:
            att_mode = "gcp_confidential_space_tee"
        return {
            "schema": "flymy.tee-attestation.v1",
            "engine_version": ENGINE_VERSION,
            "mode": att_mode,
            "hardware_attested": True,
            "issued_at": now_epoch,
            "audience": audience,
            "image_digest": resolved_digest,
            "customer_nonce": clean_customer_nonce,
            "enclave_keys": {
                "x25519_pub_b64u": keyring.enc_pub_b64u,
                "ed25519_pub_b64u": keyring.sign_pub_b64u,
                "binding_nonce_sha256": keyring.binding_nonce,
            },
            "attestation_jwt": jwt_token,
            "jwks_uri": "https://confidentialcomputing.googleapis.com/.well-known/openid-configuration",
        }

    if os.environ.get("FLYMY_ENCLAVE_ALLOW_DEV_MODE") == "1":
        return {
            "schema": "flymy.tee-attestation.v1",
            "engine_version": ENGINE_VERSION,
            "mode": "local_dev_unattested",
            "hardware_attested": False,
            "warning": "NOT HARDWARE ATTESTED - local development smoke mode only. Production verifiers MUST reject.",
            "issued_at": now_epoch,
            "audience": audience,
            "image_digest": expected_digest or "sha256:local-dev-unverified",
            "customer_nonce": clean_customer_nonce,
            "enclave_keys": {
                "x25519_pub_b64u": keyring.enc_pub_b64u,
                "ed25519_pub_b64u": keyring.sign_pub_b64u,
                "binding_nonce_sha256": keyring.binding_nonce,
            },
            "attestation_jwt": None,
        }

    raise RuntimeError(
        f"Hardware TEE attestation socket not found at {socket_path} and "
        "FLYMY_ENCLAVE_ALLOW_DEV_MODE is not enabled. Refusing to start unattested enclave."
    )
