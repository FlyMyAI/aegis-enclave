#!/usr/bin/env python3
"""Independent Customer Zero-Trust CLI & Attestation Verifier (`flymy-verify` v3.0).

Auditable standalone script that a customer runs on their OWN machine or CI:
1. Fetches /attestation from the FlyMy.AI Confidential Enclave.
2. Independently verifies the hardware AMD SEV-SNP / Intel TDX Confidential Space OIDC JWT
   against Google's JWKS (or requires explicit --allow-dev for local tests), enforcing:
   - pinned expected_audience (NEVER read from the untrusted bundle!)
   - pinned expected_image_digest (REQUIRED on hardware runs unless --unsafe-skip-digest-pin)
   - secboot == True, swname == "CONFIDENTIAL_SPACE", dbgstat == "disabled-since-boot"
   - hwmodel contains SEV_SNP or TDX, valid exp/iat freshness
   - eat_nonce binds the exact ephemeral X25519 + Ed25519 keys generated in TEE RAM
     (plus optional customer freshness challenge)
3. Persists sk_client (`chmod 0600`) locally BEFORE submitting `/input`, so network drops
   or crashes NEVER strand a paid encrypted report (`recover-mcp` restores & decrypts it).
4. Encrypts the read-only git token & optional BYO Bedrock/Vertex credentials to pk_tee.
5. Downloads the opaque .enc report, verifies the Ed25519 Signed Transparency Receipt
   and encrypted_report_sha256, and decrypts AUDIT_REPORT.md + findings.json + report.sarif
   + sbom.cdx.json + sbom.spdx.json locally.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

# Allow running standalone from repo root or verify-cli/
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from enclave import ENGINE_VERSION  # noqa: E402
from enclave.crypto_envelope import (  # noqa: E402
    AAD_CLIENT_INPUT,
    AAD_CLIENT_REPORT,
    b64u_decode,
    canonical_json_bytes,
    compute_attestation_binding_nonce,
    decrypt_envelope,
    encrypt_envelope,
    generate_client_keypair,
    load_client_privkey,
    serialize_client_privkey,
    verify_receipt_signature,
)

GOOGLE_OIDC_CONFIG = "https://confidentialcomputing.googleapis.com/.well-known/openid-configuration"
PINNED_DEFAULT_AUDIENCE = "https://flymy.ai/confidential-audit/v1"


def _http_json(url: str, *, method: str = "GET", body: dict[str, Any] | None = None, headers: dict[str, str] | None = None) -> dict[str, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = {"Accept": "application/json", **(headers or {})}
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _resolve_expected_digest(expected_image_digest: str, release_manifest: str = "") -> str:
    digest = str(expected_image_digest or "").strip()
    if release_manifest:
        m = json.loads(Path(release_manifest).read_text(encoding="utf-8"))
        manifest_digest = str(m.get("image_digest") or "").strip()
        if not manifest_digest:
            raise ValueError(f"Release manifest {release_manifest!r} missing 'image_digest'.")
        if digest and digest != manifest_digest:
            raise ValueError("Conflicting --expected-image-digest and --release-manifest image_digest.")
        digest = manifest_digest
    return digest


def _verify_google_confidential_space_jwt(
    jwt_token: str,
    *,
    expected_nonce: str,
    expected_image_digest: str,
    expected_audience: str = PINNED_DEFAULT_AUDIENCE,
    expected_customer_nonce: str | None = None,
    allow_unpinned_digest: bool = False,
    allow_expired_archived_jwt: bool = False,
) -> dict[str, Any]:
    """Independently verify RS256 Google Confidential Space OIDC attestation JWT."""
    if not expected_image_digest and not allow_unpinned_digest:
        raise ValueError(
            "Refusing hardware-attested enclave without a pinned --expected-image-digest (or --release-manifest). "
            "Pass --expected-image-digest sha256:... to bind workload identity, or --unsafe-skip-digest-pin for ad-hoc testing."
        )

    parts = jwt_token.split(".")
    if len(parts) != 3:
        raise ValueError("Malformed JWT attestation token.")
    header = json.loads(b64u_decode(parts[0]).decode("utf-8"))
    claims = json.loads(b64u_decode(parts[1]).decode("utf-8"))
    sig = b64u_decode(parts[2])
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")

    if header.get("alg") != "RS256":
        raise ValueError(f"Unexpected attestation JWT alg: {header.get('alg')!r}")

    oidc = _http_json(GOOGLE_OIDC_CONFIG)
    jwks = _http_json(oidc["jwks_uri"])
    kid = header.get("kid")
    jwk = next((k for k in jwks.get("keys") or [] if k.get("kid") == kid), None)
    if jwk is None:
        raise ValueError(f"Signing key kid={kid!r} not found in Google Confidential Computing JWKS.")

    n_int = int.from_bytes(b64u_decode(jwk["n"]), "big")
    e_int = int.from_bytes(b64u_decode(jwk["e"]), "big")
    pub = rsa.RSAPublicNumbers(e_int, n_int).public_key()
    pub.verify(sig, signing_input, padding.PKCS1v15(), hashes.SHA256())

    # Strict hardware & launch-policy claim assertions
    now = int(time.time())
    if claims.get("iss") != "https://confidentialcomputing.googleapis.com":
        raise ValueError(f"Unexpected issuer: {claims.get('iss')!r}")
    aud = claims.get("aud")
    if aud != expected_audience and (not isinstance(aud, list) or expected_audience not in aud):
        raise ValueError(f"Audience mismatch: expected {expected_audience!r}, got {aud!r}")
    if int(claims.get("exp") or 0) <= now:
        if not allow_expired_archived_jwt:
            raise ValueError("Attestation JWT has expired.")
        claims["_archived_jwt_expired"] = True
    iat = int(claims.get("iat") or 0)
    if iat > now + 300:
        raise ValueError(f"Attestation JWT issued-at is in the future: iat={iat}")
    if claims.get("secboot") is not True:
        raise ValueError(f"Refusing enclave without verified Secure Boot: secboot={claims.get('secboot')!r}")
    swname = str(claims.get("swname") or "")
    if swname and swname != "CONFIDENTIAL_SPACE":
        raise ValueError(f"Unexpected Confidential Space swname: {swname!r}")
    if claims.get("dbgstat") != "disabled-since-boot":
        raise ValueError(f"Refusing enclave with debug enabled: dbgstat={claims.get('dbgstat')!r}")
    hw = str(claims.get("hwmodel") or "")
    if not any(tag in hw for tag in ("SEV_SNP", "TDX")):
        raise ValueError(f"Hardware TEE model not SEV_SNP or TDX: hwmodel={hw!r}")

    nonces = claims.get("eat_nonce")
    nonce_list = nonces if isinstance(nonces, list) else [nonces]
    if expected_nonce not in nonce_list:
        raise ValueError("Hardware attestation eat_nonce does NOT bind the enclave public keys!")
    if expected_customer_nonce and expected_customer_nonce not in nonce_list:
        raise ValueError("Hardware attestation eat_nonce does NOT bind the customer freshness challenge!")

    container = ((claims.get("submods") or {}).get("container")) or {}
    actual_digest = str(container.get("image_digest") or "")
    if expected_image_digest and actual_digest != expected_image_digest:
        raise ValueError(
            f"Container image digest mismatch! Expected {expected_image_digest!r}, got {actual_digest!r}."
        )
    return claims


def verify_attestation_bundle(
    bundle: dict[str, Any],
    *,
    expected_image_digest: str = "",
    expected_audience: str = PINNED_DEFAULT_AUDIENCE,
    expected_customer_nonce: str | None = None,
    allow_unpinned_digest: bool = False,
    allow_dev: bool = False,
    allow_expired_archived_jwt: bool = False,
) -> dict[str, Any]:
    """Verify attestation bundle and key binding before sending any confidential input."""
    keys = bundle.get("enclave_keys") or {}
    enc_pub = str(keys.get("x25519_pub_b64u") or "")
    sig_pub = str(keys.get("ed25519_pub_b64u") or "")
    recomputed = compute_attestation_binding_nonce(enc_pub, sig_pub)
    if recomputed != keys.get("binding_nonce_sha256"):
        raise ValueError("Attestation binding_nonce does not match enclave X25519/Ed25519 public keys!")

    if bundle.get("hardware_attested") is True:
        jwt_tok = str(bundle.get("attestation_jwt") or "")
        # NEVER read expected_audience from the untrusted bundle!
        claims = _verify_google_confidential_space_jwt(
            jwt_tok,
            expected_nonce=recomputed,
            expected_image_digest=expected_image_digest,
            expected_audience=expected_audience,
            expected_customer_nonce=expected_customer_nonce,
            allow_unpinned_digest=allow_unpinned_digest,
            allow_expired_archived_jwt=allow_expired_archived_jwt,
        )
        return {"verified": True, "hardware_attested": True, "mode": bundle.get("mode"), "claims": claims}

    if allow_dev and bundle.get("mode") == "local_dev_unattested":
        return {"verified": True, "hardware_attested": False, "mode": "local_dev_unattested"}

    raise ValueError(
        f"Enclave is NOT hardware-attested (mode={bundle.get('mode')!r}). "
        "Refusing to send repository credentials. Pass --allow-dev ONLY for local smoke tests."
    )


def verify_and_decrypt_report(
    *,
    attestation: dict[str, Any],
    report_bundle: dict[str, Any],
    client_priv: Any,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Verify Signed Transparency Receipt, encrypted blob hash, and decrypt report locally."""
    keys = attestation["enclave_keys"]
    signed_receipt = report_bundle["signed_receipt"]
    encrypted_report = report_bundle["encrypted_report"]

    if not verify_receipt_signature(signed_receipt, keys["ed25519_pub_b64u"]):
        raise ValueError("Transparency Receipt Ed25519 signature INVALID!")

    if signed_receipt.get("enclave_binding_nonce_sha256") != keys["binding_nonce_sha256"]:
        raise ValueError("Transparency Receipt binding nonce does NOT match attested enclave!")

    actual_blob_sha = hashlib.sha256(canonical_json_bytes(encrypted_report)).hexdigest()
    if actual_blob_sha != signed_receipt.get("encrypted_report_sha256"):
        raise ValueError("Encrypted report blob SHA-256 mismatch against signed Transparency Receipt!")

    plaintext = decrypt_envelope(encrypted_report, client_priv, expected_aad=AAD_CLIENT_REPORT)
    report = json.loads(plaintext.decode("utf-8"))
    return report, signed_receipt


def _persist_client_session(
    out_dir: Path,
    *,
    session_id: str,
    client_priv: Any,
    client_pub_b64u: str,
    attestation: dict[str, Any],
) -> Path:
    """Persist sk_client (chmod 0600) BEFORE sending /input so interrupted jobs remain recoverable."""
    out_dir.mkdir(parents=True, exist_ok=True)
    sess_path = out_dir / f".aegis-session-{session_id}.json"
    doc = {
        "schema": "flymy.aegis-client-session.v1",
        "engine_version": ENGINE_VERSION,
        "session_id": session_id,
        "created_at": int(time.time()),
        "client_x25519_priv_b64u": serialize_client_privkey(client_priv),
        "client_x25519_pub_b64u": client_pub_b64u,
        "attestation": attestation,
    }
    fd = os.open(str(sess_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)
    try:
        os.chmod(sess_path, 0o600)
    except OSError:
        pass
    return sess_path


def _write_decrypted_outputs(
    out_dir: Path,
    *,
    report: dict[str, Any],
    receipt: dict[str, Any],
    attestation: dict[str, Any],
    encrypted_report: dict[str, Any],
) -> list[str]:
    """Write decrypted report, SARIF 2.1.0, CycloneDX/SPDX SBOMs, and cryptographic proof artifacts."""
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    (out_dir / "AUDIT_REPORT.md").write_text(str(report.get("markdown_report") or ""), encoding="utf-8")
    written.append("AUDIT_REPORT.md")
    # Save compact findings.json (SARIF & SBOMs are written to dedicated standard files below!)
    compact_report = {k: v for k, v in report.items() if k not in ("sarif_report", "sbom_artifacts")}
    (out_dir / "findings.json").write_text(json.dumps(compact_report, indent=2), encoding="utf-8")
    written.append("findings.json")
    (out_dir / "transparency_receipt.json").write_text(json.dumps(receipt, indent=2), encoding="utf-8")
    written.append("transparency_receipt.json")
    (out_dir / "attestation.json").write_text(json.dumps(attestation, indent=2), encoding="utf-8")
    written.append("attestation.json")
    (out_dir / "report.enc.json").write_text(json.dumps(encrypted_report, indent=2), encoding="utf-8")
    written.append("report.enc.json")

    if isinstance(report.get("sarif_report"), dict):
        (out_dir / "report.sarif").write_text(json.dumps(report["sarif_report"], indent=2), encoding="utf-8")
        written.append("report.sarif")
    sboms = report.get("sbom_artifacts") or {}
    if isinstance(sboms.get("cyclonedx"), dict):
        (out_dir / "sbom.cdx.json").write_text(json.dumps(sboms["cyclonedx"], indent=2), encoding="utf-8")
        written.append("sbom.cdx.json")
    if isinstance(sboms.get("spdx"), dict):
        (out_dir / "sbom.spdx.json").write_text(json.dumps(sboms["spdx"], indent=2), encoding="utf-8")
        written.append("sbom.spdx.json")
    return written


def _print_receipt_summary(report: dict[str, Any], receipt: dict[str, Any], out_dir: Path, written: list[str]) -> None:
    disk_bytes = receipt.get("persistent_disk_bytes_written")
    disk_label = f"{disk_bytes} bytes" if disk_bytes is not None else "n/a (encrypted ephemeral)"
    io_bytes = receipt.get("ephemeral_process_io_write_bytes")
    io_suffix = f", process_io={io_bytes} B" if io_bytes is not None else ""
    print(f"      Engine version          : {receipt.get('engine_version', ENGINE_VERSION)}")
    print(f"      Storage mode            : {receipt.get('storage_mode')} (persistent_disk={disk_label}{io_suffix})")
    print(f"      Workspace wiped (post)  : {receipt.get('workspace_cleanup_completed', receipt.get('workspace_wiped'))}")
    print(f"      Secrets masked pre-LLM  : {receipt.get('secrets_masked_pre_llm')}")
    print(f"      Confidentiality tier    : {receipt.get('confidentiality_tier', 'level1_strict_zdr')}")
    print(f"      Closed models enforced  : {receipt.get('closed_models_only_enforced')}")
    print(f"      Egress domains observed : {list((receipt.get('egress_summary') or {}).keys())}")
    print(f"      LLM spend               : ${(receipt.get('llm_usage') or {}).get('spent_usd', '0')}")
    print(f"      Findings                : {report.get('severity_counts')}")
    print(f"      Artifacts written       : {', '.join(written)}")
    print(f"      Saved locally to        : {out_dir}")


def cmd_run(args: argparse.Namespace) -> int:
    base = args.enclave_url.rstrip("/")
    expected_digest = _resolve_expected_digest(args.expected_image_digest, args.release_manifest)
    customer_nonce = secrets.token_hex(16)
    print(f"[1/5] Fetching TEE attestation from {base}/attestation (fresh challenge) ...")
    attestation = _http_json(f"{base}/attestation?nonce={customer_nonce}")
    ver = verify_attestation_bundle(
        attestation,
        expected_image_digest=expected_digest,
        expected_audience=args.expected_audience,
        expected_customer_nonce=customer_nonce if attestation.get("hardware_attested") else None,
        allow_unpinned_digest=args.unsafe_skip_digest_pin,
        allow_dev=args.allow_dev,
    )
    print(f"      Attestation OK: mode={ver['mode']} hardware_attested={ver['hardware_attested']}")

    client_priv, client_pub_b64u = generate_client_keypair()
    out_dir = Path(args.out_dir)
    sess_file = _persist_client_session(
        out_dir,
        session_id=f"direct-{int(time.time())}",
        client_priv=client_priv,
        client_pub_b64u=client_pub_b64u,
        attestation=attestation,
    )
    print(f"      Recovery session key saved (0600): {sess_file.name}")

    repos = json.loads(Path(args.repos_json).read_text())
    llm_config = json.loads(Path(args.llm_config_json).read_text()) if args.llm_config_json else {}

    payload = {
        "repos": repos,
        "client_x25519_pub_b64u": client_pub_b64u,
        "budget_cap_usd": args.budget_cap,
        "llm_config": llm_config,
        "confidentiality_tier": args.confidentiality_tier,
        "strict_ram_only": bool(args.strict_ram_only),
        "pr_base_ref": args.pr_base_ref or None,
    }
    print("[2/5] HPKE-encrypting repository credentials & config to enclave pk_tee ...")
    enc_input = encrypt_envelope(
        canonical_json_bytes(payload),
        attestation["enclave_keys"]["x25519_pub_b64u"],
        aad=AAD_CLIENT_INPUT,
    )
    _http_json(f"{base}/input", method="POST", body=enc_input)

    print("[3/5] Waiting for Confidential Enclave audit completion ...")
    last_stage = ""
    while True:
        st = _http_json(f"{base}/status")
        st_name = str(st.get("stage") or "").strip()
        st_det = str(st.get("stage_detail") or "").strip()
        cur_stage = f"{st_name} ({st_det})" if (st_name and st_det) else st_name
        if cur_stage and cur_stage != last_stage:
            print(f"      stage -> {cur_stage}", flush=True)
            last_stage = cur_stage
        if st["status"] == "completed":
            break
        if st["status"] == "failed":
            print(f"ERROR: Enclave audit failed: {st.get('error')}", file=sys.stderr)
            return 2
        time.sleep(1.5)

    print("[4/5] Downloading opaque encrypted report + verifying Signed Transparency Receipt ...")
    report_bundle = _http_json(f"{base}/report")
    report, receipt = verify_and_decrypt_report(
        attestation=attestation,
        report_bundle=report_bundle,
        client_priv=client_priv,
    )

    written = _write_decrypted_outputs(
        out_dir,
        report=report,
        receipt=receipt,
        attestation=attestation,
        encrypted_report=report_bundle["encrypted_report"],
    )
    print("[5/5] SUCCESS - Decrypted locally & verified zero-trust receipt:")
    _print_receipt_summary(report, receipt, out_dir, written)
    return 0


class _McpStreamableClient:
    """Minimal zero-dependency Streamable HTTP MCP client for FlyMy.AI Agents MCP."""

    def __init__(self, mcp_url: str, bearer_token: str) -> None:
        self.mcp_url = mcp_url
        self.bearer_token = bearer_token
        self.session_id: str | None = None
        self._req_id = 0

    def _rpc(self, method: str, params: dict[str, Any] | None = None, *, _allow_reinit: bool = True) -> dict[str, Any]:
        self._req_id += 1
        req_id = self._req_id
        body = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}
        encoded = json.dumps(body).encode("utf-8")
        backoffs = (4.0, 6.0, 10.0, 15.0, 20.0, 25.0, 30.0, 30.0)
        last_err: Exception | None = None
        for attempt in range(len(backoffs) + 1):
            headers = {
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "Authorization": f"Bearer {self.bearer_token}",
            }
            if self.session_id and method != "initialize":
                headers["mcp-session-id"] = self.session_id
            req = urllib.request.Request(self.mcp_url, data=encoded, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=180) as resp:
                    if resp.headers.get("mcp-session-id"):
                        self.session_id = resp.headers["mcp-session-id"]
                    raw = resp.read().decode("utf-8", errors="replace").strip()
                    ctype = (resp.headers.get("Content-Type") or "").lower()
                    if "text/event-stream" in ctype or raw.startswith("event:") or raw.startswith("data:"):
                        last_data = None
                        for line in raw.splitlines():
                            if line.startswith("data:"):
                                payload = line[len("data:"):].strip()
                                if payload:
                                    last_data = json.loads(payload)
                        if not last_data:
                            raise RuntimeError(f"Empty SSE MCP response: {raw[:300]}")
                        return last_data
                    return json.loads(raw)
            except urllib.error.HTTPError as exc:
                err_txt = exc.read().decode("utf-8", errors="replace")[:300]
                last_err = RuntimeError(f"MCP HTTP {exc.code}: {err_txt}")
                if exc.code in (400, 404) and self.session_id and method != "initialize" and _allow_reinit:
                    print(f"      [mcp] session reset after server restart (HTTP {exc.code}); re-initializing...", flush=True)
                    self.session_id = None
                    self.initialize()
                    return self._rpc(method, params, _allow_reinit=False)
                if exc.code in (429, 500, 502, 503, 504) and attempt < len(backoffs):
                    wait_s = backoffs[attempt]
                    print(f"      [mcp] transient HTTP {exc.code}, retrying in {wait_s:.0f}s ({attempt + 1}/{len(backoffs)})...", flush=True)
                    time.sleep(wait_s)
                    continue
                raise
            except (TimeoutError, urllib.error.URLError, ConnectionResetError, OSError) as exc:
                last_err = exc
                if attempt < len(backoffs):
                    wait_s = backoffs[attempt]
                    print(f"      [mcp] transient network error ({type(exc).__name__}), retrying in {wait_s:.0f}s ({attempt + 1}/{len(backoffs)})...", flush=True)
                    time.sleep(wait_s)
                    continue
                raise
        raise last_err or RuntimeError("MCP RPC failed after retries")

    def initialize(self) -> dict[str, Any]:
        return self._rpc(
            "initialize",
            {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "flymy-verify", "version": ENGINE_VERSION},
            },
        )

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        resp = self._rpc("tools/call", {"name": name, "arguments": arguments})
        if "error" in resp:
            raise RuntimeError(f"MCP JSON-RPC error on {name}: {resp['error']}")
        result = resp.get("result") or {}
        if result.get("isError"):
            raise RuntimeError(f"MCP tool error on {name}: {result}")
        if isinstance(result.get("structuredContent"), dict):
            return result["structuredContent"]
        text_parts = [c.get("text", "") for c in result.get("content") or [] if isinstance(c, dict) and c.get("type") == "text"]
        joined = "\n".join(text_parts).strip()
        try:
            parsed = json.loads(joined)
            return parsed if isinstance(parsed, dict) else {"result": parsed}
        except json.JSONDecodeError:
            return {"raw_text": joined}


def _unwrap_execute_tool(resp: dict[str, Any]) -> dict[str, Any]:
    if isinstance(resp.get("result"), dict):
        return resp["result"]
    if isinstance(resp.get("data"), dict):
        return resp["data"]
    return resp


def _download_report_mcp_or_rest(
    mcp: _McpStreamableClient,
    *,
    job_id: str,
    api_key: str,
    mcp_url: str,
    op_prefix: str = "aegis-download",
) -> dict[str, Any]:
    """Download opaque encrypted report via MCP, falling back to direct backend REST if >256 KiB."""
    try:
        rep_raw = mcp.call_tool(
            "execute_tool",
            {
                "tool": "flymy_aegis",
                "action": "aegis_download_encrypted_audit_report",
                "arguments": {"job_id": job_id},
                "operation_key": f"{op_prefix}-{uuid.uuid4().hex}",
            },
        )
        return _unwrap_execute_tool(rep_raw)
    except RuntimeError as exc:
        if "response_unconfirmed" not in str(exc):
            raise
        host = "dev-backend.flymy.ai" if "dev" in mcp_url.lower() else "backend.flymy.ai"
        rest_url = f"https://{host}/api/v1/agents/custom-tools/call/"
        print(
            "      Report exceeds 256 KiB MCP single-response cap (full SBOM+SARIF bundle); "
            f"fetching identical opaque ciphertext via {rest_url} ...",
            flush=True,
        )
        raw = _http_json(
            rest_url,
            method="POST",
            body={
                "tool": "flymy_aegis",
                "action": "aegis_download_encrypted_audit_report",
                "arguments": {"job_id": job_id},
            },
            headers={"X-API-KEY": api_key, "Content-Type": "application/json"},
        )
        return _unwrap_execute_tool(raw)


def cmd_recover_mcp(args: argparse.Namespace) -> int:
    """Recover & decrypt an already-submitted MCP confidential audit job from its saved 0600 session file."""
    token = (args.api_key or os.environ.get("FLYMY_API_KEY") or "").strip()
    if not token:
        raise ValueError("Pass --api-key or set FLYMY_API_KEY")
    sess = json.loads(Path(args.session_file).read_text(encoding="utf-8"))
    job_id = str(args.job_id or sess.get("session_id") or "").strip()
    if not job_id:
        raise ValueError("Could not determine job_id from --job-id or session file.")
    client_priv, _ = load_client_privkey(str(sess["client_x25519_priv_b64u"]))
    attestation = sess["attestation"]

    mcp = _McpStreamableClient(args.mcp_url, token)
    mcp.initialize()
    print(f"[1/3] Polling MCP job={job_id} until completed ...")
    while True:
        st_raw = mcp.call_tool(
            "execute_tool",
            {
                "tool": "flymy_aegis",
                "action": "aegis_get_confidential_audit_status",
                "arguments": {"job_id": job_id},
                "operation_key": f"aegis-rec-st-{uuid.uuid4().hex}",
            },
        )
        st = _unwrap_execute_tool(st_raw)
        if st.get("status") == "completed":
            break
        if st.get("status") == "failed":
            print(f"ERROR: Enclave audit failed: {st.get('error')}", file=sys.stderr)
            return 2
        print(f"      status={st.get('status')} stage={st.get('stage')} ({st.get('stage_detail')})", flush=True)
        time.sleep(5.0)

    print(f"[2/3] Downloading encrypted report for job={job_id} ...")
    report_bundle = _download_report_mcp_or_rest(
        mcp, job_id=job_id, api_key=token, mcp_url=args.mcp_url, op_prefix="aegis-rec-dl"
    )
    report, receipt = verify_and_decrypt_report(
        attestation=attestation,
        report_bundle=report_bundle,
        client_priv=client_priv,
    )
    out_dir = Path(args.out_dir)
    written = _write_decrypted_outputs(
        out_dir,
        report=report,
        receipt=receipt,
        attestation=attestation,
        encrypted_report=report_bundle["encrypted_report"],
    )
    print("[3/3] RECOVERED & VERIFIED:")
    _print_receipt_summary(report, receipt, out_dir, written)
    return 0


def cmd_run_mcp(args: argparse.Namespace) -> int:
    token = (args.api_key or os.environ.get("FLYMY_API_KEY") or "").strip()
    if not token:
        raise ValueError("Pass --api-key or set FLYMY_API_KEY")
    expected_digest = _resolve_expected_digest(args.expected_image_digest, args.release_manifest)

    mcp = _McpStreamableClient(args.mcp_url, token)
    print(f"[1/7] Initializing FlyMy.AI MCP session at {args.mcp_url} ...")
    init_resp = mcp.initialize()
    print(f"      Session ready: id={bool(mcp.session_id)} server={((init_resp.get('result') or {}).get('serverInfo') or {}).get('name')}")

    print("[2/7] Discovering FlyMy Aegis via MCP search_tools & get_tool_schemas ...")
    search_resp = mcp.call_tool("search_tools", {"query": "confidential security audit enclave"})
    schemas_resp = mcp.call_tool(
        "get_tool_schemas",
        {
            "runtime_names": [
                "custom--flymy_aegis--aegis_start_confidential_audit",
                "custom--flymy_aegis--aegis_submit_encrypted_audit_input",
                "custom--flymy_aegis--aegis_get_confidential_audit_status",
                "custom--flymy_aegis--aegis_download_encrypted_audit_report",
            ]
        },
    )
    print(f"      Schemas discovered: {list(((schemas_resp.get('result') or schemas_resp).get('schemas') or {}).keys())}")

    conn_resp = mcp.call_tool("add_tool", {"mcp_tool": "flymy_aegis"})
    conn_id = conn_resp.get("public_id") or conn_resp.get("id")
    print(f"      Instant connection ready: flymy_aegis ({conn_id})")

    if args.resume_job_id:
        job_id = args.resume_job_id
        print(f"[3/7] Resuming existing job={job_id} via aegis_get_confidential_audit_status ...")
        st_raw = mcp.call_tool(
            "execute_tool",
            {
                "tool": "flymy_aegis",
                "action": "aegis_get_confidential_audit_status",
                "arguments": {"job_id": job_id},
                "operation_key": f"aegis-resume-{uuid.uuid4().hex}",
            },
        )
        start_res = _unwrap_execute_tool(st_raw)
    else:
        print("[3/7] Calling MCP execute_tool -> aegis_start_confidential_audit ...")
        start_raw = mcp.call_tool(
            "execute_tool",
            {
                "tool": "flymy_aegis",
                "action": "aegis_start_confidential_audit",
                "arguments": {"budget_cap_usd": args.budget_cap},
                "operation_key": f"aegis-start-{uuid.uuid4().hex}",
            },
        )
        start_res = _unwrap_execute_tool(start_raw)
        job_id = str(start_res["job_id"])
    attestation = start_res.get("attestation_bundle") or {}
    if start_res.get("status") == "provisioning" or not attestation.get("enclave_keys"):
        print(f"      Enclave VM provisioning for job={job_id}; waiting for Intel TDX attestation ...")
        deadline = time.time() + 300.0
        while time.time() < deadline:
            time.sleep(5.0)
            st_raw = mcp.call_tool(
                "execute_tool",
                {
                    "tool": "flymy_aegis",
                    "action": "aegis_get_confidential_audit_status",
                    "arguments": {"job_id": job_id},
                    "operation_key": f"aegis-prov-{uuid.uuid4().hex}",
                },
            )
            st = _unwrap_execute_tool(st_raw)
            cur_status = st.get("status")
            if cur_status == "failed":
                print(f"ERROR: Enclave provisioning failed: {st.get('error')}", file=sys.stderr)
                return 2
            att = st.get("attestation_bundle") or {}
            if cur_status in ("awaiting_input", "awaiting_encrypted_input") and att.get("enclave_keys"):
                attestation = att
                break
        if not attestation.get("enclave_keys"):
            print("ERROR: Timed out waiting for Intel TDX enclave attestation.", file=sys.stderr)
            return 2

    print(f"[4/7] Locally verifying TEE hardware attestation for job={job_id} ...")
    ver = verify_attestation_bundle(
        attestation,
        expected_image_digest=expected_digest,
        expected_audience=args.expected_audience,
        allow_unpinned_digest=args.unsafe_skip_digest_pin,
        allow_dev=args.allow_dev,
    )
    claims = ver.get("claims") or {}
    print(
        f"      HARDWARE ATTESTATION VERIFIED: mode={ver['mode']} hardware={ver['hardware_attested']} "
        f"hwmodel={claims.get('hwmodel')} secboot={claims.get('secboot')} dbgstat={claims.get('dbgstat')} "
        f"digest={((claims.get('submods') or {}).get('container') or {}).get('image_digest')}"
    )

    client_priv, client_pub_b64u = generate_client_keypair()
    out_dir = Path(args.out_dir)
    sess_file = _persist_client_session(
        out_dir,
        session_id=job_id,
        client_priv=client_priv,
        client_pub_b64u=client_pub_b64u,
        attestation=attestation,
    )
    print(f"      Recovery session key saved (0600): {sess_file}")

    repos = json.loads(Path(args.repos_json).read_text())
    llm_config = json.loads(Path(args.llm_config_json).read_text()) if args.llm_config_json else {}
    payload = {
        "repos": repos,
        "client_x25519_pub_b64u": client_pub_b64u,
        "budget_cap_usd": args.budget_cap,
        "llm_config": llm_config,
        "confidentiality_tier": args.confidentiality_tier,
        "strict_ram_only": bool(args.strict_ram_only),
        "pr_base_ref": args.pr_base_ref or None,
    }
    print("[5/7] Locally HPKE-encrypting repo token & config to enclave pk_tee -> MCP submit_encrypted_audit_input ...")
    enc_input = encrypt_envelope(
        canonical_json_bytes(payload),
        attestation["enclave_keys"]["x25519_pub_b64u"],
        aad=AAD_CLIENT_INPUT,
    )
    mcp.call_tool(
        "execute_tool",
        {
            "tool": "flymy_aegis",
            "action": "aegis_submit_encrypted_audit_input",
            "arguments": {"job_id": job_id, "encrypted_envelope": enc_input},
            "operation_key": f"aegis-submit-{uuid.uuid4().hex}",
        },
    )

    print("[6/7] Polling MCP aegis_get_confidential_audit_status until enclave completes ...")
    last_stage = ""
    while True:
        st_raw = mcp.call_tool(
            "execute_tool",
            {
                "tool": "flymy_aegis",
                "action": "aegis_get_confidential_audit_status",
                "arguments": {"job_id": job_id},
                "operation_key": f"aegis-status-{uuid.uuid4().hex}",
            },
        )
        st = _unwrap_execute_tool(st_raw)
        st_name = str(st.get("stage") or "").strip()
        st_det = str(st.get("stage_detail") or "").strip()
        cur_stage = f"{st_name} ({st_det})" if (st_name and st_det) else st_name
        if cur_stage and cur_stage != last_stage:
            print(f"      stage -> {cur_stage}", flush=True)
            last_stage = cur_stage
        if st.get("status") == "completed":
            print(f"      Completed! settled_usd={st.get('settled_usd')}")
            break
        if st.get("status") == "failed":
            print(f"ERROR: Enclave audit failed: {st.get('error')}", file=sys.stderr)
            return 2
        time.sleep(5.0)

    print("[7/7] Downloading opaque .enc report via MCP -> verifying Ed25519 receipt & decrypting locally ...")
    report_bundle = _download_report_mcp_or_rest(
        mcp, job_id=job_id, api_key=token, mcp_url=args.mcp_url, op_prefix="aegis-download"
    )
    report, receipt = verify_and_decrypt_report(
        attestation=attestation,
        report_bundle=report_bundle,
        client_priv=client_priv,
    )

    written = _write_decrypted_outputs(
        out_dir,
        report=report,
        receipt=receipt,
        attestation=attestation,
        encrypted_report=report_bundle["encrypted_report"],
    )
    (out_dir / "mcp_discovery.json").write_text(
        json.dumps({"search_tools": search_resp, "get_tool_schemas": schemas_resp, "job_id": job_id}, indent=2),
        encoding="utf-8",
    )

    print("SUCCESS - Full E2E MCP Confidential Audit Verified & Decrypted Locally:")
    print(f"      Job ID                  : {job_id}")
    print(f"      Hardware attested       : {ver['hardware_attested']} ({ver['mode']})")
    _print_receipt_summary(report, receipt, out_dir, written)
    return 0


def _load_json_path_or_url(path_or_url: str) -> dict[str, Any]:
    s = str(path_or_url or "").strip()
    if s.startswith("https://") or s.startswith("http://"):
        return _http_json(s)
    return json.loads(Path(s).read_text(encoding="utf-8"))


def cmd_verify_bundle(args: argparse.Namespace) -> int:
    """Independently verify an archived or downloaded Aegis proof bundle (attestation + receipt + .enc report)."""
    base_url = str(args.base_url or "").strip().rstrip("/")
    att_src = args.attestation or (f"{base_url}/attestation.json" if base_url else "")
    rcpt_src = args.receipt or (f"{base_url}/transparency_receipt.json" if base_url else "")
    enc_src = args.encrypted_report or (f"{base_url}/report.enc.json" if base_url else "")
    key_src = args.demo_key_json or (f"{base_url}/demo_key.json" if base_url and not args.client_privkey_b64u else "")

    if not att_src or not rcpt_src or not enc_src:
        raise ValueError("Pass --base-url OR all three of --attestation, --receipt, and --encrypted-report.")

    print("[1/4] Loading proof artifacts ...")
    attestation = _load_json_path_or_url(att_src)
    receipt = _load_json_path_or_url(rcpt_src)
    enc_report = _load_json_path_or_url(enc_src)

    expected_digest = _resolve_expected_digest(args.expected_image_digest, args.release_manifest)
    print("[2/4] Verifying Google Confidential Space Intel TDX RS256 JWT & key binding ...")
    ver = verify_attestation_bundle(
        attestation,
        expected_image_digest=expected_digest,
        expected_audience=args.expected_audience,
        allow_unpinned_digest=bool(args.unsafe_skip_digest_pin),
        allow_dev=bool(args.allow_dev),
        allow_expired_archived_jwt=bool(args.allow_expired_archived_jwt),
    )
    claims = ver.get("claims") or {}
    if ver.get("hardware_attested"):
        exp_note = " (archived proof: OIDC JWT exp elapsed; RS256 signature verified live against Google JWKS)" if claims.get("_archived_jwt_expired") else ""
        print(
            f"      TDX HARDWARE ATTESTATION VERIFIED: hwmodel={claims.get('hwmodel')} "
            f"secboot={claims.get('secboot')} dbgstat={claims.get('dbgstat')} "
            f"digest={((claims.get('submods') or {}).get('container') or {}).get('image_digest')}{exp_note}"
        )
    else:
        print(f"      Attestation OK: mode={ver.get('mode')} hardware_attested=False")

    priv_b64u = str(args.client_privkey_b64u or "").strip()
    if not priv_b64u and key_src:
        kd = _load_json_path_or_url(key_src)
        priv_b64u = str(kd.get("client_x25519_priv_b64u") or kd.get("sk_demo") or "").strip()

    print("[3/4] Verifying Ed25519 Signed Transparency Receipt (RFC 8785 JCS) & .enc SHA-256 ...")
    keys = attestation["enclave_keys"]
    if not verify_receipt_signature(receipt, keys["ed25519_pub_b64u"]):
        raise ValueError("Transparency Receipt Ed25519 signature INVALID!")
    if receipt.get("enclave_binding_nonce_sha256") != keys["binding_nonce_sha256"]:
        raise ValueError("Transparency Receipt binding nonce mismatch!")
    actual_sha = hashlib.sha256(canonical_json_bytes(enc_report)).hexdigest()
    if actual_sha != receipt.get("encrypted_report_sha256"):
        raise ValueError("Encrypted report SHA-256 mismatch!")
    print(f"      Ed25519 signature VALID | encrypted_report_sha256={actual_sha[:24]}...")

    if not priv_b64u:
        print("[4/4] VERIFIED (ciphertext-only check; pass --client-privkey-b64u or --demo-key-json to decrypt).")
        return 0

    print("[4/4] Decrypting HPKE .enc report locally with X25519 + HKDF-SHA256 + AES-256-GCM ...")
    client_priv, _ = load_client_privkey(priv_b64u)
    report, verified_rcpt = verify_and_decrypt_report(
        attestation=attestation,
        report_bundle={"signed_receipt": receipt, "encrypted_report": enc_report},
        client_priv=client_priv,
    )
    if args.out_dir:
        out_dir = Path(args.out_dir)
        written = _write_decrypted_outputs(
            out_dir,
            report=report,
            receipt=verified_rcpt,
            attestation=attestation,
            encrypted_report=enc_report,
        )
        _print_receipt_summary(report, verified_rcpt, out_dir, written)
    else:
        _print_receipt_summary(report, verified_rcpt, Path("(stdout-only)"), [])
    return 0


def _add_common_policy_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--expected-image-digest", default="", help="Pinned open-source container sha256:... digest (REQUIRED on hardware runs)")
    p.add_argument("--release-manifest", default="", help="Path to signed release manifest JSON containing image_digest")
    p.add_argument("--expected-audience", default=PINNED_DEFAULT_AUDIENCE, help="Pinned attestation JWT audience")
    p.add_argument("--unsafe-skip-digest-pin", action="store_true", help="Explicitly skip image digest pinning (NOT for production)")
    p.add_argument(
        "--confidentiality-tier",
        choices=("strict_zdr", "hybrid_oss"),
        default="strict_zdr",
        help="strict_zdr (Level 1 ZDR closed labs only, default) or hybrid_oss (Level 1.5 opt-in with GLM-5.3/Kimi-K3.1/DeepSeek-V4.1)",
    )
    p.add_argument("--strict-ram-only", action="store_true", help="Fail closed unless >= 2 GiB real tmpfs RAM workspace is mounted")
    p.add_argument("--pr-base-ref", default="", help="Optional base commit/ref for fast incremental PR-diff security audit mode")


def main() -> int:
    ap = argparse.ArgumentParser(description=f"FlyMy.AI Independent Confidential Audit Verifier CLI (v{ENGINE_VERSION})")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="Verify attestation, submit encrypted audit, verify & decrypt report")
    p_run.add_argument("--enclave-url", required=True, help="Enclave or FlyMy proxy URL")
    p_run.add_argument("--repos-json", required=True, help="JSON file listing [{name, git_url/local_path, ref, read_only_token}]")
    p_run.add_argument("--llm-config-json", default="", help="Optional BYO Bedrock/Vertex/ZDR provider JSON")
    p_run.add_argument("--budget-cap", type=float, default=80.0)
    p_run.add_argument("--out-dir", required=True, help="Local directory for decrypted report & proof artifacts")
    p_run.add_argument("--allow-dev", action="store_true", help="Allow local_dev_unattested mode for local testing ONLY")
    _add_common_policy_args(p_run)
    p_run.set_defaults(func=cmd_run)

    p_mcp = sub.add_parser("run-mcp", help="Run E2E confidential audit directly through FlyMy.AI Streamable HTTP MCP")
    p_mcp.add_argument("--mcp-url", default="https://mcp-agents.flymy.ai/mcp", help="FlyMy.AI Agents MCP URL")
    p_mcp.add_argument("--api-key", default="", help="FlyMy API key / Bearer token (or env FLYMY_API_KEY)")
    p_mcp.add_argument("--repos-json", required=True, help="JSON file listing [{name, git_url, ref, read_only_token}]")
    p_mcp.add_argument("--llm-config-json", default="", help="Optional BYO ZDR provider JSON (encrypted to enclave pk_tee)")
    p_mcp.add_argument("--budget-cap", type=float, default=15.0)
    p_mcp.add_argument("--out-dir", required=True, help="Local directory for decrypted report & proof artifacts")
    p_mcp.add_argument("--allow-dev", action="store_true", help="Allow local_dev_unattested mode for local testing ONLY")
    p_mcp.add_argument("--resume-job-id", default="", help="Resume an existing awaiting_input job UUID")
    _add_common_policy_args(p_mcp)
    p_mcp.set_defaults(func=cmd_run_mcp)

    p_rec = sub.add_parser("recover-mcp", help="Recover & decrypt a completed MCP job using saved 0600 session key")
    p_rec.add_argument("--mcp-url", default="https://mcp-agents.flymy.ai/mcp", help="FlyMy.AI Agents MCP URL")
    p_rec.add_argument("--api-key", default="", help="FlyMy API key / Bearer token (or env FLYMY_API_KEY)")
    p_rec.add_argument("--session-file", required=True, help="Path to .aegis-session-<job_id>.json created before submission")
    p_rec.add_argument("--job-id", default="", help="Override job UUID if different from session file")
    p_rec.add_argument("--out-dir", required=True, help="Local directory for decrypted report & proof artifacts")
    p_rec.set_defaults(func=cmd_recover_mcp)

    p_vb = sub.add_parser("verify-bundle", help="Independently verify & decrypt a downloaded or archived Aegis proof bundle")
    p_vb.add_argument("--base-url", default="", help="Base URL hosting attestation.json, transparency_receipt.json, report.enc.json, demo_key.json")
    p_vb.add_argument("--attestation", default="", help="Local path or HTTPS URL to attestation.json")
    p_vb.add_argument("--receipt", default="", help="Local path or HTTPS URL to transparency_receipt.json")
    p_vb.add_argument("--encrypted-report", default="", help="Local path or HTTPS URL to report.enc.json")
    p_vb.add_argument("--demo-key-json", default="", help="Optional local path or HTTPS URL to demo_key.json containing client_x25519_priv_b64u")
    p_vb.add_argument("--client-privkey-b64u", default="", help="Optional base64url X25519 private key to decrypt report locally")
    p_vb.add_argument("--out-dir", default="", help="Optional directory to save decrypted AUDIT_REPORT.md, findings.json, report.sarif, sbom.cdx.json")
    p_vb.add_argument("--allow-expired-archived-jwt", action="store_true", help="Allow expired OIDC JWT exp when verifying an archived historical proof against live Google JWKS")
    p_vb.add_argument("--allow-dev", action="store_true", help="Allow local_dev_unattested mode for local testing ONLY")
    _add_common_policy_args(p_vb)
    p_vb.set_defaults(func=cmd_verify_bundle)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
