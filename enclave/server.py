"""Confidential Audit Enclave HTTP Server (v3.0 - truthful storage, verified wipe, zero plaintext output).

Endpoints (proxied opaquely by FlyMy.AI backend):
- GET  /healthz                  -> {"ok": true, "engine_version": "3.0.0"}
- GET  /attestation[?nonce=...]  -> Hardware TEE attestation JWT + ephemeral pk_tee & sign_pub
- POST /input                    -> Accepts ONE flymy.tee-envelope.v1 ciphertext, decrypts in RAM,
                                    runs Stage 1 + 3-Tier Alloy, encrypts report to pk_client,
                                    wipes workspace FIRST, then signs Transparency Receipt
- GET  /status                   -> Minimal run state + signed Transparency Receipt (zero findings)
- GET  /report                   -> Opaque flymy.tee-envelope.v1 encrypted report + signed receipt
- POST /destroy                  -> Immediately wipes workspace & destroys RAM keyring
"""

from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import shutil
import socketserver
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from . import ENGINE_VERSION
from .alloy_orchestrator import run_alloy_audit
from .attestation import build_attestation_bundle
from .crypto_envelope import EnclaveKeyring, b64u_decode, canonical_json_bytes
from .intake_prepare import EgressTracker, run_stage1_intake


def _is_tmpfs_mount(path: str) -> bool:
    try:
        mounts = Path("/proc/mounts").read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return False
    best_mp = ""
    best_fs = ""
    real = os.path.realpath(path)
    for line in mounts:
        parts = line.split()
        if len(parts) >= 3:
            mp, fs = parts[1], parts[2]
            if real == mp or real.startswith(mp.rstrip("/") + "/"):
                if len(mp) > len(best_mp):
                    best_mp = mp
                    best_fs = fs
    return best_fs in ("tmpfs", "ramfs")


def _read_proc_io_write_bytes() -> int | None:
    """Read Linux process storage write_bytes from /proc/self/io when available."""
    try:
        for line in Path("/proc/self/io").read_text(encoding="utf-8").splitlines():
            if line.startswith("write_bytes:"):
                return int(line.split(":", 1)[1].strip())
    except Exception:
        return None
    return None


def _pick_ram_workspace_base(*, strict_ram_only: bool = False) -> tuple[Path, str]:
    """Prefer real RAM tmpfs with >= 2 GiB free; fail closed if strict_ram_only is requested."""
    min_free = 2 * 1024 * 1024 * 1024
    for candidate in (os.environ.get("FLYMY_ENCLAVE_TMPFS_DIR"), "/dev/shm", "/work"):
        if not candidate or not os.path.isdir(candidate) or not os.access(candidate, os.W_OK):
            continue
        try:
            free = shutil.disk_usage(candidate).free
        except OSError:
            free = 0
        if _is_tmpfs_mount(candidate) and free >= min_free:
            return Path(candidate), "tmpfs_ram_only"

    if strict_ram_only:
        raise RuntimeError(
            "strict_ram_only=True was requested, but no writable tmpfs/ramfs mount with >= 2 GiB free is available."
        )

    for candidate in (os.environ.get("FLYMY_ENCLAVE_TMPFS_DIR"), "/work", tempfile.gettempdir()):
        if candidate and os.path.isdir(candidate) and os.access(candidate, os.W_OK):
            mode = (
                "confidential_space_encrypted_ephemeral"
                if os.path.exists("/run/container_launcher/teeserver.sock")
                else "ephemeral_dev_tmp"
            )
            return Path(candidate), mode
    return Path(tempfile.gettempdir()), "ephemeral_dev_tmp"


def _fetch_gcp_metadata_token_and_project(egress: EgressTracker | None = None) -> tuple[str, str]:
    """Fetch GCP project ID and Workload Identity OAuth token inside Confidential Space."""
    hdrs = {"Metadata-Flavor": "Google"}
    req_proj = urllib.request.Request(
        "http://metadata.google.internal/computeMetadata/v1/project/project-id", headers=hdrs
    )
    with urllib.request.urlopen(req_proj, timeout=3) as r:
        raw_p = r.read()
        project_id = raw_p.decode("utf-8").strip()
        if egress is not None:
            egress.record("metadata.google.internal", bytes_sent=0, bytes_received=len(raw_p))
    req_tok = urllib.request.Request(
        "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
        headers=hdrs,
    )
    with urllib.request.urlopen(req_tok, timeout=3) as r:
        raw_t = r.read()
        access_token = str(json.loads(raw_t.decode("utf-8")).get("access_token") or "").strip()
        if egress is not None:
            egress.record("metadata.google.internal", bytes_sent=0, bytes_received=len(raw_t))
    return project_id, access_token


def _fetch_gcp_secret_manager_key(
    project_id: str,
    secret_name: str,
    access_token: str,
    egress: EgressTracker | None = None,
) -> str:
    url = f"https://secretmanager.googleapis.com/v1/projects/{project_id}/secrets/{secret_name}/versions/latest:access"
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {access_token}"})
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            raw = resp.read()
            if egress is not None:
                egress.record("secretmanager.googleapis.com", bytes_sent=len(url), bytes_received=len(raw))
            data = json.loads(raw.decode("utf-8"))
            b64 = ((data.get("payload") or {}).get("data")) or ""
            return base64.b64decode(b64).decode("utf-8").strip() if b64 else ""
    except Exception:
        return ""


def _resolve_gcp_metadata_instant_keys(
    missing_families: list[str],
    *,
    confidentiality_tier: str,
    egress: EgressTracker | None = None,
) -> dict[str, dict[str, Any]]:
    """Fetch Instant-mode credentials directly into TEE RAM via GCE Workload Identity.

    For Google under Level 1 strict ZDR, prefers enterprise GCP Vertex AI ZDR
    (`https://aiplatform.googleapis.com/v1/projects/{project}/locations/global/publishers/google/models`)
    via Workload Identity OAuth token (no public AI Studio key needed).
    """
    if not missing_families:
        return {}
    secret_map = {
        "anthropic": "aegis-instant-anthropic-key",
        "openai": "aegis-instant-openai-key",
    }
    if confidentiality_tier == "hybrid_oss":
        secret_map["openrouter"] = "aegis-instant-openrouter-key"
    try:
        project_id, access_token = _fetch_gcp_metadata_token_and_project(egress)
        if not project_id or not access_token:
            return {}
    except Exception:
        return {}

    found: dict[str, dict[str, Any]] = {}
    if "google" in missing_families:
        # Prefer enterprise GCP Vertex AI ZDR via Workload Identity OAuth token!
        found["google"] = {
            "endpoint_url": (
                f"https://aiplatform.googleapis.com/v1/projects/{project_id}"
                "/locations/global/publishers/google/models"
            ),
            "bearer_token": access_token,
            "use_gce_metadata_oauth": True,
            "gcp_project": project_id,
            "vertex_location": "global",
            "zdr_route": "gcp_vertex_ai_zdr",
        }
    for fam in missing_families:
        sname = secret_map.get(fam)
        if not sname:
            continue
        val = _fetch_gcp_secret_manager_key(project_id, sname, access_token, egress=egress)
        if val:
            found[fam] = {"api_key": val}
    return found


def _resolve_instant_llm_config(
    client_llm_config: dict[str, Any],
    *,
    confidentiality_tier: str = "strict_zdr",
    egress: EgressTracker | None = None,
) -> dict[str, Any]:
    """Merge BYO client-encrypted LLM credentials with Instant-mode enclave env or GCP Secret Manager keys."""
    providers = dict((client_llm_config or {}).get("providers") or {})
    env_map: list[tuple[str, str]] = [
        ("anthropic", "ANTHROPIC_API_KEY"),
        ("openai", "OPENAI_API_KEY"),
    ]
    if confidentiality_tier == "hybrid_oss":
        env_map.append(("openrouter", "OPENROUTER_API_KEY"))

    missing: list[str] = []
    for fam, env_var in env_map:
        if fam not in providers:
            val = os.environ.get(env_var, "").strip()
            if val:
                providers[fam] = {"api_key": val}
            else:
                missing.append(fam)

    if "google" not in providers:
        vtx_project = os.environ.get("VERTEX_GCP_PROJECT", "").strip()
        vtx_token = os.environ.get("VERTEX_BEARER_TOKEN", "").strip()
        if vtx_project and vtx_token:
            providers["google"] = {
                "endpoint_url": (
                    f"https://aiplatform.googleapis.com/v1/projects/{vtx_project}"
                    "/locations/global/publishers/google/models"
                ),
                "bearer_token": vtx_token,
                "gcp_project": vtx_project,
                "vertex_location": "global",
                "zdr_route": "gcp_vertex_ai_zdr",
            }
        elif os.path.exists("/run/container_launcher/teeserver.sock"):
            missing.append("google")
        elif confidentiality_tier == "hybrid_oss" or os.environ.get("FLYMY_ALLOW_AI_STUDIO_FALLBACK") == "1":
            gval = os.environ.get("GEMINI_API_KEY", "").strip()
            if gval:
                providers["google"] = {"api_key": gval, "zdr_route": "google_ai_studio_non_zdr"}

    if missing and os.path.exists("/run/container_launcher/teeserver.sock"):
        for fam, cfg in _resolve_gcp_metadata_instant_keys(
            missing, confidentiality_tier=confidentiality_tier, egress=egress
        ).items():
            providers[fam] = cfg

    # Pass through explicit opt-in flags cleanly
    zdr_attested_models = list((client_llm_config or {}).get("zdr_attested_models") or [])
    return {
        "providers": providers,
        "confidentiality_tier": confidentiality_tier,
        "zdr_attested_models": zdr_attested_models,
    }


def _wipe_workspace_verified(ws: Path) -> bool:
    """Delete ephemeral workspace and verify complete removal before signing receipt."""
    try:
        if ws.exists():
            shutil.rmtree(ws, ignore_errors=False)
        return not ws.exists()
    except Exception:
        shutil.rmtree(ws, ignore_errors=True)
        return not ws.exists()


class EnclaveState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.keyring = EnclaveKeyring.generate()
        self.attestation = build_attestation_bundle(self.keyring)
        self.status = "awaiting_encrypted_input"
        self.stage = "idle"
        self.stage_detail = ""
        self.error: str | None = None
        self.started_at: float | None = None
        self.finished_at: float | None = None
        self.workspace_dir: Path | None = None
        self.encrypted_report: dict[str, str] | None = None
        self.signed_receipt: dict[str, Any] | None = None
        self.destroyed = False

    def accept_encrypted_input(self, envelope: dict[str, Any]) -> None:
        with self.lock:
            if self.destroyed:
                raise RuntimeError("Enclave has been destroyed.")
            if self.status != "awaiting_encrypted_input":
                raise RuntimeError(f"Enclave already accepted input (status={self.status}).")
            payload = self.keyring.decrypt_input(envelope)
            if not payload.get("repos") or not payload.get("client_x25519_pub_b64u"):
                raise ValueError("Decrypted payload must include 'repos' and 'client_x25519_pub_b64u'.")
            self.status = "running"
            self.started_at = time.time()

        t = threading.Thread(target=self._run_audit_job, args=(payload,), daemon=True)
        t.start()

    def _set_stage(self, stage: str, detail: str = "") -> None:
        with self.lock:
            self.stage = stage
            self.stage_detail = detail[:120]

    def _run_audit_job(self, payload: dict[str, Any]) -> None:
        egress = EgressTracker()
        strict_ram_only = bool(payload.get("strict_ram_only", False))
        raw_tier = str(payload.get("confidentiality_tier") or "strict_zdr").strip().lower()
        confidentiality_tier = "hybrid_oss" if raw_tier in ("hybrid_oss", "level1_5_hybrid_oss") else "strict_zdr"
        pr_base_ref = str(payload.get("pr_base_ref") or "").strip() or None
        include_spdx = bool(payload.get("include_spdx", False))

        io_write_start = _read_proc_io_write_bytes()
        ws: Path | None = None
        llm_config: dict[str, Any] = {}

        try:
            base, storage_mode = _pick_ram_workspace_base(strict_ram_only=strict_ram_only)
            ws = Path(tempfile.mkdtemp(prefix="flymy_tee_", dir=str(base)))
            with self.lock:
                self.workspace_dir = ws

            allow_local = os.environ.get("FLYMY_ENCLAVE_ALLOW_DEV_MODE") == "1"
            budget_cap = float(payload.get("budget_cap_usd") or 80.0)
            client_pub = str(payload["client_x25519_pub_b64u"])
            llm_config = _resolve_instant_llm_config(
                payload.get("llm_config") or {},
                confidentiality_tier=confidentiality_tier,
                egress=egress,
            )

            self._set_stage("cloning_and_scanning", f"{len(payload.get('repos') or [])} repo(s)")
            intake = run_stage1_intake(
                repos=payload["repos"],
                workspace_root=ws,
                egress=egress,
                budget_cap_usd=budget_cap,
                allow_local_path=allow_local,
                pr_base_ref=pr_base_ref,
                include_spdx=include_spdx,
            )
            # Drop repo tokens from payload dict immediately
            for r in payload.get("repos") or []:
                r.pop("read_only_token", None)

            report = run_alloy_audit(
                intake=intake,
                llm_config=llm_config,
                egress=egress,
                budget_cap_usd=budget_cap,
                confidentiality_tier=confidentiality_tier,
                on_stage=self._set_stage,
            )

            self._set_stage("encrypting_report", "sealing report to pk_client")
            # Encrypt full report strictly to client's public key before wiping workspace
            enc_report = self.keyring.encrypt_report(report, client_pub)
            enc_sha256 = hashlib.sha256(canonical_json_bytes(enc_report)).hexdigest()

            # Capture only non-sensitive receipt fields before dropping plaintext report & wiping workspace
            repos_audited = [
                {"name": r["name"], "pinned_commit": r["pinned_commit"]}
                for r in intake.get("repos") or []
            ]
            secrets_masked = int(intake.get("secrets_masked_pre_llm") or 0)
            redaction_metrics = dict(report.get("redaction_metrics") or {})
            redaction_metrics.setdefault("pattern_replacements_applied", secrets_masked)
            audit_mode = str(report.get("audit_mode") or "")
            llm_usage = dict(report.get("llm_usage") or {})
            tool_versions = dict(intake.get("tool_versions") or {})
            vuln_db_freshness = dict(intake.get("vuln_db_freshness") or {})
            sbom_truncated = bool(intake.get("sbom_truncated", False))
            degraded_components = list(report.get("degraded_components") or [])

            # Drop plaintext report & LLM keys and WIPE workspace BEFORE signing Transparency Receipt!
            del report
            llm_config.clear()
            self._set_stage("wiping_workspace", "verifying ephemeral workspace removal")
            cleanup_completed = _wipe_workspace_verified(ws)

            io_write_end = _read_proc_io_write_bytes()
            io_write_delta = (
                max(0, io_write_end - io_write_start)
                if (io_write_start is not None and io_write_end is not None)
                else None
            )

            finished = time.time()
            is_ram_only = storage_mode == "tmpfs_ram_only"
            receipt_body: dict[str, Any] = {
                "schema": "flymy.transparency-receipt.v1",
                "engine_version": ENGINE_VERSION,
                "attestation_mode": self.attestation["mode"],
                "hardware_attested": self.attestation["hardware_attested"],
                "image_digest": self.attestation["image_digest"],
                "enclave_binding_nonce_sha256": self.keyring.binding_nonce,
                "repos_audited": repos_audited,
                "storage_mode": storage_mode,
                "strict_ram_only_enforced": is_ram_only,
                "persistent_disk_bytes_written": 0 if is_ram_only else None,
                "ephemeral_process_io_write_bytes": io_write_delta,
                "secrets_masked_pre_llm": secrets_masked,
                "redaction_metrics": redaction_metrics,
                "confidentiality_tier": (
                    "level1_strict_zdr" if confidentiality_tier == "strict_zdr" else "level1_5_hybrid_oss"
                ),
                "closed_models_only_enforced": confidentiality_tier == "strict_zdr",
                "audit_mode": audit_mode,
                "degraded_components": degraded_components,
                "tool_versions": tool_versions,
                "vuln_db_freshness": vuln_db_freshness,
                "sbom_truncated": sbom_truncated,
                "egress_accounting_scope": "application_http_requests",
                "egress_summary": egress.domains,
                "llm_usage": llm_usage,
                "encrypted_report_sha256": enc_sha256,
                "report_sealed": True,
                "workspace_cleanup_completed": cleanup_completed,
                "workspace_wiped": cleanup_completed,
                "started_at": int(self.started_at or finished),
                "finished_at": int(finished),
            }
            signed = self.keyring.sign_transparency_receipt(receipt_body)

            with self.lock:
                self.encrypted_report = enc_report
                self.signed_receipt = signed
                self.finished_at = finished
                self.stage = "completed"
                self.stage_detail = "done"
                self.status = "completed"
        except Exception as exc:
            with self.lock:
                self.error = f"{type(exc).__name__}: {exc}"
                self.finished_at = time.time()
                self.stage = "failed"
                self.stage_detail = type(exc).__name__
                self.status = "failed"
        finally:
            if ws is not None and ws.exists():
                shutil.rmtree(ws, ignore_errors=True)
            llm_config.clear()

    def get_attestation(self, customer_nonce: str | None = None) -> dict[str, Any]:
        """Return attestation bundle, refreshing Confidential Space OIDC JWT if <5 min left or nonce requested."""
        with self.lock:
            if customer_nonce:
                return build_attestation_bundle(self.keyring, customer_nonce=customer_nonce)
            jwt_tok = self.attestation.get("attestation_jwt")
            if isinstance(jwt_tok, str) and jwt_tok.count(".") == 2:
                try:
                    claims = json.loads(b64u_decode(jwt_tok.split(".")[1]).decode("utf-8"))
                    if int(claims.get("exp") or 0) - int(time.time()) < 300:
                        self.attestation = build_attestation_bundle(self.keyring)
                except Exception:
                    pass
            return self.attestation

    def destroy(self) -> None:
        with self.lock:
            self.destroyed = True
            self.status = "destroyed"
            self.encrypted_report = None
            if self.workspace_dir and self.workspace_dir.exists():
                shutil.rmtree(self.workspace_dir, ignore_errors=True)
            self.keyring.destroy()


def make_handler(state: EnclaveState):
    class EnclaveHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            # Minimal non-sensitive request logging only
            pass

        def _send_json(self, status: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            if path == "/healthz":
                return self._send_json(200, {"ok": True, "engine_version": ENGINE_VERSION})
            if path == "/attestation":
                qs = urllib.parse.parse_qs(parsed.query)
                cust_nonce = (qs.get("nonce") or [None])[0]
                return self._send_json(200, state.get_attestation(customer_nonce=cust_nonce))
            if path == "/status":
                with state.lock:
                    return self._send_json(
                        200,
                        {
                            "status": state.status,
                            "engine_version": ENGINE_VERSION,
                            "stage": state.stage,
                            "stage_detail": state.stage_detail,
                            "error": state.error,
                            "started_at": state.started_at,
                            "finished_at": state.finished_at,
                            "signed_receipt": state.signed_receipt,
                        },
                    )
            if path == "/report":
                with state.lock:
                    if state.status != "completed" or state.encrypted_report is None:
                        return self._send_json(409, {"error": f"Report not ready (status={state.status})"})
                    return self._send_json(
                        200,
                        {
                            "encrypted_report": state.encrypted_report,
                            "signed_receipt": state.signed_receipt,
                        },
                    )
            return self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            if length > 2_000_000:
                return self._send_json(413, {"error": "payload_too_large"})
            raw = self.rfile.read(length) if length > 0 else b"{}"

            if self.path == "/input":
                try:
                    envelope = json.loads(raw.decode("utf-8"))
                    state.accept_encrypted_input(envelope)
                    return self._send_json(202, {"status": "running"})
                except Exception as exc:
                    return self._send_json(400, {"error": str(exc)})
            if self.path == "/destroy":
                state.destroy()
                return self._send_json(200, {"status": "destroyed"})
            return self._send_json(404, {"error": "not_found"})

    return EnclaveHandler


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def serve(host: str = "127.0.0.1", port: int = 8443) -> None:
    state = EnclaveState()
    srv = _ThreadingHTTPServer((host, port), make_handler(state))
    print(
        f"[flymy-audit-enclave v{ENGINE_VERSION}] listening on http://{host}:{port} "
        f"mode={state.attestation['mode']} binding_nonce={state.keyring.binding_nonce[:16]}...",
        flush=True,
    )
    srv.serve_forever()


if __name__ == "__main__":
    serve(
        host=os.environ.get("FLYMY_ENCLAVE_HOST", "127.0.0.1"),
        port=int(os.environ.get("FLYMY_ENCLAVE_PORT", "8443")),
    )
