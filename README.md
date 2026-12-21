# FlyMy Aegis Enclave (`v3.0.1`)

Open-source, hardware-verifiable container image and independent client verifier for **FlyMy Aegis** - a **FlyMy-Blind** confidential multi-repository security audit enclave running on Google Confidential Space (Intel TDX / AMD SEV-SNP).

## Honest Trust Boundary (Level 1 Confidential)

- **FlyMy.AI servers & engineers (FlyMy-Blind):** 0 bytes of plaintext source code, read-only git tokens, or decrypted vulnerability reports touch FlyMy.AI backend servers, databases, or logs. Inputs are HPKE-encrypted (`X25519 + HKDF-SHA256 + AES-256-GCM`) directly to the enclave's RAM-only `pk_tee`, and reports are sealed strictly to the caller's `pk_client`.
- **Cloud host OS & hypervisor (Hardware TEE):** Runs on hardened Google Confidential Space (`secboot=true`, `dbgstat=disabled-since-boot`, SSH and log redirection disabled) with Intel TDX memory encryption.
- **Frontier LLM inference (Strict ZDR or BYO VPC):** Only secret-masked code snippets (`<REDACTED_SECRET_N>` replaced in RAM before any LLM call, plus an outbound redaction chokepoint) leave the enclave - strictly to contractual Zero Data Retention closed endpoints (OpenAI, Anthropic, GCP Vertex AI) or your own AWS Bedrock / GCP Vertex VPC. Every observed outbound host is signed into `transparency_receipt.json`.

## Independently Verify the Container Image (Cosign + SLSA)

Every release image is built in GitHub Actions directly from this repository, signed with keyless Sigstore Cosign, and attested with GitHub SLSA Build Provenance:

```bash
cosign verify \
  --certificate-identity-regexp="https://github.com/FlyMyAI/aegis-enclave/.github/workflows/build-and-sign.yml@.*" \
  --certificate-oidc-issuer="https://token.actions.githubusercontent.com" \
  ghcr.io/flymyai/aegis-enclave@sha256:<IMAGE_DIGEST>
```

The exact `sha256:<IMAGE_DIGEST>` verified above matches `submods.container.image_digest` inside the Google Confidential Computing RS256 hardware JWT returned by every Aegis session.

## Independently Verify & Decrypt an Audit Bundle

Verify our live archived canary proof (or your own downloaded audit bundle) directly against Google Confidential Computing's JWKS and Ed25519 RFC 8785 receipt signature:

```bash
pip install cryptography==44.0.2
python3 verify-cli/flymy_verify.py verify-bundle \
  --base-url https://flymy.ai/mcp/aegis/demo \
  --expected-image-digest sha256:<IMAGE_DIGEST> \
  --allow-expired-archived-jwt
```

## Run an End-to-End Confidential Audit Over FlyMy.AI MCP

```bash
export FLYMY_API_KEY="fly-..."
python3 verify-cli/flymy_verify.py run-mcp \
  --mcp-url https://mcp-agents.flymy.ai/mcp \
  --expected-image-digest sha256:<IMAGE_DIGEST> \
  --repos-json ./repos.json \
  --budget-cap 15 \
  --out-dir ./audit-out
```

Outputs decrypted strictly on your machine: `AUDIT_REPORT.md`, `findings.json`, `report.sarif` (SARIF 2.1.0), `sbom.cdx.json` (compact CycloneDX 1.6 SBOM), `attestation.json`, `transparency_receipt.json`, and `report.enc.json`.

## Architecture Overview

- `Dockerfile`: Reproducible `linux/amd64` enclave image pinning 14 commercial-clean deterministic security engines (SHA-256 verified) + Tree-sitter AST grammars (8 languages) + offline Trivy vulnerability & misconfig databases.
- `enclave/crypto_envelope.py`: HPKE (`X25519 + HKDF-SHA256 + AES-256-GCM`), bounded gzip decompression, and RFC 8785 (JCS) Ed25519 receipt signing.
- `enclave/attestation.py`: Google Confidential Space Intel TDX / AMD SEV-SNP OIDC JWT attestation binding ephemeral RAM `pk_tee` and `sign_pub` into hardware `eat_nonce`.
- `enclave/intake_prepare.py`: Hardened shallow clone, suppression stripping, prompt-injection & Trojan Source Unicode hygiene, 14 deterministic engines, pre-LLM secret masking, and compact CycloneDX 1.6 SBOM generation.
- `enclave/code_intel.py`: In-RAM Tree-sitter AST, symbol index, cross-file call graph, and PR-diff 2-hop blast radius expansion.
- `enclave/mcp_security_analyzer.py`: Static MCP tool-poisoning, `readOnlyHint` annotation spoofing, unauthenticated HTTP bind, and unsafe `stdio` spawn detector.
- `enclave/alloy_orchestrator.py`: ARTEMIS Dynamic Supervisor + native tool-calling 3-lab Alloy + Variant Sweep 2.0 + Blind Cross-Family Validator + semantic deduplication + strict `CRITICAL` severity calibration + Threat-Graph chain analyst.
- `verify-cli/flymy_verify.py` & `verify-cli/webcrypto.ts`: Zero-dependency Python and browser WebCrypto clients.

## Local Test Suite

```bash
python3 tests/test_end_to_end_canary.py
```

## License

Apache License 2.0 - see [LICENSE](./LICENSE).
