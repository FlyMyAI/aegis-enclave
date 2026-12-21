# FlyMy.AI Confidential Audit Enclave v3.0.1 (Lean Open-Source Reproducible Image ~1.1 GB)
# Multi-arch (linux/amd64 + linux/arm64), 100% SHA-256 verified commercial-clean scanners:
# Opengrep LGPL-2.1 intra-file taint, Tree-sitter MIT AST/call-graph, Syft Apache-2.0 SBOM,
# Trivy offline CVE+SBOM+IaC DB (~150 MB), Gitleaks, TruffleHog, Zizmor, Actionlint,
# Hadolint, Gosec, Bearer, Bandit, Checkov, Retire.js, + FlyMy Static MCP Security Analyzer.
FROM python:3.12-slim-bookworm

ARG TARGETARCH=amd64
ARG OPENGREP_VERSION=2.2.0
ARG TRIVY_VERSION=0.77.0
ARG SYFT_VERSION=1.58.0
ARG GITLEAKS_VERSION=8.30.0
ARG TRUFFLEHOG_VERSION=3.93.7
ARG ZIZMOR_VERSION=1.22.0
ARG ACTIONLINT_VERSION=1.7.12
ARG HADOLINT_VERSION=2.16.1
ARG GOSEC_VERSION=2.30.0
ARG BEARER_VERSION=2.1.3

# Google Confidential Space launch-policy labels:
# Prevent operators from overriding CMD, redirecting stdout/stderr logs, or injecting debug env vars.
LABEL tee.launch_policy.allow_cmd_override="false"
LABEL tee.launch_policy.allow_env_override="FLYMY_ENCLAVE_IMAGE_DIGEST,FLYMY_ENCLAVE_PORT"
LABEL tee.launch_policy.log_redirect="never"
LABEL org.opencontainers.image.title="flymy-aegis-enclave"

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SEMGREP_SEND_METRICS=off \
    FLYMY_OFFLINE_SCANNERS=1 \
    FLYMY_ENCLAVE_TMPFS_DIR=/work \
    FLYMY_ENCLAVE_HOST=0.0.0.0 \
    FLYMY_ENCLAVE_PORT=8443

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    git \
    jq \
    nodejs \
    npm \
    ripgrep \
    unzip \
    && rm -rf /var/lib/apt/lists/*

# Deterministic Python SAST + AST/Tree-sitter (prebuilt MIT wheels) + IaC + crypto runtime
RUN pip install --no-cache-dir \
    cryptography==44.0.2 \
    bandit==1.9.4 \
    checkov==3.2.400 \
    tree-sitter==0.27.0 \
    tree-sitter-python==0.25.0 \
    tree-sitter-javascript==0.25.0 \
    tree-sitter-typescript==0.23.2 \
    tree-sitter-go==0.25.0 \
    tree-sitter-rust==0.24.2 \
    tree-sitter-java==0.23.5 \
    tree-sitter-php==0.25.2 \
    tree-sitter-ruby==0.23.1 \
    && npm install -g retire@5.2.7 \
    && npm cache clean --force

# Install native Go/Rust/OCaml security scanners with mandatory SHA-256 verification per architecture
RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64) \
        ARCH_GO="amd64"; ARCH_TRIVY="64bit"; ARCH_GL="x64"; ARCH_RUST="x86_64-unknown-linux-gnu"; \
        ARCH_OG="x86"; OG_SHA256="c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74"; \
        ZIZMOR_SHA256="f7633bbf155cddebd3fdfdcbfaa777a4e89e4da1bc719b08dfa9ae50e5daae46"; \
        ARCH_HADO="x86_64"; HADO_SHA256="a61d39d96e6567f80066a978f37374116392ebae7024f1e09130eb1c96402244"; \
        BEARER_SHA256="974d4ad7bb71bc578675684d444e345e8fbad91c85557aac035406ef5cc04c68" ;; \
      arm64) \
        ARCH_GO="arm64"; ARCH_TRIVY="ARM64"; ARCH_GL="arm64"; ARCH_RUST="aarch64-unknown-linux-gnu"; \
        ARCH_OG="aarch64"; OG_SHA256="135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca"; \
        ZIZMOR_SHA256="afa6ea4ad183582adaf1610399ed9e697322a2374d377ccdb149216840f5171d"; \
        ARCH_HADO="arm64"; HADO_SHA256="1456de767eff1cdd566a4a2f73d600f98d9f7af7e010212de98b40a02e02802e"; \
        BEARER_SHA256="93e340650311d4129689a25e7063dd146bcda2e33d22adf15ffba5fc8b112260" ;; \
      *) echo "Unsupported TARGETARCH=${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    TMPD="$(mktemp -d)"; cd "${TMPD}"; \
    # 1. Opengrep (LGPL-2.1, OCaml 5 multicore SAST + intra-file taint)
    curl -fsSLO "https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/opengrep_linux_${ARCH_OG}"; \
    echo "${OG_SHA256}  opengrep_linux_${ARCH_OG}" | sha256sum -c -; \
    install -m 0755 "opengrep_linux_${ARCH_OG}" /usr/local/bin/opengrep; \
    # 2. Trivy (Apache-2.0 - vuln, SBOM, IaC & secret scanner)
    curl -fsSLO "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${ARCH_TRIVY}.tar.gz"; \
    curl -fsSLO "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_checksums.txt"; \
    grep "trivy_${TRIVY_VERSION}_Linux-${ARCH_TRIVY}.tar.gz" "trivy_${TRIVY_VERSION}_checksums.txt" | sha256sum -c -; \
    tar -xzf "trivy_${TRIVY_VERSION}_Linux-${ARCH_TRIVY}.tar.gz" trivy && install -m 0755 trivy /usr/local/bin/trivy; \
    # 3. Syft (Apache-2.0 SBOM generator - CycloneDX & SPDX)
    curl -fsSLO "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_${ARCH_GO}.tar.gz"; \
    curl -fsSLO "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_checksums.txt"; \
    grep "syft_${SYFT_VERSION}_linux_${ARCH_GO}.tar.gz" "syft_${SYFT_VERSION}_checksums.txt" | sha256sum -c -; \
    tar -xzf "syft_${SYFT_VERSION}_linux_${ARCH_GO}.tar.gz" syft && install -m 0755 syft /usr/local/bin/syft; \
    # 4. Gitleaks (MIT)
    curl -fsSLO "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${ARCH_GL}.tar.gz"; \
    curl -fsSLO "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_checksums.txt"; \
    grep "gitleaks_${GITLEAKS_VERSION}_linux_${ARCH_GL}.tar.gz" "gitleaks_${GITLEAKS_VERSION}_checksums.txt" | sha256sum -c -; \
    tar -xzf "gitleaks_${GITLEAKS_VERSION}_linux_${ARCH_GL}.tar.gz" gitleaks && install -m 0755 gitleaks /usr/local/bin/gitleaks; \
    # 5. TruffleHog
    curl -fsSLO "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_${ARCH_GO}.tar.gz"; \
    curl -fsSLO "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_checksums.txt"; \
    grep "trufflehog_${TRUFFLEHOG_VERSION}_linux_${ARCH_GO}.tar.gz" "trufflehog_${TRUFFLEHOG_VERSION}_checksums.txt" | sha256sum -c -; \
    tar -xzf "trufflehog_${TRUFFLEHOG_VERSION}_linux_${ARCH_GO}.tar.gz" trufflehog && install -m 0755 trufflehog /usr/local/bin/trufflehog; \
    # 6. Zizmor (MIT - GitHub Actions security)
    curl -fsSLO "https://github.com/zizmorcore/zizmor/releases/download/v${ZIZMOR_VERSION}/zizmor-${ARCH_RUST}.tar.gz"; \
    echo "${ZIZMOR_SHA256}  zizmor-${ARCH_RUST}.tar.gz" | sha256sum -c -; \
    tar -xzf "zizmor-${ARCH_RUST}.tar.gz" && install -m 0755 zizmor /usr/local/bin/zizmor; \
    # 7. Actionlint (MIT - GitHub Actions static shell/expression analyzer)
    curl -fsSLO "https://github.com/rhysd/actionlint/releases/download/v${ACTIONLINT_VERSION}/actionlint_${ACTIONLINT_VERSION}_linux_${ARCH_GO}.tar.gz"; \
    curl -fsSLO "https://github.com/rhysd/actionlint/releases/download/v${ACTIONLINT_VERSION}/actionlint_${ACTIONLINT_VERSION}_checksums.txt"; \
    grep "actionlint_${ACTIONLINT_VERSION}_linux_${ARCH_GO}.tar.gz" "actionlint_${ACTIONLINT_VERSION}_checksums.txt" | sha256sum -c -; \
    tar -xzf "actionlint_${ACTIONLINT_VERSION}_linux_${ARCH_GO}.tar.gz" actionlint && install -m 0755 actionlint /usr/local/bin/actionlint; \
    # 8. Hadolint (Dockerfile linter)
    curl -fsSLO "https://github.com/hadolint/hadolint/releases/download/v${HADOLINT_VERSION}/hadolint-linux-${ARCH_HADO}"; \
    echo "${HADO_SHA256}  hadolint-linux-${ARCH_HADO}" | sha256sum -c -; \
    install -m 0755 "hadolint-linux-${ARCH_HADO}" /usr/local/bin/hadolint; \
    # 9. Gosec (Apache-2.0 Go AST security analyzer)
    curl -fsSLO "https://github.com/securego/gosec/releases/download/v${GOSEC_VERSION}/gosec_${GOSEC_VERSION}_linux_${ARCH_GO}.tar.gz"; \
    curl -fsSLO "https://github.com/securego/gosec/releases/download/v${GOSEC_VERSION}/gosec_${GOSEC_VERSION}_checksums.txt"; \
    grep "gosec_${GOSEC_VERSION}_linux_${ARCH_GO}.tar.gz" "gosec_${GOSEC_VERSION}_checksums.txt" | sha256sum -c -; \
    tar -xzf "gosec_${GOSEC_VERSION}_linux_${ARCH_GO}.tar.gz" gosec && install -m 0755 gosec /usr/local/bin/gosec; \
    # 10. Bearer (Apache-2.0 PII & sensitive dataflow SAST)
    curl -fsSLO "https://github.com/Bearer/bearer/releases/download/v${BEARER_VERSION}/bearer_${BEARER_VERSION}_linux_${ARCH_GO}.tar.gz"; \
    echo "${BEARER_SHA256}  bearer_${BEARER_VERSION}_linux_${ARCH_GO}.tar.gz" | sha256sum -c -; \
    tar -xzf "bearer_${BEARER_VERSION}_linux_${ARCH_GO}.tar.gz" bearer && install -m 0755 bearer /usr/local/bin/bearer; \
    cd / && rm -rf "${TMPD}"

# Create non-root user BEFORE downloading Trivy DB so zero layer duplication happens on chown!
ENV TRIVY_CACHE_DIR=/opt/trivy-cache \
    SYFT_CHECK_FOR_APP_UPDATE=false \
    HOME=/work/home \
    XDG_CACHE_HOME=/work/home/.cache \
    XDG_CONFIG_HOME=/work/home/.config \
    SEMGREP_SETTINGS_FILE=/work/home/semgrep_settings.yml \
    SEMGREP_LOG_FILE=/work/home/semgrep.log
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin enclave \
    && mkdir -p /opt/trivy-cache /opt/enclave /work /work/home /work/home/.cache /work/home/.config \
    && chown -R 10001:10001 /opt/enclave /opt/trivy-cache /work

USER 10001:10001
WORKDIR /opt/enclave

# Pre-bake compact offline Trivy vuln DB + misconfig checks BEFORE copying Python code so code edits rebuild in <15s!
RUN trivy image --download-db-only --cache-dir /opt/trivy-cache \
    && mkdir -p /tmp/trivy-init \
    && (trivy config --cache-dir /opt/trivy-cache /tmp/trivy-init >/dev/null 2>&1 || true) \
    && rm -rf /tmp/trivy-init

COPY --chown=10001:10001 enclave /opt/enclave/enclave

# Build-time verification gate: validate ALL 4 Opengrep packs (incl. taint), Tree-sitter, Syft, Trivy, ripgrep
RUN rg --version \
    && syft version \
    && trivy --version \
    && actionlint -version \
    && hadolint --version \
    && gosec --version \
    && bearer version \
    && python3 -c "from enclave.code_intel import HAS_TREE_SITTER; assert HAS_TREE_SITTER, 'tree-sitter missing'" \
    && opengrep --validate \
      --config /opt/enclave/enclave/semgrep_rules/sota-backend-iac.yml \
      --config /opt/enclave/enclave/semgrep_rules/dangerous-js-sinks.yml \
      --config /opt/enclave/enclave/semgrep_rules/sota-ai-agent-cloud-2026.yml \
      --config /opt/enclave/enclave/semgrep_rules/sota-taint-2026.yml \
    && opengrep scan --taint-intrafile --quiet \
      --config /opt/enclave/enclave/semgrep_rules/sota-backend-iac.yml \
      --config /opt/enclave/enclave/semgrep_rules/sota-ai-agent-cloud-2026.yml \
      --config /opt/enclave/enclave/semgrep_rules/sota-taint-2026.yml \
      --json --output /tmp/opengrep-selftest.json /opt/enclave/enclave/crypto_envelope.py \
    && test -s /tmp/opengrep-selftest.json \
    && rm -f /tmp/opengrep-selftest.json

EXPOSE 8443

LABEL org.opencontainers.image.source="https://github.com/FlyMyAI/aegis-enclave" \
      org.opencontainers.image.description="FlyMy Aegis Intel TDX Confidential Security Audit Enclave (FlyMy-Blind, 14 commercial-clean engines, Tree-sitter AST, SARIF 2.1.0, compact CycloneDX SBOM)" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="3.0.1"

ENTRYPOINT ["python3", "-m", "enclave.server"]
