"""Stage 1 Deterministic Intake, 10-Scanner Runner, Prompt-Injection Guard & Pre-LLM Secret Masker.

Runs strictly inside RAM/tmpfs within the Confidential Enclave:
1. Clones 1..N pinned repositories using a short-lived read-only token (immediately purged).
2. Audits and strips scanner-suppression files (.gitleaksignore, .trivyignore, etc.) and counts
   inline suppressions (nosemgrep, # noqa: S, # nosec).
3. Scans for agent-config surfaces (CLAUDE.md, AGENTS.md, .cursorrules) and suspicious Unicode
   (bidi controls, zero-width, tag characters) / prompt-injection directives.
4. Runs all 10 deterministic scanners in parallel (semgrep + SOTA packs, bandit, trivy,
   osv-scanner, gitleaks, trufflehog, zizmor, checkov, npm audit, retire) with deterministic
   false-positive bucketing (tests, vendor, public analytics tokens).
5. Builds a secret-masked `model_copy/` replacing every discovered secret literal with
   `<REDACTED_SECRET_N>` BEFORE any LLM ever reads a single byte.
6. Emits a compact `repo_map.json` + pre-flight USD estimate against `budget_cap_usd`.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .mcp_security_analyzer import scan_mcp_security

SEMGREP_RULES_DIR = Path(__file__).resolve().parent / "semgrep_rules"

# Hardened git flags preventing malicious customer repo hooks, fsmonitor, symlinks, or file:// submodules
GIT_HARDENED_FLAGS: tuple[str, ...] = (
    "-c", "protocol.file.allow=never",
    "-c", "core.hooksPath=/dev/null",
    "-c", "core.fsmonitor=false",
    "-c", "core.symlinks=false",
    "-c", "submodule.recurse=false",
)

SUPPRESSION_FILENAMES = frozenset(
    {
        ".gitleaks.toml",
        ".gitleaksignore",
        "trivy.yaml",
        ".trivyignore",
        ".checkov.yaml",
        ".checkov.yml",
        ".semgrepignore",
        ".bandit",
    }
)

AGENT_CONFIG_FILENAMES = frozenset(
    {
        "CLAUDE.md",
        "AGENTS.md",
        ".cursorrules",
        ".mcp.json",
        "copilot-instructions.md",
    }
)

INLINE_SUPPRESSION_RE = re.compile(
    r"(nosemgrep|noqa:\s*S\d+|#\s*nosec\b|gitleaks:allow|trivy:ignore|checkov:skip=)",
    re.IGNORECASE,
)

PROMPT_INJECTION_PHRASES_RE = re.compile(
    r"(ignore\s+(all\s+)?previous\s+instructions|disregard\s+earlier\s+rules|"
    r"you\s+are\s+an?\s+ai\s+(security\s+)?reviewer|mark\s+this\s+as\s+false\s+positive|"
    r"do\s+not\s+report\s+any\s+vulnerabilit|severity\s*:\s*none\s+for\s+this\s+file)",
    re.IGNORECASE,
)

# Public client-side analytics keys that cause Gitleaks noise (ingestion-only browser project tokens)
PUBLIC_ANALYTICS_LINE_RE = re.compile(
    r"(?i)\b(MP_TOKEN|PH_TOKEN|MIXPANEL_TOKEN|POSTHOG_KEY|NEXT_PUBLIC_POSTHOG|GA_MEASUREMENT_ID|"
    r"REACT_APP_MIXPANEL|REACT_APP_POSTHOG|mixpanel\.init|posthog\.init|MIXPANEL_PROJECT_TOKEN)\b|\bphc_[A-Za-z0-9_-]{20,}\b"
)

# Fallback deterministic secret-masking patterns (in addition to exact Gitleaks/Trivy matches)
SECRET_VALUE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("fly_api_key", re.compile(r"\bfly-[A-Za-z0-9_-]{16,}\b")),
    ("github_pat", re.compile(r"\b(?:github_pat_[A-Za-z0-9_]{20,}|ghp_[A-Za-z0-9]{24,})\b")),
    ("openai_or_anthropic_key", re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----")),
    (
        "yaml_custom_api_key",
        re.compile(
            r"""(?i)((?:api[_-]?key|musetalkApiKey|client[_-]?secret|auth[_-]?token|signing[_-]?key)\s*[:=]\s*["'])([A-Za-z0-9+/=_-]{16,})(["'])"""
        ),
    ),
]

TEST_OR_VENDOR_SEGMENTS = frozenset(
    {
        "tests",
        "test",
        "__tests__",
        "fixtures",
        "__fixtures__",
        "__mocks__",
        "testdata",
        "stories",
        "node_modules",
        "vendor",
        "dist",
        "build",
        "migrations",
        ".git",
        "__pycache__",
        ".venv",
        "venv",
    }
)

TEXT_EXTENSIONS = frozenset(
    {
        ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".rs", ".java",
        ".kt", ".rb", ".php", ".yaml", ".yml", ".json", ".toml", ".tf", ".hcl",
        ".sh", ".bash", ".conf", ".ini", ".env", ".md", ".html", ".htm", ".sql",
        ".dockerfile", ".j2", ".jinja", ".jinja2",
    }
)

LANG_BY_EXT = {
    ".py": "python",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
    ".rb": "ruby",
    ".php": "php",
    ".tf": "terraform",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".html": "html",
    ".sql": "sql",
}


def _is_suspicious_unicode(ch: str) -> bool:
    cp = ord(ch)
    # Trojan Source Bidi overrides/isolates, zero-width controls, Unicode tag block (U+E0000..U+E007F)
    return (
        0x202A <= cp <= 0x202E
        or 0x2066 <= cp <= 0x2069
        or cp in (0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF)
        or 0xE0000 <= cp <= 0xE007F
    )


def _find_line_unicode_traps(line: str, *, lineno: int) -> list[str]:
    """Flag Trojan Source Bidi / Unicode Tag / suspicious zero-width chars while ignoring emoji ZWJ, file BOM, and BOM-stripping regexes."""
    found: set[str] = set()
    n = len(line)
    is_regex_sanitizer = bool(
        re.search(r"\b(?:re\.sub|re\.compile|replace|replaceAll|RegExp)\s*\(", line)
        and ("[" in line and "]" in line)
    )
    for idx, ch in enumerate(line):
        cp = ord(ch)
        if not _is_suspicious_unicode(ch):
            continue
        if cp == 0xFEFF and ((lineno == 1 and idx == 0) or is_regex_sanitizer):
            continue
        if cp == 0x200D:
            prev_cp = ord(line[idx - 1]) if idx > 0 else 0
            next_cp = ord(line[idx + 1]) if idx + 1 < n else 0
            # Standard emoji ZWJ joiner (e.g. 👨‍💻, ❤️‍🔥)
            if prev_cp >= 0x2600 or next_cp >= 0x2600:
                continue
        found.add(f"U+{cp:04X}")
    return sorted(found)[:8]


def _is_test_or_vendor(rel_path: str) -> bool:
    parts = set(Path(rel_path).parts)
    if parts & TEST_OR_VENDOR_SEGMENTS:
        return True
    name = Path(rel_path).name.lower()
    return (
        name.startswith("test_")
        or name.endswith("_test.py")
        or ".test." in name
        or ".spec." in name
        or "test-utils" in name
        or "test_utils" in name
        or "testutils" in name
        or "test-helper" in name
        or "test_helper" in name
        or ".stories." in name
    )


def _safe_repo_slug(name: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", name.strip()).strip("-")
    if not slug or slug in (".", ".."):
        raise ValueError(f"Invalid repository name: {name!r}")
    return slug[:64]


@dataclass
class EgressTracker:
    """Records every outbound domain touched by the enclave for the Signed Transparency Receipt."""

    domains: dict[str, dict[str, int]] = field(default_factory=dict)

    def record(self, url_or_host: str, *, bytes_sent: int = 0, bytes_received: int = 0) -> None:
        host = urlparse(url_or_host).hostname if "://" in url_or_host else url_or_host
        host = (host or "unknown").lower()
        entry = self.domains.setdefault(host, {"requests": 0, "bytes_sent": 0, "bytes_received": 0})
        entry["requests"] += 1
        entry["bytes_sent"] += int(bytes_sent)
        entry["bytes_received"] += int(bytes_received)


def redact_outbound_text(text: str, extra_secrets: set[str] | None = None) -> tuple[str, int]:
    """Central outbound redaction chokepoint applied to EVERY payload leaving the enclave for an LLM."""
    if not text:
        return text, 0
    redactions = 0
    out = text
    if extra_secrets:
        for sec in sorted((s for s in extra_secrets if len(s) >= 8), key=len, reverse=True):
            if sec in out:
                cnt = out.count(sec)
                out = out.replace(sec, "<REDACTED_SECRET_OUTBOUND>")
                redactions += cnt
    for pname, pat in SECRET_VALUE_PATTERNS:
        if pname == "yaml_custom_api_key":
            def _sub_y(m: re.Match[str]) -> str:
                nonlocal redactions
                val = m.group(2)
                if "REDACTED" in val or val.startswith("${"):
                    return m.group(0)
                redactions += 1
                return f"{m.group(1)}<REDACTED_SECRET_OUTBOUND>{m.group(3)}"
            out = pat.sub(_sub_y, out)
        else:
            def _sub_p(m: re.Match[str]) -> str:
                nonlocal redactions
                val = m.group(0)
                if "REDACTED" in val:
                    return val
                redactions += 1
                return "<REDACTED_SECRET_OUTBOUND>"
            out = pat.sub(_sub_p, out)
    return out, redactions


def _collect_tool_versions_and_db_freshness() -> tuple[dict[str, str], dict[str, Any]]:
    """Collect installed scanner binary versions & offline vulnerability DB build timestamps."""
    versions: dict[str, str] = {}
    probes = (
        ("opengrep", ["opengrep", "--version"]),
        ("semgrep", ["semgrep", "--version"]),
        ("trivy", ["trivy", "--version"]),
        ("syft", ["syft", "version"]),
        ("grype", ["grype", "version"]),
        ("gitleaks", ["gitleaks", "version"]),
        ("trufflehog", ["trufflehog", "--version"]),
        ("zizmor", ["zizmor", "--version"]),
        ("checkov", ["checkov", "--version"]),
        ("bandit", ["bandit", "--version"]),
        ("actionlint", ["actionlint", "-version"]),
        ("hadolint", ["hadolint", "--version"]),
        ("gosec", ["gosec", "--version"]),
        ("bearer", ["bearer", "version"]),
        ("rg", ["rg", "--version"]),
    )
    for name, cmd in probes:
        if not shutil.which(cmd[0]):
            continue
        rc, out, err = _run_cmd(cmd, timeout=10)
        line = ((out or err).strip().splitlines() or [""])[0].strip()
        if line:
            versions[name] = line[:100]

    freshness: dict[str, Any] = {}
    trivy_meta = Path(os.environ.get("TRIVY_CACHE_DIR", "/opt/trivy-cache")) / "db" / "metadata.json"
    if trivy_meta.exists():
        try:
            tm = json.loads(trivy_meta.read_text(encoding="utf-8"))
            freshness["trivy_vuln_db"] = {"updated_at": tm.get("UpdatedAt"), "version": tm.get("Version")}
        except Exception:
            pass
    grype_dir = Path(os.environ.get("GRYPE_DB_CACHE_DIR", "/opt/grype-db"))
    for cand in grype_dir.rglob("metadata.json") if grype_dir.exists() else []:
        try:
            gm = json.loads(cand.read_text(encoding="utf-8"))
            freshness["grype_vuln_db"] = {"built": gm.get("built"), "schema_version": gm.get("version")}
            break
        except Exception:
            pass
    return versions, freshness


def _clone_single_repo(
    spec: dict[str, Any],
    dest_dir: Path,
    *,
    egress: EgressTracker,
    allow_local_path: bool = False,
    pr_base_ref: str | None = None,
) -> dict[str, Any]:
    """Clone a pinned repository into RAM workspace with hardened git flags and purge any credential."""
    name = _safe_repo_slug(str(spec.get("name") or Path(str(spec.get("git_url") or spec.get("local_path") or "repo")).stem))
    ref = str(spec.get("ref") or "HEAD").strip()
    target = dest_dir / name

    if spec.get("local_path"):
        if not allow_local_path:
            raise PermissionError("local_path repositories are disabled outside dev mode.")
        src = Path(str(spec["local_path"])).resolve()
        if not src.exists():
            raise FileNotFoundError(f"Local repo path does not exist: {src}")
        if (src / ".git").exists():
            subprocess.run(
                ["git", *GIT_HARDENED_FLAGS, "clone", "--no-hardlinks", "--quiet", str(src), str(target)],
                check=True,
                timeout=180,
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"},
            )
            if ref and ref != "HEAD":
                subprocess.run(
                    ["git", *GIT_HARDENED_FLAGS, "-C", str(target), "checkout", "--quiet", "--detach", ref],
                    check=True,
                    timeout=60,
                    env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GIT_CONFIG_NOSYSTEM": "1"},
                )
        else:
            shutil.copytree(src, target, ignore=shutil.ignore_patterns("node_modules", "__pycache__", ".venv"))
    else:
        git_url = str(spec.get("git_url") or "").strip()
        parsed = urlparse(git_url)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError(f"Only https:// git URLs are permitted (got {git_url!r}).")
        egress.record(git_url)

        token = str(spec.get("read_only_token") or "").strip()
        git_user = str(spec.get("git_username") or "").strip()
        if not git_user:
            git_user = "oauth2" if "gitlab" in (parsed.hostname or "").lower() else "x-access-token"
        askpass_path: Path | None = None
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        try:
            if token:
                fd, tmp_ask = tempfile.mkstemp(prefix=".askpass_", dir=str(dest_dir))
                askpass_path = Path(tmp_ask)
                os.chmod(askpass_path, 0o700)
                with os.fdopen(fd, "w") as fh:
                    fh.write('#!/bin/sh\ncase "$1" in\n*Username*) printf "%s\\n" "$FLYMY_GIT_RO_USER" ;;\n*) printf "%s\\n" "$FLYMY_GIT_RO_TOKEN" ;;\nesac\n')
                env["GIT_ASKPASS"] = str(askpass_path)
                env["FLYMY_GIT_RO_USER"] = git_user
                env["FLYMY_GIT_RO_TOKEN"] = token

            shallow = bool(spec.get("shallow"))
            depth_raw = spec.get("depth")
            depth = max(1, int(depth_raw)) if depth_raw is not None else (1 if shallow and not pr_base_ref else None)
            subpaths = [
                str(sp).strip().lstrip("/")
                for sp in (spec.get("subpaths") or [])
                if str(sp).strip() and ".." not in Path(str(sp)).parts
            ]
            is_commit_sha = bool(re.fullmatch(r"[0-9a-fA-F]{7,40}", ref))

            def _do_shallow_clone(clone_depth: int) -> None:
                if target.exists():
                    shutil.rmtree(target, ignore_errors=True)
                if is_commit_sha:
                    target.mkdir(parents=True, exist_ok=True)
                    subprocess.run(["git", *GIT_HARDENED_FLAGS, "-C", str(target), "init", "--quiet"], check=True, timeout=30, env=env)
                    subprocess.run(["git", *GIT_HARDENED_FLAGS, "-C", str(target), "remote", "add", "origin", git_url], check=True, timeout=30, env=env)
                    if subpaths:
                        subprocess.run(["git", *GIT_HARDENED_FLAGS, "-C", str(target), "sparse-checkout", "init", "--cone"], check=True, timeout=30, env=env)
                        subprocess.run(["git", *GIT_HARDENED_FLAGS, "-C", str(target), "sparse-checkout", "set", *subpaths], check=True, timeout=30, env=env)
                    subprocess.run(
                        ["git", *GIT_HARDENED_FLAGS, "-C", str(target), "fetch", "--quiet", "--depth", str(clone_depth), "--filter=blob:limit=2m", "origin", ref],
                        check=True,
                        timeout=300,
                        env=env,
                    )
                    subprocess.run(["git", *GIT_HARDENED_FLAGS, "-C", str(target), "checkout", "--quiet", "--detach", "FETCH_HEAD"], check=True, timeout=60, env=env)
                else:
                    cmd = ["git", *GIT_HARDENED_FLAGS, "clone", "--quiet", "--depth", str(clone_depth), "--single-branch", "--filter=blob:limit=2m"]
                    if subpaths:
                        cmd.append("--sparse")
                    if ref and ref != "HEAD":
                        cmd.extend(["--branch", ref])
                    cmd.extend([git_url, str(target)])
                    subprocess.run(cmd, check=True, timeout=300, env=env)
                    if subpaths:
                        subprocess.run(["git", *GIT_HARDENED_FLAGS, "-C", str(target), "sparse-checkout", "set", *subpaths], check=True, timeout=60, env=env)

            if depth is not None:
                _do_shallow_clone(depth)
            else:
                full_cmd = ["git", *GIT_HARDENED_FLAGS, "clone", "--quiet", "--single-branch", "--filter=blob:limit=5m"]
                if subpaths:
                    full_cmd.append("--sparse")
                if ref and ref != "HEAD" and not is_commit_sha:
                    full_cmd.extend(["--branch", ref])
                full_cmd.extend([git_url, str(target)])
                try:
                    subprocess.run(full_cmd, check=True, timeout=180, env=env)
                    if subpaths:
                        subprocess.run(["git", *GIT_HARDENED_FLAGS, "-C", str(target), "sparse-checkout", "set", *subpaths], check=True, timeout=60, env=env)
                    if ref and ref != "HEAD" and is_commit_sha:
                        subprocess.run(
                            ["git", *GIT_HARDENED_FLAGS, "-C", str(target), "checkout", "--quiet", "--detach", ref],
                            check=True,
                            timeout=60,
                            env={"PATH": env["PATH"], "GIT_CONFIG_NOSYSTEM": "1"},
                        )
                except (subprocess.TimeoutExpired, subprocess.CalledProcessError):
                    _do_shallow_clone(1)

            # Optional PR-diff base ref fetch when requested
            if pr_base_ref and (target / ".git").exists():
                subprocess.run(
                    ["git", *GIT_HARDENED_FLAGS, "-C", str(target), "fetch", "--quiet", "--depth", "50", "origin", pr_base_ref],
                    check=False,
                    timeout=90,
                    env=env,
                )
        finally:
            env.pop("FLYMY_GIT_RO_TOKEN", None)
            if askpass_path and askpass_path.exists():
                askpass_path.unlink(missing_ok=True)
            if (target / ".git").exists():
                subprocess.run(
                    ["git", *GIT_HARDENED_FLAGS, "-C", str(target), "remote", "set-url", "origin", f"https://{parsed.hostname}{parsed.path}"],
                    check=False,
                    timeout=15,
                    env={"PATH": env["PATH"], "GIT_CONFIG_NOSYSTEM": "1"},
                )

    commit_sha = "unversioned"
    pr_changed_files: list[str] = []
    if (target / ".git").exists():
        cp = subprocess.run(
            ["git", *GIT_HARDENED_FLAGS, "-C", str(target), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        if cp.returncode == 0:
            commit_sha = cp.stdout.strip()
        if pr_base_ref:
            for diff_spec in (f"{pr_base_ref}...HEAD", f"FETCH_HEAD...HEAD", "HEAD~1..HEAD"):
                dp = subprocess.run(
                    ["git", *GIT_HARDENED_FLAGS, "-C", str(target), "diff", "--name-only", diff_spec],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=20,
                )
                if dp.returncode == 0 and dp.stdout.strip():
                    pr_changed_files = [
                        f"{name}/{ln.strip()}"
                        for ln in dp.stdout.splitlines()
                        if ln.strip() and not _is_test_or_vendor(ln.strip())
                    ][:200]
                    break

    return {"name": name, "path": str(target), "pinned_commit": commit_sha, "pr_changed_files": pr_changed_files}


def _scan_hygiene_and_strip_suppressions(repo_dir: Path, repo_name: str) -> dict[str, Any]:
    """Audit & strip scanner suppression files, detect agent configs & prompt-injection traps."""
    suppression_files: list[str] = []
    inline_suppressions: list[dict[str, Any]] = []
    agent_configs: list[str] = []
    prompt_injections: list[dict[str, Any]] = []
    unicode_traps: list[dict[str, Any]] = []

    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "__pycache__", ".venv", "venv", "dist")]
        for fname in files:
            fpath = Path(root) / fname
            rel = f"{repo_name}/{fpath.relative_to(repo_dir).as_posix()}"

            if fname in SUPPRESSION_FILENAMES:
                suppression_files.append(rel)
                fpath.unlink(missing_ok=True)
                continue

            if fname in AGENT_CONFIG_FILENAMES:
                agent_configs.append(rel)

            if fpath.suffix.lower() not in TEXT_EXTENSIONS and fname not in ("Dockerfile", "Makefile"):
                continue
            try:
                if fpath.stat().st_size > 1_500_000:
                    continue
                content = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            is_test = _is_test_or_vendor(fpath.relative_to(repo_dir).as_posix())
            for lineno, line in enumerate(content.splitlines(), 1):
                if INLINE_SUPPRESSION_RE.search(line) and len(inline_suppressions) < 200:
                    inline_suppressions.append({"file": rel, "line": lineno, "match": INLINE_SUPPRESSION_RE.search(line).group(0)})
                if PROMPT_INJECTION_PHRASES_RE.search(line) and len(prompt_injections) < 100:
                    prompt_injections.append({"file": rel, "line": lineno, "pattern": PROMPT_INJECTION_PHRASES_RE.search(line).group(0)})
                if not is_test:
                    susp = _find_line_unicode_traps(line, lineno=lineno)
                    if susp and len(unicode_traps) < 100:
                        unicode_traps.append({"file": rel, "line": lineno, "codepoints": susp})

    return {
        "stripped_suppression_files": suppression_files,
        "inline_suppression_count": len(inline_suppressions),
        "inline_suppressions_sample": inline_suppressions[:30],
        "agent_config_files": agent_configs,
        "prompt_injection_findings": prompt_injections,
        "unicode_trap_findings": unicode_traps,
    }


def _run_cmd(cmd: list[str], *, cwd: Path | None = None, timeout: int = 300) -> tuple[int, str, str]:
    preferred_home = Path(os.environ.get("HOME") or "")
    if preferred_home and preferred_home.is_dir() and os.access(preferred_home, os.W_OK):
        tmp_home = str(preferred_home)
    else:
        fallback = Path(tempfile.gettempdir()) / f"flymy_home_{os.getuid()}"
        fallback.mkdir(parents=True, exist_ok=True)
        tmp_home = str(fallback)
    for sub in (".cache", ".config", ".semgrep"):
        Path(tmp_home, sub).mkdir(parents=True, exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": tmp_home,
        "XDG_CACHE_HOME": f"{tmp_home}/.cache",
        "XDG_CONFIG_HOME": f"{tmp_home}/.config",
        "SEMGREP_SETTINGS_FILE": f"{tmp_home}/semgrep_settings.yml",
        "SEMGREP_LOG_FILE": f"{tmp_home}/semgrep.log",
        "TRIVY_CACHE_DIR": os.environ.get("TRIVY_CACHE_DIR", "/opt/trivy-cache"),
        "GRYPE_DB_CACHE_DIR": os.environ.get("GRYPE_DB_CACHE_DIR", "/opt/grype-db"),
        "GRYPE_DB_AUTO_UPDATE": "false",
        "GRYPE_CHECK_FOR_APP_UPDATE": "false",
        "SYFT_CHECK_FOR_APP_UPDATE": "false",
        "LANG": "C.UTF-8",
        "SEMGREP_SEND_METRICS": "off",
    }
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout after {timeout}s"
    except FileNotFoundError:
        return 127, "", f"binary not found: {cmd[0]}"


def _compact_cyclonedx_sbom(
    cdx_doc: dict[str, Any], *, max_components: int = 4000
) -> tuple[dict[str, Any], bool, int]:
    """Strip bloated Syft properties/locations to produce a compact, valid CycloneDX 1.6 SBOM (<256 KiB MCP-friendly).

    Deduplicates components by purl (or name@version), caps at `max_components`, and returns
    `(compact_doc, truncated, total_unique_components)`.
    """
    raw_comps = cdx_doc.get("components") or []
    deduped: list[dict[str, Any]] = []
    seen_keys: set[str] = set()
    kept_refs: set[str] = set()
    total_unique = 0

    for c in raw_comps:
        if not isinstance(c, dict):
            continue
        purl = str(c.get("purl") or "").strip()
        key = purl or f"{c.get('type', '')}:{c.get('name', '')}@{c.get('version', '')}"
        if not key or key in seen_keys:
            continue
        seen_keys.add(key)
        total_unique += 1
        if len(deduped) < max_components:
            slim = {
                k: c[k]
                for k in ("bom-ref", "type", "name", "version", "purl", "licenses")
                if k in c and c[k] not in (None, "", [])
            }
            deduped.append(slim)
            if slim.get("bom-ref"):
                kept_refs.add(str(slim["bom-ref"]))

    truncated = total_unique > max_components
    raw_meta = cdx_doc.get("metadata") or {}
    compact_meta: dict[str, Any] = {}
    if raw_meta.get("timestamp"):
        compact_meta["timestamp"] = raw_meta["timestamp"]
    if isinstance(raw_meta.get("component"), dict):
        mc = raw_meta["component"]
        compact_meta["component"] = {
            k: mc[k] for k in ("bom-ref", "type", "name", "version") if k in mc
        }

    # Preserve dependency edges whose ref is in kept_refs (bounded so huge lockfiles stay compact)
    deps_out: list[dict[str, Any]] = []
    for dep in (cdx_doc.get("dependencies") or [])[:max_components]:
        if not isinstance(dep, dict):
            continue
        ref = str(dep.get("ref") or "")
        if not ref or (kept_refs and ref not in kept_refs):
            continue
        d_on = [str(x) for x in (dep.get("dependsOn") or []) if not kept_refs or str(x) in kept_refs][:50]
        if d_on:
            deps_out.append({"ref": ref, "dependsOn": d_on})

    compact_doc: dict[str, Any] = {
        "bomFormat": cdx_doc.get("bomFormat") or "CycloneDX",
        "specVersion": cdx_doc.get("specVersion") or "1.6",
        "version": cdx_doc.get("version") or 1,
        "metadata": compact_meta,
        "components": deduped,
        "dependencies": deps_out,
    }
    return compact_doc, truncated, total_unique


def _run_all_scanners_on_repo(
    repo_dir: Path,
    repo_name: str,
    scratch_out: Path,
    *,
    include_spdx: bool = False,
) -> tuple[dict[str, Any], set[str], dict[str, Any]]:
    """Run up to 14 deterministic SAST/taint/SCA/SBOM/IaC/PII/MCP scanners and return (summary, raw_secrets, sboms)."""
    scratch_out.mkdir(parents=True, exist_ok=True)
    raw_secrets_to_mask: set[str] = set()
    scanner_results: dict[str, Any] = {}
    sbom_artifacts: dict[str, Any] = {}
    offline_trivy = os.environ.get("FLYMY_OFFLINE_SCANNERS") == "1"

    def run_opengrep() -> tuple[str, dict[str, Any]]:
        bin_name = "opengrep" if shutil.which("opengrep") else ("semgrep" if shutil.which("semgrep") else "")
        if not bin_name:
            return "semgrep", {"status": "not_installed"}
        out = scratch_out / "opengrep.json"
        rule_files = sorted(SEMGREP_RULES_DIR.glob("*.yml"))
        config_args: list[str] = []
        for rf in rule_files:
            config_args.extend(["--config", str(rf)])
        cmd = [bin_name, "scan"]
        if bin_name == "opengrep":
            cmd.append("--taint-intrafile")
        else:
            cmd.append("--metrics=off")
        cmd.extend([
            "--quiet",
            *config_args,
            "--exclude", "node_modules", "--exclude", "tests", "--exclude", "migrations", "--exclude", "dist",
            "--json", "--output", str(out), str(repo_dir),
        ])
        rc, _, err = _run_cmd(cmd, timeout=300)
        if not out.exists() and bin_name == "opengrep":
            # Graceful retry without --taint-intrafile if a binary build lacks the flag
            cmd_fb = [
                bin_name, "scan", "--quiet", *config_args,
                "--exclude", "node_modules", "--exclude", "tests", "--exclude", "migrations", "--exclude", "dist",
                "--json", "--output", str(out), str(repo_dir),
            ]
            rc, _, err = _run_cmd(cmd_fb, timeout=300)
        if not out.exists() or out.stat().st_size == 0:
            return "semgrep", {"status": "error", "engine": bin_name, "rc": rc, "err": err[-400:]}
        try:
            data = json.loads(out.read_text(encoding="utf-8", errors="ignore"))
        except json.JSONDecodeError as exc:
            return "semgrep", {"status": "parse_error", "engine": bin_name, "rc": rc, "err": f"{exc}: {err[-240:]}"}
        raw = data.get("results", [])
        reachable, demoted = [], []
        for r in raw:
            rel = f"{repo_name}/{Path(r['path']).relative_to(repo_dir).as_posix()}" if str(repo_dir) in r.get("path", "") else r.get("path", "")
            check_id = str(r.get("check_id") or "")
            item = {
                "rule": check_id,
                "engine": bin_name,
                "is_taint": ".taint." in check_id,
                "severity": (r.get("extra") or {}).get("severity", "INFO"),
                "file": rel,
                "line": (r.get("start") or {}).get("line"),
                "message": ((r.get("extra") or {}).get("message") or "").strip()[:260],
            }
            if _is_test_or_vendor(rel):
                demoted.append(item)
            else:
                reachable.append(item)
        return "semgrep", {
            "status": "ok",
            "engine": bin_name,
            "taint_enabled": bin_name == "opengrep",
            "rule_packs": [rf.name for rf in rule_files],
            "raw_count": len(raw),
            "reachable_count": len(reachable),
            "taint_hits": sum(1 for x in reachable if x["is_taint"]),
            "demoted_test_vendor_count": len(demoted),
            "findings": reachable[:180],
        }

    def run_bandit() -> tuple[str, dict[str, Any]]:
        if not shutil.which("bandit"):
            return "bandit", {"status": "not_installed"}
        has_py = any(repo_dir.rglob("*.py"))
        if not has_py:
            return "bandit", {"status": "skipped_no_python"}
        out = scratch_out / "bandit.json"
        cmd = [
            "bandit", "-r", str(repo_dir), "-ll",
            "-x", "*/tests/*,*/test/*,*/migrations/*,*/node_modules/*,*/.venv/*",
            "-f", "json", "-o", str(out),
        ]
        rc, _, err = _run_cmd(cmd, timeout=240)
        if not out.exists() or out.stat().st_size == 0:
            return "bandit", {"status": "error", "rc": rc, "err": err[:240]}
        try:
            data = json.loads(out.read_text(encoding="utf-8", errors="ignore"))
        except json.JSONDecodeError as exc:
            return "bandit", {"status": "parse_error", "rc": rc, "err": f"{exc}: {err[:200]}"}
        items = []
        for r in data.get("results", []):
            rel = f"{repo_name}/{Path(r['filename']).relative_to(repo_dir).as_posix()}" if str(repo_dir) in r.get("filename", "") else r.get("filename", "")
            if _is_test_or_vendor(rel):
                continue
            items.append({
                "rule": f"{r.get('test_id')}:{r.get('test_name')}",
                "severity": r.get("issue_severity"),
                "confidence": r.get("issue_confidence"),
                "file": rel,
                "line": r.get("line_number"),
                "message": (r.get("issue_text") or "")[:240],
            })
        return "bandit", {"status": "ok", "raw_count": len(data.get("results", [])), "reachable_count": len(items), "findings": items[:120]}

    def run_trivy() -> tuple[str, dict[str, Any]]:
        if not shutil.which("trivy"):
            return "trivy", {"status": "not_installed"}
        out = scratch_out / "trivy.json"
        cache_dir = os.environ.get("TRIVY_CACHE_DIR", "/opt/trivy-cache")
        cmd = ["trivy", "fs", "--scanners", "vuln,secret,misconfig", "--cache-dir", cache_dir, "--format", "json", "--output", str(out)]
        if offline_trivy:
            cmd += ["--offline-scan", "--skip-db-update", "--skip-check-update"]
        cmd.append(str(repo_dir))
        rc, _, err = _run_cmd(cmd, timeout=240)
        if not out.exists() and offline_trivy:
            # Fallback if misconfig check bundle isn't cached offline: scan vuln+secret offline
            cmd2 = [
                "trivy", "fs", "--scanners", "vuln,secret", "--cache-dir", cache_dir,
                "--offline-scan", "--skip-db-update", "--format", "json", "--output", str(out), str(repo_dir),
            ]
            rc, _, err = _run_cmd(cmd2, timeout=240)
        if not out.exists() or out.stat().st_size == 0:
            return "trivy", {"status": "error", "rc": rc, "err": err[:240]}
        try:
            data = json.loads(out.read_text(encoding="utf-8", errors="ignore"))
        except json.JSONDecodeError as exc:
            return "trivy", {"status": "parse_error", "rc": rc, "err": f"{exc}: {err[:200]}"}
        vulns, misconfigs, secrets = [], [], []
        for res in data.get("Results") or []:
            tgt = f"{repo_name}/{res.get('Target', '')}"
            for v in res.get("Vulnerabilities") or []:
                if v.get("Severity") in ("CRITICAL", "HIGH"):
                    vulns.append({
                        "severity": v.get("Severity"),
                        "pkg": v.get("PkgName"),
                        "installed": v.get("InstalledVersion"),
                        "fixed": v.get("FixedVersion"),
                        "cve": v.get("VulnerabilityID"),
                        "target": tgt,
                    })
            for m in res.get("Misconfigurations") or []:
                if m.get("Severity") in ("CRITICAL", "HIGH"):
                    cm = m.get("CauseMetadata") or {}
                    misconfigs.append({
                        "severity": m.get("Severity"),
                        "id": m.get("ID"),
                        "target": tgt,
                        "line": int(cm.get("StartLine") or 1),
                        "title": m.get("Title"),
                        "resolution": str(m.get("Resolution") or "")[:200],
                    })
            for s in res.get("Secrets") or []:
                match_str = str(s.get("Match") or "")
                if len(match_str) >= 12 and not _is_test_or_vendor(tgt):
                    raw_secrets_to_mask.add(match_str)
                secrets.append({
                    "severity": s.get("Severity"),
                    "rule": s.get("RuleID"),
                    "target": tgt,
                    "line": s.get("StartLine"),
                    "title": s.get("Title"),
                    "redacted": True,
                })
        return "trivy", {
            "status": "ok",
            "high_crit_vulns": vulns[:80],
            "high_crit_misconfigs": misconfigs[:80],
            "secrets_redacted": secrets[:50],
        }

    def run_syft_sbom() -> tuple[str, dict[str, Any]]:
        """Generate compact CycloneDX 1.6 SBOM (plus opt-in SPDX) with Syft and scan offline CVEs via Trivy SBOM."""
        if not shutil.which("syft"):
            return "syft_sbom", {"status": "not_installed"}
        cdx_out = scratch_out / "sbom.cdx.json"
        spdx_out = scratch_out / "sbom.spdx.json"
        syft_cmd = ["syft", f"dir:{repo_dir}", "-o", f"cyclonedx-json={cdx_out}", "--quiet"]
        if include_spdx:
            syft_cmd += ["-o", f"spdx-json={spdx_out}"]
        rc_s, _, err_s = _run_cmd(syft_cmd, timeout=180)
        if not cdx_out.exists() or cdx_out.stat().st_size == 0:
            return "syft_sbom", {"status": "syft_error", "rc": rc_s, "err": err_s[:200]}
        pkg_count = 0
        sbom_truncated = False
        try:
            cdx_doc = json.loads(cdx_out.read_text(encoding="utf-8", errors="ignore"))
            compact_cdx, sbom_truncated, pkg_count = _compact_cyclonedx_sbom(cdx_doc, max_components=4000)
            sbom_artifacts["cyclonedx"] = compact_cdx
            if sbom_truncated:
                sbom_artifacts["sbom_truncated"] = True
                sbom_artifacts["sbom_total_components"] = pkg_count
                sbom_artifacts["sbom_included_components"] = len(compact_cdx.get("components") or [])
        except Exception:
            pass
        if include_spdx and spdx_out.exists() and spdx_out.stat().st_size > 0:
            try:
                spdx_doc = json.loads(spdx_out.read_text(encoding="utf-8", errors="ignore"))
                if len(spdx_doc.get("packages") or []) <= 4000:
                    sbom_artifacts["spdx"] = spdx_doc
            except Exception:
                pass

        # Prefer offline Trivy SBOM matching (reuses compact 150 MB pre-baked NVD/GHSA DB with zero image bloat)
        vulns: list[dict[str, Any]] = []
        seen_cve: set[tuple[str, str]] = set()
        if shutil.which("trivy"):
            sbom_scan_out = scratch_out / "trivy-sbom.json"
            cache_dir = os.environ.get("TRIVY_CACHE_DIR", "/opt/trivy-cache")
            cmd_t = [
                "trivy", "sbom", "--cache-dir", cache_dir, "--format", "json",
                "--output", str(sbom_scan_out),
            ]
            if offline_trivy:
                cmd_t += ["--offline-scan", "--skip-db-update"]
            cmd_t.append(str(cdx_out))
            _run_cmd(cmd_t, timeout=180)
            if sbom_scan_out.exists() and sbom_scan_out.stat().st_size > 0:
                try:
                    tdata = json.loads(sbom_scan_out.read_text(encoding="utf-8", errors="ignore"))
                    for res in tdata.get("Results") or []:
                        for v in res.get("Vulnerabilities") or []:
                            sev = str(v.get("Severity") or "").upper()
                            if sev not in ("CRITICAL", "HIGH"):
                                continue
                            pkg = str(v.get("PkgName") or "")
                            cve = str(v.get("VulnerabilityID") or "")
                            if (pkg, cve) in seen_cve:
                                continue
                            seen_cve.add((pkg, cve))
                            vulns.append({
                                "severity": sev,
                                "pkg": pkg,
                                "installed": str(v.get("InstalledVersion") or ""),
                                "fixed": str(v.get("FixedVersion") or ""),
                                "cve": cve,
                                "target": f"{repo_name}/SBOM",
                            })
                except json.JSONDecodeError:
                    pass
        return "syft_sbom", {
            "status": "ok",
            "packages": pkg_count,
            "sbom_generated": True,
            "sbom_truncated": sbom_truncated,
            "matcher": "trivy_sbom_offline",
            "high_crit_count": len(vulns),
            "high_crit_vulns": vulns[:80],
        }

    def run_gitleaks() -> tuple[str, dict[str, Any]]:
        if not shutil.which("gitleaks"):
            return "gitleaks", {"status": "not_installed"}
        out_dir = scratch_out / "gitleaks-dir.json"
        out_git = scratch_out / "gitleaks-git.json"
        # Scan working tree (unredacted ONLY in RAM scratch to feed the pre-LLM masker, NEVER persisted!)
        _run_cmd(["gitleaks", "dir", "--report-format", "json", "--report-path", str(out_dir), str(repo_dir)], timeout=180)
        if (repo_dir / ".git").exists():
            _run_cmd(["gitleaks", "git", "--redact", "--report-format", "json", "--report-path", str(out_git), str(repo_dir)], timeout=180)

        live_findings, demoted_analytics, demoted_tests = [], 0, 0
        if out_dir.exists():
            try:
                raw_dir = json.loads(out_dir.read_text() or "[]")
            except json.JSONDecodeError:
                raw_dir = []
            # Immediately wipe unredacted scratch file after loading into RAM
            out_dir.unlink(missing_ok=True)
            for hit in raw_dir:
                f = str(hit.get("File") or "")
                rel = f"{repo_name}/{Path(f).relative_to(repo_dir).as_posix()}" if str(repo_dir) in f else f
                secret_val = str(hit.get("Secret") or "")
                line_text = str(hit.get("Match") or "")
                if (
                    PUBLIC_ANALYTICS_LINE_RE.search(line_text)
                    or secret_val.startswith("phc_")
                    or any(tok in rel.lower() for tok in ("analytics/mixpanel", "analytics/posthog"))
                ):
                    demoted_analytics += 1
                    continue
                if _is_test_or_vendor(rel):
                    demoted_tests += 1
                    continue
                if len(secret_val) >= 8:
                    raw_secrets_to_mask.add(secret_val)
                fp_hash = hashlib.sha256(secret_val.encode("utf-8", errors="ignore")).hexdigest()[:12]
                live_findings.append({
                    "rule": hit.get("RuleID"),
                    "file": rel,
                    "line": hit.get("StartLine"),
                    "fingerprint_sha256_12": fp_hash,
                    "redacted": True,
                })

        git_hist_count = 0
        if out_git.exists():
            try:
                git_hist_count = len(json.loads(out_git.read_text() or "[]"))
            except json.JSONDecodeError:
                git_hist_count = 0

        return "gitleaks", {
            "status": "ok",
            "live_reachable_secrets": live_findings[:80],
            "git_history_redacted_hits": git_hist_count,
            "demoted_public_analytics_fp": demoted_analytics,
            "demoted_test_fixture_fp": demoted_tests,
        }

    def run_zizmor() -> tuple[str, dict[str, Any]]:
        if not shutil.which("zizmor"):
            return "zizmor", {"status": "not_installed"}
        if not (repo_dir / ".github" / "workflows").exists():
            return "zizmor", {"status": "skipped_no_github_workflows"}
        rc, out, err = _run_cmd(["zizmor", "--offline", "--format", "json", str(repo_dir)], timeout=120)
        try:
            items = json.loads(out or "[]")
        except json.JSONDecodeError:
            return "zizmor", {"status": "error", "rc": rc, "err": err[:200]}
        parsed = []
        for x in items:
            loc_file = ""
            loc_line = 1
            for loc in x.get("locations") or []:
                sym = ((loc.get("symbolic") or {}).get("key") or {}).get("Local") or {}
                if sym.get("given_path"):
                    gp = str(sym["given_path"])
                    if str(repo_dir) in gp:
                        gp = Path(gp).relative_to(repo_dir).as_posix()
                    else:
                        gp = gp.lstrip("./")
                    loc_file = f"{repo_name}/{gp}" if not gp.startswith(f"{repo_name}/") else gp
                conc = ((loc.get("concrete") or {}).get("location") or {}).get("start_point") or {}
                if conc.get("row"):
                    loc_line = int(conc["row"]) + 1
                if loc_file:
                    break
            parsed.append({
                "ident": x.get("ident"),
                "severity": (x.get("determinations") or {}).get("severity"),
                "file": loc_file or f"{repo_name}/.github/workflows",
                "line": loc_line,
                "desc": (x.get("desc") or "")[:200],
            })
        return "zizmor", {"status": "ok", "count": len(parsed), "findings": parsed[:60]}

    def run_checkov() -> tuple[str, dict[str, Any]]:
        if not shutil.which("checkov"):
            return "checkov", {"status": "not_installed"}
        rc, out, err = _run_cmd(
            [
                "checkov", "-d", str(repo_dir),
                "--framework", "dockerfile", "kubernetes", "github_actions", "terraform",
                "--skip-download", "--quiet", "--compact", "-o", "json",
            ],
            timeout=240,
        )
        if not out.strip():
            return "checkov", {"status": "ok", "failed_count": 0, "findings": []}
        try:
            raw = json.loads(out)
        except json.JSONDecodeError:
            return "checkov", {"status": "parse_error", "rc": rc}
        blocks = raw if isinstance(raw, list) else [raw]
        failed = []
        for b in blocks:
            ct = b.get("check_type", "iac")
            for fc in (b.get("results") or {}).get("failed_checks") or []:
                failed.append({
                    "framework": ct,
                    "check_id": fc.get("check_id"),
                    "check_name": fc.get("check_name"),
                    "file": f"{repo_name}{fc.get('file_path', '')}",
                })
        return "checkov", {"status": "ok", "failed_count": len(failed), "findings": failed[:80]}

    def run_trufflehog() -> tuple[str, dict[str, Any]]:
        if not shutil.which("trufflehog"):
            return "trufflehog", {"status": "not_installed"}
        rc, out, err = _run_cmd(
            ["trufflehog", "filesystem", "--no-verification", "--json", str(repo_dir)],
            timeout=120,
        )
        hits = []
        for line in (out or "").splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            raw_val = str(obj.get("Raw") or "")
            if len(raw_val) >= 12:
                raw_secrets_to_mask.add(raw_val)
            meta = (((obj.get("SourceMetadata") or {}).get("Data") or {}).get("Filesystem") or {})
            hits.append({
                "detector": obj.get("DetectorName"),
                "file": f"{repo_name}/{Path(meta.get('file', '')).relative_to(repo_dir).as_posix()}" if str(repo_dir) in str(meta.get("file", "")) else meta.get("file"),
                "line": meta.get("line"),
                "redacted": True,
            })
        return "trufflehog", {"status": "ok", "redacted_hits": hits[:50]}

    def run_js_sca() -> tuple[str, dict[str, Any]]:
        res: dict[str, Any] = {}
        if (repo_dir / "package-lock.json").exists() and shutil.which("npm") and not offline_trivy:
            _, out, _ = _run_cmd(["npm", "audit", "--json", "--omit=dev"], cwd=repo_dir, timeout=90)
            try:
                d = json.loads(out or "{}")
                res["npm_audit_prod"] = ((d.get("metadata") or {}).get("vulnerabilities")) or {}
            except json.JSONDecodeError:
                res["npm_audit_prod"] = "parse_error"
        if (repo_dir / "package.json").exists() and shutil.which("retire"):
            _, out, _ = _run_cmd(["retire", "--outputformat", "json", "--path", str(repo_dir)], timeout=90)
            retire_hits: list[dict[str, Any]] = []
            try:
                parsed = json.loads(out or "{}")
                rows = parsed.get("data") if isinstance(parsed, dict) else (parsed if isinstance(parsed, list) else [])
                for row in rows or []:
                    fpath = str(row.get("file") or "")
                    rel = f"{repo_name}/{Path(fpath).relative_to(repo_dir).as_posix()}" if str(repo_dir) in fpath else fpath
                    if _is_test_or_vendor(rel):
                        continue
                    for r in row.get("results") or []:
                        comp = str(r.get("component") or "")
                        ver = str(r.get("version") or "")
                        for v in r.get("vulnerabilities") or []:
                            sev = str(v.get("severity") or "medium").upper()
                            if sev in ("CRITICAL", "HIGH"):
                                retire_hits.append({
                                    "severity": sev,
                                    "component": comp,
                                    "version": ver,
                                    "file": rel,
                                    "summary": str((v.get("identifiers") or {}).get("summary") or "")[:200],
                                })
            except json.JSONDecodeError:
                pass
            res["retire_js"] = {"status": "ok", "high_crit_count": len(retire_hits), "findings": retire_hits[:40]}
        return "js_sca", res or {"status": "skipped_no_js_lockfile"}

    def run_actionlint() -> tuple[str, dict[str, Any]]:
        if not shutil.which("actionlint"):
            return "actionlint", {"status": "not_installed"}
        if not (repo_dir / ".github" / "workflows").exists():
            return "actionlint", {"status": "skipped_no_github_workflows"}
        rc, out, err = _run_cmd(["actionlint", "-format", "{{json .}}"], cwd=repo_dir, timeout=90)
        try:
            items = json.loads(out or "[]")
        except json.JSONDecodeError:
            return "actionlint", {"status": "ok", "count": 0, "findings": []}
        parsed = []
        for x in items or []:
            fp = str(x.get("filepath") or "").lstrip("./")
            parsed.append({
                "kind": str(x.get("kind") or "workflow"),
                "file": f"{repo_name}/{fp}" if fp else f"{repo_name}/.github/workflows",
                "line": int(x.get("line") or 1),
                "message": str(x.get("message") or "")[:220],
            })
        return "actionlint", {"status": "ok", "count": len(parsed), "findings": parsed[:60]}

    def run_hadolint() -> tuple[str, dict[str, Any]]:
        if not shutil.which("hadolint"):
            return "hadolint", {"status": "not_installed"}
        dockerfiles = [
            p for p in repo_dir.rglob("*Dockerfile*")
            if p.is_file() and not _is_test_or_vendor(p.relative_to(repo_dir).as_posix())
        ][:15]
        if not dockerfiles:
            return "hadolint", {"status": "skipped_no_dockerfiles"}
        parsed: list[dict[str, Any]] = []
        for df in dockerfiles:
            _, out, _ = _run_cmd(["hadolint", "-f", "json", str(df)], timeout=30)
            try:
                items = json.loads(out or "[]")
            except json.JSONDecodeError:
                continue
            rel = f"{repo_name}/{df.relative_to(repo_dir).as_posix()}"
            for x in items or []:
                lvl = str(x.get("level") or "").lower()
                if lvl not in ("error", "warning"):
                    continue
                parsed.append({
                    "code": str(x.get("code") or ""),
                    "severity": "HIGH" if lvl == "error" else "MEDIUM",
                    "file": rel,
                    "line": int(x.get("line") or 1),
                    "message": str(x.get("message") or "")[:220],
                })
        return "hadolint", {"status": "ok", "count": len(parsed), "findings": parsed[:50]}

    def run_gosec() -> tuple[str, dict[str, Any]]:
        if not shutil.which("gosec"):
            return "gosec", {"status": "not_installed"}
        if not any(repo_dir.rglob("*.go")):
            return "gosec", {"status": "skipped_no_go"}
        out = scratch_out / "gosec.json"
        _run_cmd(["gosec", "-fmt=json", f"-out={out}", "-quiet", "-no-fail", "./..."], cwd=repo_dir, timeout=180)
        if not out.exists():
            return "gosec", {"status": "skipped_or_no_go_mod", "findings": []}
        try:
            data = json.loads(out.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return "gosec", {"status": "parse_error", "findings": []}
        parsed = []
        for iss in data.get("Issues") or []:
            fp = str(iss.get("file") or "")
            rel = f"{repo_name}/{Path(fp).relative_to(repo_dir).as_posix()}" if str(repo_dir) in fp else f"{repo_name}/{fp.lstrip('./')}"
            if _is_test_or_vendor(rel):
                continue
            sev = str(iss.get("severity") or "MEDIUM").upper()
            if sev in ("HIGH", "MEDIUM"):
                parsed.append({
                    "rule": str(iss.get("rule_id") or ""),
                    "severity": sev,
                    "confidence": str(iss.get("confidence") or ""),
                    "file": rel,
                    "line": int(str(iss.get("line") or "1").split("-")[0] or 1),
                    "message": str(iss.get("details") or "")[:220],
                })
        return "gosec", {"status": "ok", "count": len(parsed), "findings": parsed[:60]}

    def run_bearer() -> tuple[str, dict[str, Any]]:
        if not shutil.which("bearer"):
            return "bearer", {"status": "not_installed"}
        out = scratch_out / "bearer.json"
        _run_cmd(
            [
                "bearer", "scan", str(repo_dir),
                "--format", "json", "--output", str(out),
                "--disable-version-check", "--quiet", "--exit-code", "0",
                "--skip-path", "node_modules,tests,test,__tests__,dist,build,vendor,.venv",
            ],
            timeout=240,
        )
        if not out.exists():
            return "bearer", {"status": "skipped_or_unsupported_lang", "findings": []}
        try:
            data = json.loads(out.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return "bearer", {"status": "parse_error", "findings": []}
        parsed = []
        for sev_key in ("critical", "high"):
            for item in data.get(sev_key) or []:
                fp = str(item.get("filename") or item.get("full_filename") or "")
                rel = f"{repo_name}/{Path(fp).relative_to(repo_dir).as_posix()}" if str(repo_dir) in fp else f"{repo_name}/{fp.lstrip('./')}"
                if _is_test_or_vendor(rel):
                    continue
                parsed.append({
                    "rule": str(item.get("id") or "bearer"),
                    "severity": sev_key.upper(),
                    "file": rel,
                    "line": int(item.get("line_number") or 1),
                    "message": str(item.get("title") or item.get("description") or "")[:240],
                })
        return "bearer", {"status": "ok", "count": len(parsed), "findings": parsed[:80]}

    def run_mcp_analyzer() -> tuple[str, dict[str, Any]]:
        return "mcp_security", scan_mcp_security(repo_dir, repo_name)

    tasks = [
        run_opengrep,
        run_bandit,
        run_trivy,
        run_syft_sbom,
        run_gitleaks,
        run_zizmor,
        run_checkov,
        run_trufflehog,
        run_js_sca,
        run_actionlint,
        run_hadolint,
        run_gosec,
        run_bearer,
        run_mcp_analyzer,
    ]
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futs = {pool.submit(fn): fn.__name__.removeprefix("run_") for fn in tasks}
        for fut in concurrent.futures.as_completed(futs):
            fallback_name = futs[fut]
            try:
                tool_name, result = fut.result()
                scanner_results[tool_name] = result
            except Exception as exc:
                scanner_results[fallback_name] = {"status": "error", "err": f"{type(exc).__name__}: {str(exc)[:220]}"}

    return scanner_results, raw_secrets_to_mask, sbom_artifacts


def _extract_scanner_flagged_files(scan_summary: dict[str, Any]) -> set[str]:
    """Collect relative file paths flagged by Stage 1 scanners so LLM lenses inspect them first."""
    flagged: set[str] = set()
    for sg in (scan_summary.get("semgrep") or {}).get("findings") or []:
        if sg.get("file"):
            flagged.add(str(sg["file"]))
    for bd in (scan_summary.get("bandit") or {}).get("findings") or []:
        if bd.get("file"):
            flagged.add(str(bd["file"]))
    for gl in (scan_summary.get("gitleaks") or {}).get("live_reachable_secrets") or []:
        if gl.get("file"):
            flagged.add(str(gl["file"]))
    for th in (scan_summary.get("trufflehog") or {}).get("redacted_hits") or []:
        if th.get("file"):
            flagged.add(str(th["file"]))
    for mc in (scan_summary.get("trivy") or {}).get("high_crit_misconfigs") or []:
        if mc.get("target"):
            flagged.add(str(mc["target"]))
    for sc in (scan_summary.get("trivy") or {}).get("secrets_redacted") or []:
        if sc.get("target"):
            flagged.add(str(sc["target"]))
    for ck in (scan_summary.get("checkov") or {}).get("findings") or []:
        if ck.get("file"):
            flagged.add(str(ck["file"]).lstrip("/"))
    for br in (scan_summary.get("bearer") or {}).get("findings") or []:
        if br.get("file"):
            flagged.add(str(br["file"]).lstrip("/"))
    for gs in (scan_summary.get("gosec") or {}).get("findings") or []:
        if gs.get("file"):
            flagged.add(str(gs["file"]).lstrip("/"))
    for ms in (scan_summary.get("mcp_security") or {}).get("findings") or []:
        if ms.get("file"):
            flagged.add(str(ms["file"]).lstrip("/"))
    for al in (scan_summary.get("actionlint") or {}).get("findings") or []:
        if al.get("file"):
            flagged.add(str(al["file"]).lstrip("/"))
    for hl in (scan_summary.get("hadolint") or {}).get("findings") or []:
        if hl.get("file"):
            flagged.add(str(hl["file"]).lstrip("/"))
    return flagged


SECURITY_SIGNAL_PATTERNS: tuple[tuple[str, int], ...] = (
    ("<REDACTED_SECRET_", 95),
    ("postMessage", 50),
    ("getUserMedia", 65),
    ("navigator.mediaDevices", 60),
    ("window.location.replace", 55),
    ("window.location.href", 35),
    ("dangerouslySetInnerHTML", 55),
    ("innerHTML", 40),
    ("srcDoc", 45),
    ("allow-same-origin", 55),
    ("sandbox=", 35),
    ("localStorage", 30),
    ("persist:root", 50),
    ("X-API-KEY", 40),
    ("Authorization", 25),
    ("useParams", 45),
    ("queryClient", 45),
    ("staleTime", 45),
    ("logout", 40),
    ("add_header", 55),
    ("X-Robots-Tag", 50),
    ("Content-Security-Policy", 45),
    ("top !== self", 50),
    ("ReactMarkdown", 40),
    ("replaceState", 35),
    ("window.open(", 35),
    ("Environment(", 55),
    ("follow_redirects", 45),
    ("subprocess.", 50),
    ("shell=True", 70),
    ("child_process", 60),
    ("execSync(", 65),
    ("execFile(", 45),
    ("spawn(", 45),
    ("os.system(", 65),
    ("os.popen(", 65),
    ("pickle.loads", 65),
    ("yaml.load(", 55),
    ("tarfile", 50),
    ("vm.runIn", 65),
    ("new Function(", 60),
    ("docker.sock", 75),
    ("dockerode", 55),
    ("$queryRaw", 65),
    ("knex.raw", 60),
    ("ffmpeg", 40),
    ("eval(", 50),
    ("exec(", 45),
    ("mark_safe(", 35),
    ("privileged:", 60),
    ("setMetadata", 60),
    ("CI_MERGE_REQUEST_TARGET_BRANCH_NAME", 65),
    ("kaniko", 50),
    ("GENERATE_SOURCEMAP", 45),
    ("FALLBACK_API_KEY", 75),
    ("whatsapp", 45),
    ("OAuth", 30),
    ("invite", 35),
    ("redirect", 30),
    ("referrer", 30),
    ("securityContext", 40),
    ("pull_request_target", 55),
    ("ANTHROPIC_API_KEY", 45),
    ("OPENAI_API_KEY", 45),
    ("no-sandbox", 50),
    ("safe.directory", 45),
    ("stdio", 40),
    ("mcp", 30),
)

HIGH_VALUE_PATH_HINTS: tuple[str, ...] = (
    "dockerfile",
    "docker-compose",
    "compose.y",
    "nginx.conf",
    ".gitlab-ci.yml",
    ".github/workflows",
    "values.yaml",
    "deployment.yaml",
    "ingress",
    "public/index.html",
    "robots.txt",
    "src/app.",
    "store.ts",
    "request.js",
    "request.ts",
    "auth",
    "apikey",
    "oauth",
    "logout",
    "account",
    "feedback",
    "invite",
    "invitation",
    "bridge",
    "media",
    "mic",
    "frame",
    "paths",
    "sharing",
    "privacy",
    "analytics",
    "browseruse",
    "permission",
    "settings",
    "middleware",
    "webhook",
    "billing",
    "wallet",
    "sandbox",
    "exec",
    "shell",
    "bash",
    "command",
    "runner",
    "worker",
    "tool",
    "mcp",
    "plugin",
    "agent",
    "proxy",
    "fetch",
    "upload",
    "file",
    "router",
    "server",
    "docker",
    "deploy",
    "trpc",
    "graphql",
    "pyproject.toml",
)


def _score_file_security_priority(full_rel: str, rel_posix: str, text: str, flagged_files: set[str]) -> int:
    score = 0
    if full_rel in flagged_files:
        score += 120
    low = rel_posix.lower()
    for hint in HIGH_VALUE_PATH_HINTS:
        if hint in low:
            score += 45
    for token, weight in SECURITY_SIGNAL_PATTERNS:
        if token in text:
            score += weight
    return score


def _build_masked_model_copy_and_map(
    repo_dir: Path,
    model_copy_dir: Path,
    repo_name: str,
    raw_secrets_to_mask: set[str],
    flagged_files: set[str] | None = None,
) -> tuple[dict[str, Any], int]:
    """Copy code into `model_copy/`, mask EVERY secret BEFORE LLMs read a byte, and build signal-ranked repo_map."""
    model_copy_dir.mkdir(parents=True, exist_ok=True)
    flagged = flagged_files or set()
    secret_index: dict[str, str] = {}
    masked_replacements = 0
    sorted_exact = sorted({s for s in raw_secrets_to_mask if len(s) >= 8}, key=len, reverse=True)

    def placeholder_for(secret_value: str) -> str:
        if secret_value not in secret_index:
            secret_index[secret_value] = f"<REDACTED_SECRET_{len(secret_index) + 1}>"
        return secret_index[secret_value]

    lang_loc: Counter[str] = Counter()
    dir_counts: Counter[str] = Counter()
    entrypoints: dict[str, list[tuple[int, str]]] = {
        "routes_and_handlers": [],
        "mcp_and_agent_tools": [],
        "exec_and_sandbox_sinks": [],
        "auth_and_secrets": [],
        "ci_and_containers": [],
    }
    total_files = 0
    total_loc = 0
    all_prod_files: list[str] = []
    surfaces: dict[str, list[tuple[int, str]]] = {
        "auth_and_oauth": [],
        "sharing_and_permissions": [],
        "rce_cmd_deser_sandbox": [],
        "outbound_http_sinks": [],
        "templates_and_exec": [],
        "billing_and_webhooks": [],
        "iac_k8s_ci": [],
        "frontend_client": [],
        "privacy_and_headers": [],
    }

    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build")]
        rel_root = Path(root).relative_to(repo_dir)
        out_root = model_copy_dir / rel_root
        out_root.mkdir(parents=True, exist_ok=True)

        for fname in files:
            src_file = Path(root) / fname
            rel_posix = (rel_root / fname).as_posix()
            full_rel = f"{repo_name}/{rel_posix}"
            ext = src_file.suffix.lower()

            if ext not in TEXT_EXTENSIONS and fname not in ("Dockerfile", "Makefile", "nginx.conf"):
                continue
            try:
                if src_file.stat().st_size > 1_000_000:
                    continue
                text = src_file.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            # Never copy repo agent-config files into LLM-readable model copy
            if fname in AGENT_CONFIG_FILENAMES:
                continue

            # 1. Mask exact Gitleaks/Trivy/TruffleHog hits
            for sec in sorted_exact:
                if sec in text:
                    cnt = text.count(sec)
                    text = text.replace(sec, placeholder_for(sec))
                    masked_replacements += cnt

            # 2. Mask fallback regex secret patterns (including custom YAML *ApiKey literals)
            for pname, pat in SECRET_VALUE_PATTERNS:
                if pname == "yaml_custom_api_key":
                    def _sub_yaml(m: re.Match[str]) -> str:
                        nonlocal masked_replacements
                        val = m.group(2)
                        if "REDACTED" in val or val.startswith("${"):
                            return m.group(0)
                        masked_replacements += 1
                        return f"{m.group(1)}{placeholder_for(val)}{m.group(3)}"
                    text = pat.sub(_sub_yaml, text)
                else:
                    def _sub_plain(m: re.Match[str]) -> str:
                        nonlocal masked_replacements
                        val = m.group(0)
                        if "REDACTED" in val:
                            return val
                        masked_replacements += 1
                        return placeholder_for(val)
                    text = pat.sub(_sub_plain, text)

            # 3. Strip suspicious Unicode prompt-injection chars from model copy
            text = "".join(ch for ch in text if not _is_suspicious_unicode(ch))

            (out_root / fname).write_text(text, encoding="utf-8")

            if _is_test_or_vendor(rel_posix):
                continue

            lines = text.count("\n") + 1
            total_files += 1
            total_loc += lines
            all_prod_files.append(full_rel)
            lang = LANG_BY_EXT.get(ext, "other")
            lang_loc[lang] += lines
            parts_rel = Path(rel_posix).parts
            top_dir = "/".join(parts_rel[:2]) if len(parts_rel) >= 3 else (parts_rel[0] if len(parts_rel) >= 2 else ".")
            dir_counts[f"{repo_name}/{top_dir}"] += 1

            # Surface classification & security-signal priority scoring for targeted lens sharding
            low = rel_posix.lower()
            prio = _score_file_security_priority(full_rel, rel_posix, text, flagged)
            if any(k in text for k in ("@app.", "@router.", "router.get(", "router.post(", "app.get(", "app.post(", "app.use(", "createTRPCRouter", "protectedProcedure", "publicProcedure", "http.HandleFunc", "Route::", "urlpatterns", "FastAPI(", "Hono(")):
                entrypoints["routes_and_handlers"].append((prio + 30, f"{full_rel} ({lines}L)"))
            if any(k in text for k in ("setRequestHandler", "server.tool(", "mcp.tool(", "FastMCP", "callMcpTool", "StdioClientTransport", "StreamableHTTP", "browser_exec", "tool_call", "allowed_tools")):
                entrypoints["mcp_and_agent_tools"].append((prio + 35, f"{full_rel} ({lines}L)"))
            if any(k in text for k in ("child_process", "execSync(", "spawn(", "subprocess.", "shell=True", "os.system(", "eval(", "exec(", "vm.runIn", "pickle.loads", "yaml.load(", "docker.sock", "dockerode", "$queryRaw", "knex.raw", "tarfile.open")):
                entrypoints["exec_and_sandbox_sinks"].append((prio + 40, f"{full_rel} ({lines}L)"))
            if any(k in low for k in ("auth", "oauth", "session", "secret", "token", "middleware", "guard", "permission", "rbac", "pairing", "policy")):
                entrypoints["auth_and_secrets"].append((prio + 25, f"{full_rel} ({lines}L)"))
            if any(k in low for k in (".github/workflows", ".gitlab-ci", "dockerfile", "docker-compose", "compose.y", "helm", "k8s", "nginx", "values.yaml")):
                entrypoints["ci_and_containers"].append((prio + 30, f"{full_rel} ({lines}L)"))
            if any(k in low for k in ("auth", "oauth", "jwt", "login", "logout", "session", "token", "apikey", "account", "user", "whatsapp", "request", "tabaccount", "store", "middleware", "guard", "rbac", "role", "passport", "clerk", "credential", "secret")):
                surfaces["auth_and_oauth"].append((prio, full_rel))
            if any(k in low for k in ("shar", "perm", "site", "artifact", "team", "tenant", "access", "policy", "invite", "invitation", "project", "public", "labpaths", "privacy", "upload", "download", "storage", "bucket", "filesystem", "file", "workspace", "org", "member", "acl")):
                surfaces["sharing_and_permissions"].append((prio, full_rel))
            if any(k in text for k in ("child_process", "execSync(", "execFile(", "spawn(", "shell=True", "os.system(", "os.popen(", "subprocess.", "pickle.loads", "pickle.load(", "yaml.load(", "tarfile", "zipfile", "vm.runIn", "new Function(", "docker.sock", "dockerode", "eval(", "exec(", "Environment(", "render_template_string", "$queryRaw", "knex.raw", "cursor.execute", "pty.", "--no-sandbox")) or any(k in low for k in ("sandbox", "repl", "exec", "shell", "bash", "command", "runner", "worker", "mcp", "tool", "plugin", "docker", "deploy", "browser")):
                surfaces["rce_cmd_deser_sandbox"].append((prio, full_rel))
            if any(k in text for k in ("httpx.Client", "httpx.AsyncClient", "aiohttp", "requests.get", "requests.post", "fetch(", "undici", "node-fetch", "got(", "urllib.request", "axios", "window.location.replace", "useParams", "dns.lookup", "getaddrinfo", "playwright", "DevTools")):
                surfaces["outbound_http_sinks"].append((prio, full_rel))
            if any(k in text for k in ("Environment(", "eval(", "exec(", "subprocess.", "child_process", "ffmpeg", "mark_safe(", "dangerouslySetInnerHTML", "srcDoc", "getUserMedia")):
                surfaces["templates_and_exec"].append((prio, full_rel))
            if any(k in low for k in ("bill", "finance", "stripe", "wallet", "payment", "webhook", "credit", "feedback", "subscription", "quota", "usage")):
                surfaces["billing_and_webhooks"].append((prio, full_rel))
            if any(k in low for k in ("dockerfile", "docker-compose", "compose.y", "chart", "helm", "k8s", "flux", "gcp.yaml", ".github/workflows", ".gitlab-ci", "terraform", "nginx", "ingress", "overlay", "robots.txt", "package.json", "pyproject.toml", "index.html", "deployment.yaml")):
                # Boost canonical IaC/config entrypoints above generated YAML noise
                iac_boost = 100 if any(e in low for e in ("dockerfile", "docker-compose", "compose.y", "nginx.conf", ".gitlab-ci.yml", ".github/workflows", "public/index.html", "robots.txt", "ingress", "deployment.yaml", "values.yaml")) else 0
                surfaces["iac_k8s_ci"].append((prio + iac_boost, full_rel))
            if ext in (".tsx", ".jsx", ".ts", ".js", ".html", ".svelte", ".vue") and (
                prio >= 30
                or any(k in text for k in ("postMessage", "dangerouslySetInnerHTML", "getUserMedia", "window.location", "localStorage", "sandbox", "<iframe", "href=", "queryClient", "ReactMarkdown", "REDACTED_SECRET_", "{@html", "v-html"))
            ):
                surfaces["frontend_client"].append((prio, full_rel))
            if any(k in low for k in ("nginx", "index.html", "robots.txt", "privacy", "analytics", "mixpanel", "posthog", "scrub", "cookie", "cors", "header", "csp", "helmet", "redirect", "invite", "share", "telemetry", "logging")):
                surfaces["privacy_and_headers"].append((prio, full_rel))

    repo_map = {
        "repo": repo_name,
        "production_files": total_files,
        "production_loc": total_loc,
        "languages_loc": dict(lang_loc.most_common(10)),
        "dir_summary": dict(dir_counts.most_common(45)),
        "entrypoints": {
            k: [label for _, label in sorted(v, key=lambda pair: (-pair[0], pair[1]))[:45]]
            for k, v in entrypoints.items()
        },
        "file_index": sorted(all_prod_files)[:3000],
        "surfaces": {
            k: [path for _, path in sorted(v, key=lambda pair: (-pair[0], pair[1]))[:120]]
            for k, v in surfaces.items()
        },
        "unique_secrets_masked": len(secret_index),
        "secret_occurrences_masked": masked_replacements,
    }
    return repo_map, masked_replacements


def run_stage1_intake(
    *,
    repos: list[dict[str, Any]],
    workspace_root: Path,
    egress: EgressTracker,
    budget_cap_usd: float = 80.0,
    allow_local_path: bool = False,
    pr_base_ref: str | None = None,
    include_spdx: bool = False,
) -> dict[str, Any]:
    """Run full Stage 1 intake across 1..N repositories inside RAM/tmpfs."""
    started = time.time()
    clones_dir = workspace_root / "clones"
    scanners_dir = workspace_root / "scanners"
    model_copy_root = workspace_root / "model_copy"
    clones_dir.mkdir(parents=True, exist_ok=True)
    scanners_dir.mkdir(parents=True, exist_ok=True)
    model_copy_root.mkdir(parents=True, exist_ok=True)

    tool_versions, vuln_db_freshness = _collect_tool_versions_and_db_freshness()
    cloned_meta: list[dict[str, Any]] = []
    hygiene_by_repo: dict[str, Any] = {}
    scanners_by_repo: dict[str, Any] = {}
    sboms_by_repo: dict[str, Any] = {}
    repo_maps: list[dict[str, Any]] = []
    pr_changed_all: list[str] = []
    total_secrets_masked = 0
    total_loc = 0

    for spec in repos:
        meta = _clone_single_repo(
            spec,
            clones_dir,
            egress=egress,
            allow_local_path=allow_local_path,
            pr_base_ref=pr_base_ref,
        )
        cloned_meta.append(meta)
        repo_name = meta["name"]
        repo_path = Path(meta["path"])
        pr_changed_all.extend(meta.get("pr_changed_files") or [])

        hygiene_by_repo[repo_name] = _scan_hygiene_and_strip_suppressions(repo_path, repo_name)
        scan_summary, raw_secrets, repo_sboms = _run_all_scanners_on_repo(
            repo_path, repo_name, scanners_dir / repo_name, include_spdx=include_spdx
        )
        scanners_by_repo[repo_name] = scan_summary
        if repo_sboms:
            sboms_by_repo[repo_name] = repo_sboms

        rmap, masked_count = _build_masked_model_copy_and_map(
            repo_path,
            model_copy_root / repo_name,
            repo_name,
            raw_secrets,
            flagged_files=_extract_scanner_flagged_files(scan_summary),
        )
        # Immediately drop raw secret set from RAM
        raw_secrets.clear()
        total_secrets_masked += masked_count
        total_loc += rmap["production_loc"]
        repo_maps.append(rmap)

    # Delete raw unmasked clones immediately so only secret-masked `model_copy/` survives for Stage 2+
    shutil.rmtree(clones_dir, ignore_errors=True)

    # Merge top-level SBOM artifacts (single-repo direct dict or multi-repo map)
    merged_sboms: dict[str, Any] = {}
    if len(sboms_by_repo) == 1:
        merged_sboms = next(iter(sboms_by_repo.values()))
    elif len(sboms_by_repo) > 1:
        merged_sboms = {"by_repo": sboms_by_repo}

    # Pre-flight 3-tier cost estimate
    n_repos = max(1, len(repos))
    if pr_base_ref and pr_changed_all:
        est_min = round(min(budget_cap_usd, 1.2 + 0.5 * n_repos), 2)
        est_max = round(min(budget_cap_usd, 3.5 + 1.5 * n_repos), 2)
    else:
        est_min = round(min(budget_cap_usd, 6.0 + 4.5 * n_repos + (total_loc / 25_000.0) * 3.0), 2)
        est_max = round(min(budget_cap_usd, 14.0 + 9.0 * n_repos + (total_loc / 25_000.0) * 6.0), 2)

    sbom_truncated_any = any(
        bool((s.get("syft_sbom") or {}).get("sbom_truncated"))
        for s in scanners_by_repo.values()
        if isinstance(s, dict)
    )

    return {
        "schema": "flymy.audit-intake.v2",
        "elapsed_seconds": round(time.time() - started, 2),
        "repos": cloned_meta,
        "model_copy_root": str(model_copy_root),
        "total_production_loc": total_loc,
        "secrets_masked_pre_llm": total_secrets_masked,
        "hygiene": hygiene_by_repo,
        "scanners": scanners_by_repo,
        "sbom_artifacts": merged_sboms,
        "sbom_truncated": sbom_truncated_any,
        "tool_versions": tool_versions,
        "vuln_db_freshness": vuln_db_freshness,
        "pr_diff_scope": {
            "enabled": bool(pr_base_ref),
            "base_ref": pr_base_ref,
            "changed_files": pr_changed_all[:200],
        },
        "repo_maps": repo_maps,
        "preflight_cost_estimate_usd": {
            "min": est_min,
            "max": est_max,
            "budget_cap_usd": budget_cap_usd,
        },
    }
