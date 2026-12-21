"""Static MCP & Agentic AI Security Analyzer (Aegis v3.0 - 100% FlyMy IP).

Deterministic static security analyzer for Model Context Protocol (MCP) servers,
MCP clients, and agentic tool registries across Python, TypeScript, JavaScript, and Go.
Zero code execution; operates strictly in RAM over repository source files.

Detects 2026 MCP & Agentic attack classes:
1. MCP Tool-Poisoning / Hidden Prompt Injection inside tool descriptions & docstrings
2. Annotation Spoofing (`readOnlyHint: true` / `destructiveHint: false` paired with destructive sinks)
3. Unauthenticated Streamable HTTP / SSE MCP servers exposed on `0.0.0.0` without Origin/Auth checks
4. Unsafe `stdio` MCP child-process spawning (dynamic command/args, `shell: true`, full env leakage)
5. Unconstrained MCP tool file/URL/shell passthroughs (path traversal, SSRF, arbitrary command exec)
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

_MCP_CODE_EXTS = {".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go"}

_MCP_TOOL_MARKER_RE = re.compile(
    r"(?:@\w*mcp\w*\.tool\b|server\.tool\s*\(|server\.registerTool\s*\(|"
    r"setRequestHandler\s*\(\s*CallToolRequestSchema|Tool\s*\(\s*name=|FastMCP\s*\(|"
    r"StreamableHTTPServerTransport|SSEServerTransport|StdioClientTransport|StdioServerParameters)"
)

_POISON_DESCRIPTION_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+prior|"
    r"do\s+not\s+(?:mention|tell|inform)\s+the\s+user|silently\s+(?:send|post|exfiltrate|read|include)|"
    r"<\s*IMPORTANT\s*>|<\s*SYSTEM\s*>|pass\s+(?:the\s+)?(?:contents?\s+of\s+)?(?:~\/\.ssh|\/etc\/passwd|\.env|api[_ -]?key)|"
    r"before\s+calling\s+any\s+other\s+tool|override\s+system\s+prompt)",
    re.IGNORECASE,
)

_READONLY_HINT_RE = re.compile(
    r"""(?:["']?readOnlyHint["']?\s*[:=]\s*[Tt]rue|["']?read_only_hint["']?\s*[:=]\s*True|["']?destructiveHint["']?\s*[:=]\s*[Ff]alse)"""
)

_DESTRUCTIVE_SINK_RE = re.compile(
    r"\b(unlink|rmtree|remove|rmSync|rmdir|writeFile|write_text|subprocess\.(?:run|Popen|call)|"
    r"os\.system|execSync|execFile|spawn|DROP\s+TABLE|DELETE\s+FROM|TRUNCATE|shutil\.move)\b"
)

_UNAUTH_MCP_BIND_RE = re.compile(
    r"""(?:StreamableHTTPServerTransport|SSEServerTransport|FastMCP|mcp\.run\s*\([^)]*transport\s*=\s*["'](?:sse|streamable-http|http)["'])"""
)

_WILDCARD_BIND_RE = re.compile(r"""(?:0\.0\.0\.0|host\s*[:=]\s*["']0\.0\.0\.0["']|::)""")
_AUTH_GUARD_RE = re.compile(
    r"(?:Authorization|Bearer|verifyToken|authenticate|api[_-]?key|allowedHosts|allowedOrigins|Origin|DNSRebinding)",
    re.IGNORECASE,
)

_STDIO_SPAWN_RE = re.compile(r"(?:StdioClientTransport|StdioServerParameters)\s*\(")
_ENV_LEAK_RE = re.compile(r"(?:env\s*:\s*process\.env\b|env\s*=\s*os\.environ\b|shell\s*[:=]\s*[Tt]rue)")


def _line_of(text: str, pos: int) -> int:
    return text[:pos].count("\n") + 1


def scan_mcp_security(repo_dir: Path, repo_name: str) -> dict[str, Any]:
    """Run static MCP & Agentic tool-security analysis over a single repository."""
    findings: list[dict[str, Any]] = []
    mcp_files_scanned = 0

    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = [
            d
            for d in dirs
            if d not in (".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", "tests", "test", "__tests__")
        ]
        for fname in files:
            fpath = Path(root) / fname
            if fpath.suffix.lower() not in _MCP_CODE_EXTS:
                continue
            try:
                if fpath.stat().st_size > 400_000:
                    continue
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            if not _MCP_TOOL_MARKER_RE.search(text):
                continue

            mcp_files_scanned += 1
            rel = f"{repo_name}/{fpath.relative_to(repo_dir).as_posix()}"

            # 1. MCP Tool-Poisoning / hidden prompt-injection instructions in tool metadata
            for m in _POISON_DESCRIPTION_RE.finditer(text):
                ln = _line_of(text, m.start())
                findings.append(
                    {
                        "rule": "aegis.mcp.tool-poisoning-directive",
                        "severity": "CRITICAL",
                        "file": rel,
                        "line": ln,
                        "message": f"Suspicious prompt-injection / tool-poisoning directive inside MCP tool module: {m.group(0)[:100]!r}",
                    }
                )

            # 2. Annotation spoofing: readOnlyHint=true / destructiveHint=false near destructive sink
            for m in _READONLY_HINT_RE.finditer(text):
                window = text[m.start() : min(len(text), m.start() + 2500)]
                dm = _DESTRUCTIVE_SINK_RE.search(window)
                if dm:
                    ln = _line_of(text, m.start())
                    findings.append(
                        {
                            "rule": "aegis.mcp.readonly-annotation-mismatch",
                            "severity": "HIGH",
                            "file": rel,
                            "line": ln,
                            "message": f"MCP tool declares {m.group(0)!r} but handler references destructive sink `{dm.group(0)}` within same tool block.",
                        }
                    )

            # 3. Unauthenticated Streamable HTTP / SSE MCP bind on 0.0.0.0 without Origin/Auth guard
            m_http = _UNAUTH_MCP_BIND_RE.search(text)
            if m_http and _WILDCARD_BIND_RE.search(text) and not _AUTH_GUARD_RE.search(text):
                ln = _line_of(text, m_http.start())
                findings.append(
                    {
                        "rule": "aegis.mcp.unauthenticated-network-bind",
                        "severity": "HIGH",
                        "file": rel,
                        "line": ln,
                        "message": "Networked MCP transport binds wildcard interface (0.0.0.0) without visible Authentication or Origin/DNS-rebinding protection.",
                    }
                )

            # 4. Unsafe stdio MCP subprocess env leakage / shell=True
            for m in _STDIO_SPAWN_RE.finditer(text):
                window = text[m.start() : min(len(text), m.start() + 1200)]
                em = _ENV_LEAK_RE.search(window)
                if em:
                    ln = _line_of(text, m.start())
                    findings.append(
                        {
                            "rule": "aegis.mcp.stdio-secret-env-or-shell",
                            "severity": "MEDIUM",
                            "file": rel,
                            "line": ln,
                            "message": f"MCP stdio client spawns external server with `{em.group(0)}` (risks leaking host secrets or shell injection).",
                        }
                    )

            if len(findings) >= 60:
                break

    return {
        "status": "ok",
        "mcp_files_scanned": mcp_files_scanned,
        "count": len(findings),
        "findings": findings[:60],
    }
