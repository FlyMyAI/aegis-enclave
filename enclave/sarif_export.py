"""SARIF 2.1.0 Exporter for FlyMy Aegis v3.0 (GitHub Code Scanning / GitLab SAST compatible)."""

from __future__ import annotations

import re
from typing import Any

from . import ENGINE_VERSION

_SEV_TO_SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}

_SEV_TO_SEC_SCORE = {
    "CRITICAL": "9.5",
    "HIGH": "8.0",
    "MEDIUM": "5.5",
    "LOW": "3.0",
    "INFO": "1.0",
}


def _slug_rule_id(finding: dict[str, Any], idx: int) -> str:
    raw = str(finding.get("id") or finding.get("lens") or f"aegis-finding-{idx}")
    # Normalize per-instance suffix like SAST-SG-12 -> SAST-SG or keep clean lens rule id
    base = re.sub(r"-\d+$", "", raw)
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", base).strip("-")
    return f"AEGIS/{slug}" if slug else f"AEGIS/finding-{idx}"


def build_sarif_report(
    *,
    intake: dict[str, Any],
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    """Generate a standards-compliant SARIF 2.1.0 document from confirmed Aegis findings."""
    repos = intake.get("repos") or []
    single_repo_prefix = f"{repos[0]['name']}/" if len(repos) == 1 and repos[0].get("name") else ""

    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for idx, f in enumerate(findings, 1):
        sev = str(f.get("severity") or "MEDIUM").upper()
        rule_id = _slug_rule_id(f, idx)
        title = str(f.get("title") or "Security finding")[:200]
        evidence = str(f.get("evidence") or "").strip()
        fix = str(f.get("fix") or "").strip()
        validator_reason = str(f.get("validator_reason") or "").strip()

        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": re.sub(r"[^A-Za-z0-9]+", "", rule_id)[:64] or f"AegisRule{idx}",
                "shortDescription": {"text": title[:140]},
                "fullDescription": {"text": (evidence or title)[:500]},
                "help": {"text": fix or "Apply defense-in-depth remediation verified by FlyMy Aegis."},
                "properties": {
                    "security-severity": _SEV_TO_SEC_SCORE.get(sev, "5.0"),
                    "tags": ["security", "flymy-aegis", str(f.get("lens") or "audit")],
                },
            }

        rel_file = str(f.get("file") or "unknown").strip()
        if single_repo_prefix and rel_file.startswith(single_repo_prefix):
            uri = rel_file[len(single_repo_prefix) :]
        else:
            uri = rel_file
        line = max(1, int(f.get("line") or 1))

        msg_parts = [title]
        if evidence:
            msg_parts.append(f"Evidence: {evidence[:500]}")
        if validator_reason:
            msg_parts.append(f"Cross-family validation: {validator_reason[:300]}")
        if fix:
            msg_parts.append(f"Remediation: {fix[:350]}")

        props: dict[str, Any] = {
            "severity": sev,
            "finder": f.get("finder_model") or f.get("finder_family") or "scanner",
            "validator": f.get("validator_model"),
            "lens": f.get("lens"),
        }
        if f.get("patch_diff"):
            props["patch_diff"] = str(f["patch_diff"])[:2500]
        if f.get("related_files"):
            props["related_files"] = list(f["related_files"])[:8]

        results.append(
            {
                "ruleId": rule_id,
                "level": _SEV_TO_SARIF_LEVEL.get(sev, "warning"),
                "message": {"text": " | ".join(msg_parts)},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": line},
                        }
                    }
                ],
                "properties": props,
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "FlyMy Aegis",
                        "version": ENGINE_VERSION,
                        "informationUri": "https://flymy.ai/mcp/flymy-aegis",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
