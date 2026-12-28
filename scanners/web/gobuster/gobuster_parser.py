from __future__ import annotations

import re
from typing import Any


_DIR_LINE_RE = re.compile(
    r"^(?P<path>/\S*|\S+)\s+\(Status:\s*(?P<status>\d{3})\)(?:\s*\[Size:\s*(?P<size>\d+)\])?(?:\s*\[-->\s*(?P<redirect>[^\]]+)\])?",
    re.IGNORECASE,
)


def parse_gobuster_output(
    raw_output: str,
    mode: str = "dir",
    target: str = "",
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    discovered_paths: list[str] = []
    status_counts: dict[str, int] = {}

    for raw_line in (raw_output or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("=", "Gobuster", "[+]", "[-]", "Starting", "Finished")):
            continue

        match = _DIR_LINE_RE.match(line)
        if not match:
            continue

        path = match.group("path").strip()
        code = match.group("status")
        size = match.group("size")
        redirect = (match.group("redirect") or "").strip()

        if code == "404":
            continue

        status_counts[code] = status_counts.get(code, 0) + 1
        if path not in discovered_paths:
            discovered_paths.append(path)

        severity = "Info"
        if code in {"200", "204"}:
            severity = "Low"
            if any(k in path.lower() for k in ("admin", "backup", ".git", ".env", "config", "db", "phpmyadmin", "server-status")):
                severity = "High"
        elif code in {"401", "403"}:
            severity = "Medium"

        desc_parts = [f"Mode: {mode}", f"Path: {path}", f"HTTP {code}"]
        if size is not None:
            desc_parts.append(f"Size: {size}B")
        if redirect:
            desc_parts.append(f"Redirect: {redirect}")

        finding_id = f"GOBUSTER-{mode.upper()}-{code}-{re.sub(r'[^A-Za-z0-9]+', '-', path).strip('-') or 'ROOT'}"
        findings.append(
            {
                "finding_id": finding_id,
                "title": f"Discovered {mode.upper()} Endpoint ({code})",
                "severity": severity,
                "url": f"{target.rstrip('/')}{path}" if target.startswith(("http://", "https://")) and path.startswith("/") else path,
                "description": " | ".join(desc_parts),
                "evidence": line,
                "recommendation": "Verify whether this path/endpoint should be publicly reachable or restricted behind authentication/reverse-proxy rules.",
            }
        )

    summary = {
        "total_findings": len(findings),
        "discovered_count": len(discovered_paths),
        "status_counts": status_counts,
        "paths": discovered_paths[:50],
    }
    return findings, summary