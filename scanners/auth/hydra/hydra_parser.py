from __future__ import annotations

import re
from typing import Any

HYDRA_LINE_RE = re.compile(
    r"^\[(?P<port>\d+)\]\[(?P<service>[^\]]+)\]\s+host:\s+(?P<host>\S+).*?\blogin:\s+(?P<user>\S+)\s+password:\s+(?P<password>\S+)"
)


def parse_hydra_output(raw_output: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    matched_logins: list[str] = []

    for raw_line in (raw_output or "").splitlines():
        line = raw_line.strip()
        match = HYDRA_LINE_RE.match(line)
        if not match:
            continue

        port = match.group("port")
        service = match.group("service")
        host = match.group("host")
        login = match.group("user")
        password = match.group("password").strip()

        matched_logins.append(f"{service}://{login}@{host}:{port}")
        findings.append(
            {
                "finding_id": f"HYDRA-{service.upper()}-{port}-{re.sub(r'[^A-Za-z0-9]+', '-', login)}",
                "title": f"Valid {service.upper()} Credentials Found",
                "severity": "Critical",
                "target": f"{host}:{port}",
                "description": f"Service: {service} | Port: {port} | Username: {login} | Password verified: {password}",
                "evidence": f"[{port}][{service}] host: {host} login: {login} (password redacted in summary)",
                "recommendation": "Rotate the compromised account credentials immediately, enforce MFA/key-based auth, and add rate-limiting or lockout controls.",
            }
        )

    summary = {
        "total_findings": len(findings),
        "valid_credentials_count": len(findings),
        "accounts": matched_logins[:50],
    }
    return findings, summary