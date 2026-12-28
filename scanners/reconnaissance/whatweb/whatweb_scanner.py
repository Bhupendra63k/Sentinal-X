import json
import re
import shutil
import subprocess
import time
import uuid
from core.base_scanner import BaseScanner
from core.finding import Finding

ANSI_RE = re.compile(r"\\x1b\\[[0-9;]*m")
NOISE_RE = re.compile(
    r"(/usr/lib/ruby/|closed stream \\(IOError\\)|flush_buffer|from /usr/bin/whatweb)",
    re.IGNORECASE,
)


class WhatwebScanner(BaseScanner):
    def __init__(self):
        self.name = "whatweb"
        self.category = "reconnaissance"
        self.target_type = "web"
        self.description = "Web technology and header fingerprinting wrapper."
        self.scan_types = ["default", "passive", "aggressive"]

    def validate_target(self, target: str) -> bool:
        return bool(target and target.strip())

    def _normalize_target(self, target: str) -> str:
        t = (target or "").strip()
        if not t.startswith(("http://", "https://")):
            return f"http://{t}"
        return t

    def _clean_lines(self, raw_text: str) -> list[str]:
        lines = []
        for line in (raw_text or "").splitlines():
            clean = ANSI_RE.sub("", line).strip()
            if not clean or NOISE_RE.search(clean):
                continue
            lines.append(clean)
        return lines

    def _parse_json_entries(self, lines: list[str]) -> list[dict]:
        joined = "\\n".join(lines)
        entries = []

        match = re.search(r"(\\[\\s*\\{.*?\\}\\s*\\])", joined, re.DOTALL)
        if match:
            try:
                parsed = json.loads(match.group(1))
                if isinstance(parsed, list):
                    entries.extend([x for x in parsed if isinstance(x, dict)])
            except Exception:
                pass

        if not entries:
            for line in lines:
                if line.startswith("{") and line.endswith("}"):
                    try:
                        obj = json.loads(line)
                        if isinstance(obj, dict):
                            entries.append(obj)
                    except Exception:
                        continue

        return entries

    def _build_findings(self, lines: list[str], target_url: str) -> list[dict]:
        entries = self._parse_json_entries(lines)
        findings = []
        seen = set()
        idx = 1

        if entries:
            for entry in entries:
                url = entry.get("target") or target_url
                status = entry.get("http_status")
                plugins = entry.get("plugins") if isinstance(entry.get("plugins"), dict) else {}

                parts = []
                if status is not None:
                    parts.append(f"Status: {status}")

                for plugin_name, meta in plugins.items():
                    if not isinstance(meta, dict):
                        continue
                    details = []
                    for key in ("version", "string", "os", "module"):
                        vals = meta.get(key)
                        if isinstance(vals, list):
                            clean_vals = list(dict.fromkeys(str(v).strip() for v in vals if str(v).strip()))
                            if clean_vals:
                                details.append(f"{key}={', '.join(clean_vals)}")
                    if details:
                        parts.append(f"{plugin_name} [{'; '.join(details)}]")
                    else:
                        parts.append(plugin_name)

                if not parts:
                    continue

                title = f"{url} ({status})" if status is not None else url
                desc = " | ".join(parts)
                key = (title.lower(), desc.lower())
                if key in seen:
                    continue
                seen.add(key)

                findings.append(
                    Finding(
                        finding_id=f"WHATWEB-{idx}",
                        scanner=self.name,
                        target=url,
                        title=title,
                        severity="Info",
                        description=desc,
                        recommendation="Review exposed server headers, cookies, and technology signatures.",
                    ).to_dict()
                )
                idx += 1
            return findings

        for line in lines:
            if line.lower().startswith("error opening:"):
                continue
            match = re.match(r"^(https?://\\S+)\\s+\\[(\\d+(?:\\s+[^\\]]+)?)\\]\\s*(.*)$", line)
            if match:
                url, status_text, rest = match.groups()
                status_code = status_text.split()[0]
                title = f"{url} ({status_code})"
                desc = rest.strip()
            else:
                url = target_url
                title = f"{target_url} (Info)"
                desc = line

            if not desc:
                continue

            key = (title.lower(), desc.lower())
            if key in seen:
                continue
            seen.add(key)

            findings.append(
                Finding(
                    finding_id=f"WHATWEB-{idx}",
                    scanner=self.name,
                    target=url,
                    title=title,
                    severity="Info",
                    description=desc,
                    recommendation="Review exposed server headers, cookies, and technology signatures.",
                ).to_dict()
            )
            idx += 1

        return findings

    def scan(self, scan_type: str, target: str, **kwargs) -> dict:
        normalized_type = (scan_type or "default").strip().lower()
        if normalized_type == "default":
            normalized_type = "passive"

        scan_id = str(uuid.uuid4())
        target_url = self._normalize_target(target)
        binary = shutil.which("whatweb")

        if not binary:
            return {
                "scan_id": scan_id,
                "status": "FAILED",
                "target": target_url,
                "duration": 0.0,
                "summary": {"total_findings": 0},
                "findings": [],
                "error": "whatweb binary not found in system PATH.",
            }

        agg_level = "3" if normalized_type == "aggressive" else "1"
        cmd = [binary, f"-a{agg_level}", "--log-json=-", target_url]

        start = time.time()
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            duration = round(time.time() - start, 2)
            combined = "\\n".join(p for p in (res.stdout, res.stderr) if p)
            lines = self._clean_lines(combined)
            findings = self._build_findings(lines, target_url)

            return {
                "scan_id": scan_id,
                "status": "COMPLETED",
                "target": target_url,
                "duration": duration,
                "summary": {"total_findings": len(findings)},
                "findings": findings,
                "error": None,
            }
        except Exception as e:
            duration = round(time.time() - start, 2)
            return {
                "scan_id": scan_id,
                "status": "FAILED",
                "target": target_url,
                "duration": duration,
                "summary": {"total_findings": 0},
                "findings": [],
                "error": str(e),
            }

    def execute(self, target: str, scan_type: str = "default", options: dict = None) -> dict:
        return self.scan(scan_type=scan_type, target=target, **(options or {}))