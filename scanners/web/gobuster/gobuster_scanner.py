from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import time
from typing import Any
import uuid

from scanners.web.gobuster.gobuster_parser import parse_gobuster_output

REPO_ROOT = Path(__file__).resolve().parents[3]
WORDLIST_DIR = REPO_ROOT / "data" / "wordlists"


class GobusterScanner:
    name = "gobuster"
    display_name = "Gobuster"
    category = "web"
    target_type = "url"
    description = "Fast directory, file, and vhost discovery using Gobuster."
    scan_types = ["dir", "dir_common", "vhost"]
    include_in_pipeline = False
    pipeline_order = 60

    def get_metadata(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "display_name": self.display_name,
            "category": self.category,
            "target_type": self.target_type,
            "description": self.description,
            "scan_types": list(self.scan_types),
            "include_in_pipeline": self.include_in_pipeline,
            "pipeline_order": self.pipeline_order,
        }

    def _resolve_wordlist(self, custom_wordlist: str | None) -> Path:
        WORDLIST_DIR.mkdir(parents=True, exist_ok=True)
        allowed_root = WORDLIST_DIR.resolve()

        if custom_wordlist:
            candidate = Path(custom_wordlist)
            if not candidate.is_absolute():
                candidate = allowed_root / candidate
            resolved = candidate.resolve()
            if not resolved.is_relative_to(allowed_root) or not resolved.is_file():
                raise ValueError("Wordlist must be an existing file inside data/wordlists.")
            return resolved

        for fallback in ("common.txt", "directory-list-2.3-small.txt", "dirbuster-small.txt"):
            path = allowed_root / fallback
            if path.is_file():
                return path

        raise ValueError(f"No wordlist provided and no default wordlist found in {allowed_root}.")

    def scan(self, scan_type: str, target: str, options: dict[str, Any] | None = None) -> dict[str, Any]:
        scan_id = str(uuid.uuid4())
        started = time.time()
        opts = options or {}

        if scan_type not in self.scan_types:
            return {
                "scan_id": scan_id,
                "status": "FAILED",
                "duration": 0.0,
                "summary": {"total_findings": 0},
                "findings": [],
                "raw_output": "",
                "error": f"Unsupported gobuster scan_type '{scan_type}'.",
            }

        binary = shutil.which("gobuster")
        if not binary:
            return {
                "scan_id": scan_id,
                "status": "FAILED",
                "duration": round(time.time() - started, 2),
                "summary": {"total_findings": 0},
                "findings": [],
                "raw_output": "",
                "error": "gobuster binary not found in PATH.",
            }

        try:
            wordlist = self._resolve_wordlist(opts.get("wordlist"))
        except ValueError as exc:
            return {
                "scan_id": scan_id,
                "status": "FAILED",
                "duration": round(time.time() - started, 2),
                "summary": {"total_findings": 0},
                "findings": [],
                "raw_output": "",
                "error": str(exc),
            }

        threads = int(opts.get("threads", 20))
        timeout_sec = int(opts.get("timeout", 60))
        extensions = str(opts.get("extensions", "")).strip()

        mode = "vhost" if scan_type == "vhost" else "dir"
        cmd = [
            binary,
            mode,
            "-u",
            target,
            "-w",
            str(wordlist),
            "-t",
            str(max(1, min(threads, 50))),
            "--no-error",
            "-q",
        ]

        if mode == "dir":
            if scan_type == "dir_common" and not extensions:
                extensions = "php,txt,html,json,bak"
            if extensions:
                cmd.extend(["-x", extensions])
            if opts.get("status_codes"):
                cmd.extend(["-s", str(opts["status_codes"])])
        else:
            cmd.append("--append-domain")

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                check=False,
            )
            duration = round(time.time() - started, 2)
            raw_output = (proc.stdout or "") + (f"\n{proc.stderr}" if proc.stderr else "")
            findings, summary = parse_gobuster_output(proc.stdout or "", mode=mode, target=target)

            status = "COMPLETED" if proc.returncode == 0 else "PARTIAL_COMPLETED"
            error = None if proc.returncode == 0 else (proc.stderr or f"gobuster exited with code {proc.returncode}").strip()

            return {
                "scan_id": scan_id,
                "status": status,
                "duration": duration,
                "summary": summary,
                "findings": findings,
                "raw_output": raw_output.strip(),
                "error": error,
            }
        except subprocess.TimeoutExpired as exc:
            duration = round(time.time() - started, 2)
            partial_stdout = (exc.stdout or b"").decode(errors="ignore") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            findings, summary = parse_gobuster_output(partial_stdout, mode=mode, target=target)
            return {
                "scan_id": scan_id,
                "status": "PARTIAL_TIMEOUT",
                "duration": duration,
                "summary": summary,
                "findings": findings,
                "raw_output": partial_stdout.strip(),
                "error": f"gobuster timed out after {timeout_sec}s; partial results preserved.",
            }
        except Exception as exc:
            return {
                "scan_id": scan_id,
                "status": "FAILED",
                "duration": round(time.time() - started, 2),
                "summary": {"total_findings": 0},
                "findings": [],
                "raw_output": "",
                "error": str(exc),
            }