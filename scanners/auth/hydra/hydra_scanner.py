from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import time
from typing import Any
import uuid

from scanners.auth.hydra.hydra_parser import parse_hydra_output

REPO_ROOT = Path(__file__).resolve().parents[3]
WORDLIST_DIR = REPO_ROOT / "data" / "wordlists"
DEFAULT_USERLIST="users.txt"
DEFAULT_PASSLIST="passwords.txt"


class HydraScanner:
    name = "hydra"
    display_name = "THC-Hydra"
    category = "auth"
    target_type = "host"
    description = "Opt-in network login testing (SSH, FTP, HTTP-form, SMB) for authorized lab targets."
    scan_types = ["ssh", "ftp", "smb", "http_form"]
    include_in_pipeline = False
    pipeline_order = 80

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

    def _resolve_list(self, value: str | None, label: str, default_name: str) -> Path:
        WORDLIST_DIR.mkdir(parents=True, exist_ok=True)
        root = WORDLIST_DIR.resolve()

        raw = (value or "").strip() or default_name
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = root / candidate

        resolved = candidate.resolve()
        if not resolved.is_relative_to(root) or not resolved.is_file():
            raise ValueError(
                f"'{label}' must be an existing file inside data/wordlists (default: '{default_name}')."
            )
        return resolved

    def scan(self, scan_type: str, target: str, options: dict[str, Any] | None = None) -> dict[str, Any]:
        scan_id = str(uuid.uuid4())
        started = time.time()
        opts = options or {}
        try:
            user_file = self._resolve_list(opts.get("userlist"), "userlist", DEFAULT_USERLIST)
            pass_file = self._resolve_list(opts.get("passlist"), "passlist", DEFAULT_PASSLIST)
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

        if not opts.get("confirm_lab_scope"):
            return {
                "scan_id": scan_id,
                "status": "FAILED",
                "duration": 0.0,
                "summary": {"total_findings": 0},
                "findings": [],
                "raw_output": "",
                "error": "Hydra requires options.confirm_lab_scope=true before running.",
            }

        service_map = {
            "ssh": "ssh",
            "ftp": "ftp",
            "smb": "smb",
            "http_form": "http-post-form",
        }
        service = service_map.get(scan_type)
        if not service:
            return {
                "scan_id": scan_id,
                "status": "FAILED",
                "duration": 0.0,
                "summary": {"total_findings": 0},
                "findings": [],
                "raw_output": "",
                "error": f"Unsupported hydra scan_type '{scan_type}'.",
            }

        binary = shutil.which("hydra")
        if not binary:
            return {
                "scan_id": scan_id,
                "status": "FAILED",
                "duration": round(time.time() - started, 2),
                "summary": {"total_findings": 0},
                "findings": [],
                "raw_output": "",
                "error": "hydra binary not found in PATH.",
            }

        tasks = max(1, min(int(opts.get("tasks", 4)), 8))
        timeout_sec = int(opts.get("timeout", 60))
        port = opts.get("port")

        cmd = [
            binary,
            "-L",
            str(user_file),
            "-P",
            str(pass_file),
            "-t",
            str(tasks),
            "-f",
            "-I",
        ]
        if port:
            cmd.extend(["-s", str(int(port))])

        legacy_ssh_mac = bool(opts.get("legacy_ssh_mac")) if scan_type == "ssh" else False
        env = os.environ.copy()
        if legacy_ssh_mac:
            # Scoped only to this lab subprocess run; never modifies system OpenSSH/libssh defaults.
            env["HYDRA_SSH_MAC"] = "hmac-sha1,hmac-md5,umac-64@openssh.com"

        if service == "http-post-form":
            form_path = str(opts.get("form_path", "/login")).strip()
            form_body = str(opts.get("form_body", "user=^USER^&pass=^PASS^")).strip()
            fail_marker = str(opts.get("fail_marker", "Invalid")).strip()
            cmd.extend([target, service, f"{form_path}:{form_body}:{fail_marker}"])
        else:
            cmd.extend([target, service])

        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec, check=False, env=env)
            duration = round(time.time() - started, 2)
            raw_output = (proc.stdout or "") + (f"\n{proc.stderr}" if proc.stderr else "")
            findings, summary = parse_hydra_output(proc.stdout or "")
            return {
                "scan_id": scan_id,
                "status": "COMPLETED" if proc.returncode in {0, 1} else "PARTIAL_COMPLETED",
                "duration": duration,
                "summary": summary,
                "findings": findings,
                "raw_output": raw_output.strip(),
                "error": None if proc.returncode in {0, 1} else (proc.stderr or f"hydra exited with code {proc.returncode}").strip(),
            }
        except subprocess.TimeoutExpired as exc:
            duration = round(time.time() - started, 2)
            partial = (exc.stdout or b"").decode(errors="ignore") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            findings, summary = parse_hydra_output(partial)
            return {
                "scan_id": scan_id,
                "status": "PARTIAL_TIMEOUT",
                "duration": duration,
                "summary": summary,
                "findings": findings,
                "raw_output": partial.strip(),
                "error": f"hydra timed out after {timeout_sec}s; partial results preserved.",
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