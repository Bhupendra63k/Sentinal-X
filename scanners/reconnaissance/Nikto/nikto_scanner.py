import socket
import subprocess
import uuid
from urllib.parse import urlparse
from .finding_converter import NiktoFindingConverter
from .parser import NiktoParser


class NiktoScanner:
    def __init__(self):
        self.name = "nikto"
        self.parser = NiktoParser()
        self.finding_converter = NiktoFindingConverter()

        # Standard Nikto CLI arguments
        # -maxtime requires time suffix (e.g., '120s' or '2m')
        self.scan_commands = {
            "basic": ["-ask", "no", "-maxtime", "120s", "-h"],
            "ssl": ["-ask", "no", "-ssl", "-maxtime", "120s", "-h"],
            "redirects": ["-ask", "no", "-followredirects", "-maxtime", "120s", "-h"],
            "info": ["-ask", "no", "-Tuning", "1,2,3,b", "-maxtime", "120s", "-h"],
            "injection": ["-ask", "no", "-Tuning", "4", "-maxtime", "120s", "-h"],
        }

    def _is_port_open(self, host: str, port: int, timeout: float = 1.5) -> bool:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except OSError:
            return False

    def _parse_ports(self, port_input, parsed_port: int | None) -> list[int]:
        if port_input is not None and str(port_input).strip() != "":
            ports = []
            for chunk in str(port_input).split(","):
                p_str = chunk.strip()
                if not p_str:
                    continue
                p_num = int(p_str)
                if 1 <= p_num <= 65535 and p_num not in ports:
                    ports.append(p_num)
            return ports

        if parsed_port is not None:
            return [int(parsed_port)]

        return []

    def _clean_findings(self, findings: list) -> tuple[list, bool]:
        cleaned = []
        hit_maxtime = False
        for item in findings:
            if not isinstance(item, dict):
                cleaned.append(item)
                continue
            desc = str(item.get("description", ""))
            if "host maximum execution time" in desc.lower():
                hit_maxtime = True
                continue
            if "items reported on the remote host" in desc.lower():
                continue
            cleaned.append(item)
        return cleaned, hit_maxtime

    def _run_single_port(
        self, scan_type: str, target: str, host: str, port: int, use_ssl: bool, scan_id: str
    ) -> dict:
        flags = list(self.scan_commands[scan_type])
        if (use_ssl or port == 443 or scan_type == "ssl") and "-ssl" not in flags:
            h_index = flags.index("-h")
            flags.insert(h_index, "-ssl")

        command = ["nikto"] + flags + [host, "-p", str(port)]
        collected_stdout = []
        collected_stderr = []

        try:
            process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1
            )

            if process.stdout:
                for line in iter(process.stdout.readline, ""):
                    collected_stdout.append(line)
                    clean_line = line.strip()
                    if clean_line and clean_line.startswith("+"):
                        print(f"[*] [{port}] {clean_line}", flush=True)

            process.wait(timeout=140)
            if process.stderr:
                stderr_data = process.stderr.read()
                if stderr_data:
                    collected_stderr.append(stderr_data)

        except FileNotFoundError:
            return {
                "scan_id": scan_id,
                "scanner": self.name,
                "scan_type": scan_type,
                "port": str(port),
                "status": "FAILED",
                "findings": [],
                "server_notes": [],
                "duration": None,
                "error": "Nikto is not installed or not found in system PATH."
            }

        except subprocess.TimeoutExpired:
            process.kill()
            raw_output = "".join(collected_stdout)
            parsed_result = self.parser.parse(raw_output, target)
            raw_converted = self.finding_converter.convert(parsed_result.get("raw_findings", []))
            findings, _ = self._clean_findings(raw_converted)

            if findings or "+ Target IP:" in raw_output:
                return {
                    "scan_id": scan_id,
                    "scanner": self.name,
                    "scan_type": scan_type,
                    "port": str(port),
                    "status": "PARTIAL_TIMEOUT",
                    "duration": 120.0,
                    "ip_address": parsed_result.get("ip_address"),
                    "server": parsed_result.get("server"),
                    "findings": findings,
                    "server_notes": parsed_result.get("server_notes", []),
                    "error": f"Scan on port {port} hit the time limit; returning partial findings."
                }
            return {
                "scan_id": scan_id,
                "scanner": self.name,
                "scan_type": scan_type,
                "port": str(port),
                "status": "FAILED",
                "findings": [],
                "server_notes": [],
                "duration": None,
                "error": f"Nikto scan on port {port} timed out."
            }

        except Exception as exc:
            return {
                "scan_id": scan_id,
                "scanner": self.name,
                "scan_type": scan_type,
                "port": str(port),
                "status": "FAILED",
                "findings": [],
                "server_notes": [],
                "duration": None,
                "error": f"Nikto execution failed on port {port}: {exc}"
            }

        full_stdout = "".join(collected_stdout)
        full_stderr = "".join(collected_stderr)

        if "requires a value" in full_stdout or "Unknown option" in full_stdout:
            error_line = next(
                (
                    line.strip()
                    for line in full_stdout.splitlines()
                    if "requires a value" in line or "Unknown option" in line
                ),
                "Invalid Nikto CLI parameters."
            )
            return {
                "scan_id": scan_id,
                "scanner": self.name,
                "scan_type": scan_type,
                "port": str(port),
                "status": "FAILED",
                "findings": [],
                "server_notes": [],
                "duration": None,
                "error": error_line
            }

        if "[FAIL]" in full_stdout or "0 host(s) tested" in full_stdout:
            error_line = next(
                (
                    line.replace("+ [FAIL] ", "").strip()
                    for line in full_stdout.splitlines()
                    if "[FAIL]" in line or "ERROR:" in line
                ),
                f"Could not connect to {host}:{port}."
            )
            return {
                "scan_id": scan_id,
                "scanner": self.name,
                "scan_type": scan_type,
                "port": str(port),
                "status": "FAILED",
                "findings": [],
                "server_notes": [],
                "duration": None,
                "error": error_line
            }

        if process.returncode != 0 and "+ Target IP:" not in full_stdout:
            return {
                "scan_id": scan_id,
                "scanner": self.name,
                "scan_type": scan_type,
                "port": str(port),
                "status": "FAILED",
                "findings": [],
                "server_notes": [],
                "duration": None,
                "error": full_stderr.strip() or full_stdout.strip() or f"Nikto exited with an error on port {port}."
            }

        parsed_result = self.parser.parse(full_stdout, target)
        converted = self.finding_converter.convert(parsed_result.get("raw_findings", []))
        findings, hit_maxtime = self._clean_findings(converted)

        scheme_prefix = "https" if (use_ssl or port == 443 or scan_type == "ssl") else "http"
        for f in findings:
            if isinstance(f, dict) and str(f.get("url", "/")).startswith("/"):
                f["url"] = f"{scheme_prefix}://{host}:{port}{f['url']}"

        status = "PARTIAL_TIMEOUT" if hit_maxtime else "COMPLETED"
        err_msg = f"Port {port} reached Nikto 120s max execution time." if hit_maxtime else None

        return {
            "scan_id": scan_id,
            "scanner": self.name,
            "scan_type": scan_type,
            "port": str(port),
            "status": status,
            "duration": parsed_result.get("duration"),
            "ip_address": parsed_result.get("ip_address"),
            "server": parsed_result.get("server"),
            "findings": findings,
            "server_notes": parsed_result.get("server_notes", []),
            "error": err_msg
        }

    def scan(self, scan_type: str, target: str, port: int | str | None = None) -> dict:
        scan_id = str(uuid.uuid4())

        if scan_type not in self.scan_commands:
            return {
                "scan_id": scan_id,
                "scanner": self.name,
                "scan_type": scan_type,
                "target": target,
                "status": "FAILED",
                "findings": [],
                "error": f"Invalid Nikto scan type: {scan_type}"
            }

        has_scheme = "://" in target
        parsed_url = urlparse(target if has_scheme else f"http://{target}")
        host = parsed_url.hostname or target.strip()

        try:
            custom_ports = self._parse_ports(port, parsed_url.port)
        except ValueError:
            return {
                "scan_id": scan_id,
                "scanner": self.name,
                "scan_type": scan_type,
                "target": target,
                "status": "FAILED",
                "findings": [],
                "error": f"Invalid port value: '{port}'."
            }

        if custom_ports:
            candidates = [
                (p_num, (parsed_url.scheme == "https") or (p_num == 443) or (scan_type == "ssl"))
                for p_num in custom_ports
            ]
        else:
            candidates = [(80, False), (443, True)]

        all_findings = []
        all_notes = []
        port_results = {}
        ip_addr = None
        servers = []
        total_duration = 0.0
        has_duration = False

        for p_num, is_https in candidates:
            if not self._is_port_open(host, p_num):
                port_results[str(p_num)] = {
                    "status": "CLOSED",
                    "error": f"Port {p_num} is closed or unreachable."
                }
                continue

            sub = self._run_single_port(scan_type, target, host, p_num, is_https, scan_id)
            port_results[str(p_num)] = {
                "status": sub["status"],
                "findings_count": len(sub.get("findings", [])),
                "error": sub.get("error")
            }
            if sub.get("ip_address") and not ip_addr:
                ip_addr = sub["ip_address"]
            if sub.get("server"):
                servers.append(f"{p_num}: {sub['server']}")
            if isinstance(sub.get("duration"), (int, float)):
                total_duration += sub["duration"]
                has_duration = True
            all_findings.extend(sub.get("findings", []))
            for note in sub.get("server_notes", []):
                tagged = f"[port {p_num}] {note}"
                if tagged not in all_notes:
                    all_notes.append(tagged)

        completed_any = any(v["status"] in ("COMPLETED", "PARTIAL_TIMEOUT") for v in port_results.values())
        errors = [f"Port {p}: {info['error']}" for p, info in port_results.items() if info.get("error")]

        return {
            "scan_id": scan_id,
            "scanner": self.name,
            "scan_type": scan_type,
            "status": "COMPLETED" if completed_any else "FAILED",
            "target": target,
            "duration": round(total_duration, 2) if has_duration else None,
            "summary": {
                "ip_address": ip_addr,
                "ports": port_results,
                "server": " | ".join(servers) if servers else None,
                "total_findings": len(all_findings)
            },
            "findings": all_findings,
            "server_notes": all_notes,
            "error": " ; ".join(errors) if (errors and not completed_any) else None
        }


if __name__ == "__main__":
    scanner = NiktoScanner()
    result = scanner.scan("basic", "http://127.0.0.1:8000")
    print("\n--- FINAL NIKTO RESULT ---")
    print(result)
    print("--- END RESULT ---")