import subprocess
import time
import uuid
from urllib.parse import urlparse

try:
    from .parser import NucleiParser
except (ImportError, ValueError):
    from parser import NucleiParser

class NucleiScanner:
    def __init__(self):
        self.name = "nuclei"
        self.parser = NucleiParser()
        self.scan_commands = {
            "default": ["-tags", "tech,ssl", "-silent", "-jsonl"],
            "cve": ["-tags", "cve", "-silent", "-jsonl"],
            "misconfig": ["-tags", "misconfig", "-silent", "-jsonl"],
            "exposures": ["-tags", "exposure", "-silent", "-jsonl"],
        }
    def _build_target_url(self, target: str, port: int | str | None = None) -> str:
        raw = target.strip()
        has_scheme = "://" in raw
        parsed = urlparse(raw if has_scheme else f"http://{raw}")
        host = parsed.hostname or raw

        chosen_port = None
        if port is not None and str(port).strip() != "":
            p_num = int(str(port).strip())
            if not (1 <= p_num <= 65535):
                raise ValueError("Port out of range")
            chosen_port = p_num
        elif parsed.port is not None:
            chosen_port = parsed.port

        if has_scheme and parsed.scheme in ("http", "https"):
            scheme = parsed.scheme
        elif chosen_port == 443:
            scheme = "https"
        else:
            scheme = "http"

        if chosen_port is not None:
            return f"{scheme}://{host}:{chosen_port}"
        return f"{scheme}://{host}"

    def scan(self, scan_type: str, target: str, port: int | str | None = None) -> dict:
        scan_id = str(uuid.uuid4())

        if scan_type not in self.scan_commands:
            return {
                "scan_id": scan_id,
                "status": "FAILED",
                "findings": [],
                "error": f"Invalid Nuclei scan type: {scan_type}",
            }
        try:
            target_url=self._build_target_url(target, port)
        except ValueError:
            return {
                "scan_id": scan_id,
                "status": "FAILED",
                "findings": [],
                "error": f"Invalid port number: {port}",
            }
        command = ["nuclei", "-u", target_url] + self.scan_commands[scan_type]
        collected_stdout = []
        collected_stderr = []
        start_time = time.time()

        try:
            process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )

            if process.stdout:
                for line in iter(process.stdout.readline, ""):
                    collected_stdout.append(line)
                    clean = line.strip()
                    if clean.startswith("{"):
                        print("[*] [Nuclei] Matched finding", flush=True)

            process.wait(timeout=300)
            if process.stderr:
                collected_stderr.append(process.stderr.read())

        except FileNotFoundError:
            return {
                "scan_id": scan_id,
                "status": "FAILED",
                "findings": [],
                "error": "Nuclei binary not found in system PATH.",
            }
        except subprocess.TimeoutExpired:
            process.kill()
            duration = round(time.time() - start_time, 2)
            raw_output = "".join(collected_stdout)
            partial_findings = self.parser.parse(raw_output, target_url)
            if partial_findings:
                return {
                "scan_id": scan_id,
                "status": "PARTIAL_TIMEOUT",
                "duration": duration,
                "summary": {
                    "target_url": target_url,
                    "total_findings": len(partial_findings),
                },
                "findings": partial_findings,
                "error": "Nuclei scan timed out after 300 seconds.",
            }
            return {
                "scan_id": scan_id,
                "status": "FAILED",
                "duration": duration,
                "findings": [],
                "error": "Nuclei scan timed out after 300 seconds.",
            }
        except Exception as exc:
            duration = round(time.time() - start_time, 2)
            return {
                "scan_id": scan_id,
                "scanner": self.name,
                "scan_type": scan_type,
                "target": target,
                "status": "FAILED",
                "duration": duration,
                "findings": [],
                "error": f"Nuclei execution failed: {exc}",
            }

        duration = round(time.time() - start_time, 2)
        raw_output = "".join(collected_stdout)
        findings = self.parser.parse(raw_output, target_url)
        stderr_output = "".join(collected_stderr)
        if process.returncode != 0 and not findings and stderr_output:
            return {
                "scan_id": scan_id,
                "status": "FAILED",
                "target": target,
                "duration": duration,
                "findings": [],
                "error": f"Nuclei execution failed with return code {process.returncode}. Stderr: {stderr_output}",
            }

        return {
            "scan_id": scan_id,
            "status": "COMPLETED",
            "target": target,
            "duration": duration,
            "summary": {
                "target_url": target_url,
                "total_findings": len(findings),
            },
            "findings": findings,
            "error": None,
        }


if __name__ == "__main__":
    scanner = NucleiScanner()
    res = scanner.scan("default", "https://google.com")
    import json
    print(json.dumps(res, indent=2))