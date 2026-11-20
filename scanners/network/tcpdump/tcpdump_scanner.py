import subprocess
import shutil
import time
import uuid
from core.base_scanner import BaseScanner
from core.finding import Finding

class TcpdumpScanner(BaseScanner):
    def __init__(self):
        self.name="tcpdump"
        self.category="network"
        self.target_type="interface"
        self.description="Advanced network packet analyzer supporting all standard tcpdump flags, filters, and file outputs."
        self.scan_types=["quick_capture","http_sniff","packet_dump","custom_capture"]

    def validate_target(self,target:str) -> bool:
        return bool(target and target.strip())

    def scan(self, scan_type: str, target: str, **kwargs) -> dict:
        if scan_type not in self.scan_types:
            scan_type="quick_capture"
        options = kwargs.get("options") or kwargs
        scan_id = str(uuid.uuid4())
        binary = shutil.which("tcpdump")
        if not binary:
            return {
                "scan_id": scan_id,
                "scanner": self.name,
                "scan_type": scan_type,
                "status": "FAILED",
                "target": target,
                "duration": 0.0,
                "findings": [],
                "error": "tcpdump binary not found in system PATH."
            }

        cmd = [binary]

        if options.get("ascii") or options.get("A"):
            cmd.append("-A")
        if options.get("numeric_addresses") or options.get("n"):
            cmd.append("-n")
        if options.get("packet_buffered") or options.get("U"):
            cmd.append("-U")

        verbosity = options.get("verbosity") or options.get("v")
        if verbosity:
            if isinstance(verbosity, int) and verbosity > 0:
                cmd.append("-" + "v" * verbosity)
            elif isinstance(verbosity, str) and verbosity.startswith("-v"):
                cmd.append(verbosity)
            else:
                cmd.append("-v")

        count_val = options.get("count") if options.get("count") is not None else options.get("c")
        if count_val is not None:
            cmd.extend(["-c", str(count_val)])
        elif scan_type == "quick_capture":
            cmd.extend(["-c", "50"])

        interface = options.get("interface") or options.get("i")
        if interface:
            cmd.extend(["-i", interface])
        elif target and len(target) < 15 and "." not in target:
            cmd.extend(["-i", target])

        if scan_type == "http_sniff" and not options.get("expression"):
            cmd.append("port 80 or port 8080 or port 443")
        elif options.get("expression"):
            cmd.append(options.get("expression"))
        elif target and target not in [interface, options.get("interface")]:
            cmd.append(target)

        start_time = time.time()
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            duration = round(time.time() - start_time, 2)
            output = res.stdout + "\n" + res.stderr

            findings = []
            if len(output.strip()) > 0:
                findings.append(Finding(
                    finding_id="TCPDUMP-CAPTURE-SUCCESS",
                    scanner=self.name,
                    title="Packet Capture Executed",
                    severity="Info",
                    description=f"Tcpdump successfully executed capture on target/interface {target}.",
                    recommendation="Review captured traffic logs for unauthorized protocols or anomalies."
                ).to_dict())

            return {
                "scan_id": scan_id,
                "scanner": self.name,
                "scan_type": scan_type,
                "status": "COMPLETED",
                "target": target,
                "duration": duration,
                "summary": {"total_findings": len(findings)},
                "findings": findings,
                "raw_output": output,
                "error": None
            }
        except subprocess.TimeoutExpired:
            duration = round(time.time() - start_time, 2)
            return {
                "scan_id": scan_id,
                "scanner": self.name,
                "scan_type": scan_type,
                "status": "COMPLETED",
                "target": target,
                "duration": duration,
                "summary": {"total_findings": 0},
                "findings": [],
                "raw_output": "Capture timed out after 15 seconds (normal for live capture).",
                "error": None
            }
        except Exception as e:
            duration = round(time.time() - start_time, 2)
            return {
                "scan_id": scan_id,
                "scanner": self.name,
                "scan_type": scan_type,
                "status": "FAILED",
                "target": target,
                "duration": duration,
                "findings": [],
                "raw_output": "",
                "error": str(e)
            }

    def execute(self, target: str, scan_type: str = "quick_capture", options: dict = None) -> dict:
        options = options or {}
        return self.scan(scan_type=scan_type, target=target, options=options)