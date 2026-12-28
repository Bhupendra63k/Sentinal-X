import ipaddress
import re
import shutil
import subprocess
import time
import uuid

from core.base_scanner import BaseScanner
from core.finding import Finding

try:
    from .parser import TcpdumpParser
except (ImportError, ValueError):
    from parser import TcpdumpParser


class TcpdumpScanner(BaseScanner):
    _BPF_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.:/-]+$")
    _IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")
    _ALLOWED_BPF_KEYWORDS = {
        "and", "or", "not", "host", "net", "port", "portrange",
        "src", "dst", "tcp", "udp", "icmp", "ip", "ip6", "arp",
    }

    def __init__(self):
        self.name = "tcpdump"
        self.category = "network"
        self.target_type = "interface"
        self.description = (
            "Advanced network packet analyzer supporting standard tcpdump flags, "
            "BPF filters, IP addresses, and port/service names."
        )
        self.scan_types = [
            "quick_capture",
            "http_sniff",
            "packet_dump",
            "custom_capture",
        ]
        self.parser = TcpdumpParser()

    def get_metadata(self) -> dict:
        return {
            "name": self.name,
            "category": self.category,
            "description": self.description,
            "target_type": self.target_type,
            "scan_types": self.scan_types,
            "include_in_pipeline": False,
            "pipeline_order": 15,
        }

    def validate_target(self, target: str) -> bool:
        return bool(target and target.strip())

    def _build_bpf_filter(self, scan_type: str, options: dict) -> list[str]:
        parts = []

        ip_filter = (options.get("ip") or options.get("host") or "").strip()
        if ip_filter:
            ipaddress.ip_address(ip_filter)
            parts.extend(["host", ip_filter])

        port_filter = str(options.get("port") or "").strip()
        if port_filter:
            if port_filter.isdigit():
                port_num = int(port_filter)
                if not (1 <= port_num <= 65535):
                    raise ValueError(f"Invalid port: {port_filter}")
                parts.extend(["port", str(port_num)])
            elif self._BPF_TOKEN_RE.match(port_filter):
                parts.extend(["port", port_filter])
            else:
                raise ValueError(f"Invalid port/service filter: {port_filter}")

        expr = (options.get("expression") or "").strip()
        if expr:
            tokens = expr.split()
            for tok in tokens:
                low = tok.lower()
                if low in self._ALLOWED_BPF_KEYWORDS:
                    continue
                try:
                    ipaddress.ip_address(tok)
                    continue
                except ValueError:
                    pass
                if not self._BPF_TOKEN_RE.match(tok):
                    raise ValueError(f"Unsafe BPF token rejected: {tok}")
            if parts:
                parts.append("and")
            parts.extend(tokens)
        elif scan_type == "http_sniff" and not parts:
            parts.extend(["port", "80", "or", "port", "8080", "or", "port", "443"])

        return parts

    def _extract_ips_and_ports(self, raw_output: str) -> dict:
        ip_pattern = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
        proto_pattern = re.compile(r"\b(?:TCP|UDP|ICMP|ICMP6|SCTP|ARP)\b", re.IGNORECASE)
        endpoint_pattern = re.compile(
            r"\b(?:(?:\d{1,3}\.){3}\d{1,3}|[A-Za-z0-9.-]+)\.([A-Za-z0-9_-]+)(?=[:\s>])"
        )

        ips = set(ip_pattern.findall(raw_output))
        if re.search(r"\blocalhost\b", raw_output, re.IGNORECASE):
            ips.add("127.0.0.1")

        ports = []
        for match in endpoint_pattern.finditer(raw_output):
            token = match.group(1)
            if token.lower() in {"ip", "ip6"}:
                continue
            if not token.isdigit() and len(token) <= 16:
                ports.append(token)
            elif token.isdigit() and 1 <= int(token) <= 65535:
                ports.append(token)

        for proto in proto_pattern.findall(raw_output):
            ports.append(proto.upper())

        return {
            "ip_addresses": sorted(ips),
            "ports": sorted(set(ports)),
        }

    def _build_findings(self, full_output: str, interface: str, target: str) -> tuple[list[dict], dict]:
        extracted = self._extract_ips_and_ports(full_output)
        parsed_findings = self.parser.parse(full_output, interface=interface) if full_output.strip() else []
        findings = []

        if extracted["ip_addresses"] or extracted["ports"] or parsed_findings:
            ip_text = ", ".join(extracted["ip_addresses"]) or "none"
            port_text = ", ".join(extracted["ports"]) or "none"
            finding_dict = Finding(
                finding_id="TCPDUMP-OBSERVED-TRAFFIC",
                scanner=self.name,
                title="Observed IPs and Ports/Services",
                severity="Info",
                target=target,
                description=f"IPs: {ip_text} | Ports/Services: {port_text}",
                recommendation="Review observed IPs and ports/services for unauthorized activity.",
            ).to_dict()
            finding_dict.pop("scanner", None)
            finding_dict.pop("target", None)
            findings.append(finding_dict)
            findings.extend(parsed_findings)

        summary = {
            "total_findings": len(findings),
            "ip_addresses": extracted["ip_addresses"],
            "ports": extracted["ports"],
        }
        return findings, summary

    def scan(self, scan_type: str, target: str, **kwargs) -> dict:
        if scan_type not in self.scan_types:
            scan_type = "quick_capture"
        options = kwargs.get("options") or kwargs
        scan_id = str(uuid.uuid4())
        binary = shutil.which("tcpdump")

        if not binary:
            return {
                "scan_id": scan_id,
                "status": "FAILED",
                "duration": 0.0,
                "summary": {"total_findings": 0, "ip_addresses": [], "ports": []},
                "findings": [],
                "error": "tcpdump binary not found in system PATH.",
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

        count_val = (
            options.get("count")
            if options.get("count") is not None
            else options.get("c")
        )
        if count_val is not None:
            cmd.extend(["-c", str(count_val)])
        elif scan_type == "quick_capture":
            cmd.extend(["-c", "50"])

        interface = (options.get("interface") or options.get("i") or "").strip()
        if not interface and target and target.strip() and len(target.strip()) < 15 and "." not in target:
            interface = target.strip()
        if interface:
            if not self._IFACE_RE.match(interface):
                return {
                    "scan_id": scan_id,
                    "status": "FAILED",
                    "duration": 0.0,
                    "summary": {"total_findings": 0, "ip_addresses": [], "ports": []},
                    "findings": [],
                    "error": f"Invalid network interface: {interface}",
                }
            cmd.extend(["-i", interface])

        try:
            bpf_parts = self._build_bpf_filter(scan_type, options)
        except ValueError as exc:
            return {
                "scan_id": scan_id,
                "status": "FAILED",
                "duration": 0.0,
                "summary": {"total_findings": 0, "ip_addresses": [], "ports": []},
                "findings": [],
                "error": str(exc),
            }
        cmd.extend(bpf_parts)

        iface_label = interface or "any"
        start_time = time.time()
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            duration = round(time.time() - start_time, 2)
            full_output = (res.stdout + "\n" + res.stderr).strip()
            findings, summary = self._build_findings(full_output, iface_label, target)

            return {
                "scan_id": scan_id,
                "status": "COMPLETED",
                "duration": duration,
                "summary": summary,
                "findings": findings,
                "raw_output": full_output,
                "error": None,
            }
        except subprocess.TimeoutExpired as exc:
            duration = round(time.time() - start_time, 2)
            stdout = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            stderr = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            partial_output = (stdout + "\n" + stderr).strip()
            findings, summary = self._build_findings(partial_output, iface_label, target)

            return {
                "scan_id": scan_id,
                "status": "PARTIAL_TIMEOUT" if findings else "COMPLETED",
                "duration": duration,
                "summary": summary,
                "findings": findings,
                "raw_output": partial_output or "Capture timed out after 15 seconds (normal for live capture).",
                "error": "Capture timed out after 15 seconds." if findings else None,
            }
        except Exception as e:
            duration = round(time.time() - start_time, 2)
            return {
                "scan_id": scan_id,
                "status": "FAILED",
                "duration": duration,
                "summary": {"total_findings": 0, "ip_addresses": [], "ports": []},
                "findings": [],
                "raw_output": "",
                "error": str(e),
            }

    def execute(
        self, target: str, scan_type: str = "quick_capture", options: dict = None
    ) -> dict:
        options = options or {}
        return self.scan(scan_type=scan_type, target=target, options=options)