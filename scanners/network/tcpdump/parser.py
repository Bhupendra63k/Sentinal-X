import re


class TcpdumpParser:
    """Parses text-formatted tcpdump output and identifies network exposure risks."""

    def parse(self, output: str, interface: str = "any") -> list:
        findings = []
        if not isinstance(output, (str, bytes)):
            return findings

        if isinstance(output, bytes):
            output = output.decode("utf-8", errors="replace")

        unencrypted_http = []
        dns_queries = []

        for line in output.splitlines():
            clean = line.strip()
            if not clean:
                continue

            if ".80 >" in clean or (">" in clean and ".80:" in clean):
                unencrypted_http.append(clean)

            if " A? " in clean or " AAAA? " in clean:
                match = re.search(r"A{1,4}\?\s+([^\s]+)", clean)
                if match:
                    dns_queries.append(match.group(1))

        if unencrypted_http:
            findings.append({
                "finding_id": "NET-CLEARTEXT-HTTP",
                "title": "Unencrypted HTTP Traffic Observed",
                "severity": "Medium",
                "description": (
                    f"Observed {len(unencrypted_http)} unencrypted HTTP packet exchanges on interface '{interface}'. "
                    "Plaintext transmission allows passive eavesdropping and tampering."
                ),
                "evidence": f"interface://{interface} ({len(unencrypted_http)} packets)",
                "recommendation": "Enforce HTTPS/TLS and inspect cleartext HTTP endpoints.",
            })

        if dns_queries:
            unique_domains = list(dict.fromkeys(dns_queries))[:10]
            findings.append({
                "finding_id": "NET-DNS-PLAINTEXT",
                "title": "Plaintext DNS Queries Captured",
                "severity": "Info",
                "description": (
                    f"Captured unencrypted DNS resolution requests for {len(dns_queries)} queries on '{interface}'. "
                    f"Sample domains: {', '.join(unique_domains)}."
                ),
                "evidence": ", ".join(unique_domains),
                "recommendation": "Use DNS-over-HTTPS (DoH) or DNS-over-TLS (DoT) where supported.",
            })

        return findings