import json


class NucleiParser:
    """Parses Nuclei JSONL output into standardized SentinalX finding dicts."""

    def parse(self, output: str, target: str = "") -> list:
        findings = []
        if not isinstance(output, str):
            return findings

        severity_map = {
            "info": "Info",
            "low": "Low",
            "medium": "Medium",
            "high": "High",
            "critical": "Critical",
        }

        default_scheme = "https://" if target.startswith("https://") else "http://"
        seen_keys = set()

        for raw_line in output.splitlines():
            line = raw_line.strip()
            if not line or not line.startswith("{"):
                continue

            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue

            info = data.get("info") or {}
            template_id = data.get("template-id") or data.get("template") or "NUCLEI"

            matched_url = data.get("matched-at") or data.get("host") or target
            if matched_url and not matched_url.startswith(("http://", "https://")):
                matched_url = f"{default_scheme}{matched_url}"

            raw_severity = str(info.get("severity", "info")).lower()
            severity = severity_map.get(raw_severity, "Info")

            title = info.get("name") or template_id.replace("-", " ").title()

            description = (info.get("description") or "").strip()
            extracted_results = data.get("extracted-results")
            if extracted_results and isinstance(extracted_results, list):
                extracted_str = ", ".join(str(r) for r in extracted_results)
                description = f"{description} (Matches: {extracted_str})".strip()

            if not description:
                description = title

            reference = None
            refs = info.get("reference")
            if isinstance(refs, list) and refs:
                reference = refs[0]
            elif isinstance(refs, str) and refs.strip():
                reference = refs.strip()

            dedup_key = (template_id, matched_url, title, description)
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)

            findings.append({
                "id": template_id,
                "url": matched_url,
                "title": title,
                "severity": severity,
                "description": description,
                "reference": reference,
            })

        return findings