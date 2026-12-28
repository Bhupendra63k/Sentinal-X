from typing import Any, Dict, List, Tuple


class ScannerManager:
    def __init__(self):
        self.scanners: Dict[str, Any] = {}

    def register_scanner(self, scanner_instance) -> None:
        self.scanners[scanner_instance.name] = scanner_instance

    def get_scanner(self, scanner_name: str) -> Any:
        return self.scanners.get(scanner_name)

    def start_scan(self, scanner_name: str, scan_type: str, target: str, **kwargs) -> dict:
        if scanner_name not in self.scanners:
            raise ValueError(f"Scanner '{scanner_name}' is not registered.")
        return self.scanners[scanner_name].scan(scan_type, target, **kwargs)

    def _extract_scan_types(self, scanner: Any) -> List[str]:
        scan_commands = getattr(scanner, "scan_commands", None)
        if isinstance(scan_commands, dict) and scan_commands:
            return list(scan_commands.keys())
        scan_types = getattr(scanner, "scan_types", None)
        if isinstance(scan_types, (list, tuple, set)):
            return list(scan_types)
        return []

    def get_all_metadata(self) -> List[dict]:
        legacy_defaults = {
            "hping3": ("network", "Active Layer 3/4 packet probing and reachability checks", "host", False, 16, "icmp_ping"),
            "tcpdump": ("network", "Passive network packet capture and traffic inspection", "interface", False, 15, "quick_capture"),
            "nmap": ("reconnaissance", "Network discovery, open port scanning, and service enumeration", "host", True, 1, "quick"),
            "nikto": ("web", "Web server misconfiguration and header security auditing", "url", True, 2, "basic"),
            "whatweb": ("reconnaissance", "Web technology fingerprinting for CMS, headers, and servers", "url", True, 3, "default"),
            "enum4linux": ("enumeration", "SMB and Windows/Samba host enumeration", "host", True, 4, "basic_smb"),
            "nuclei": ("vulnerability", "Fast template-based CVE and vulnerability scanning", "url", True, 5, "default"),
            "credential_scanner": ("credentials", "Hash identification and offline password auditing", "file", False, 20, "hash_identification"),
            "setoolkit": ("awareness", "Authorized social-engineering lab module", "label", False, 30, "status"),
        }

        metadata = []
        for name, scanner in self.scanners.items():
            if hasattr(scanner, "get_metadata") and callable(scanner.get_metadata):
                meta = dict(scanner.get_metadata())
                meta.setdefault("name", name)
                meta.setdefault("scan_types", self._extract_scan_types(scanner))
                metadata.append(meta)
                continue

            cat, desc, t_type, in_pipe, order, default_scan = legacy_defaults.get(
                name, ("general", "", "host", False, 99, "")
            )
            scan_types = self._extract_scan_types(scanner)
            metadata.append({
                "name": name,
                "category": getattr(scanner, "category", cat),
                "description": getattr(scanner, "description", desc),
                "target_type": getattr(scanner, "target_type", t_type),
                "scan_types": scan_types or ([default_scan] if default_scan else []),
                "include_in_pipeline": getattr(scanner, "include_in_pipeline", in_pipe),
                "pipeline_order": getattr(scanner, "pipeline_order", order),
            })
        return metadata

    def get_pipeline_scanners(self) -> List[Tuple[Any, str, str]]:
        """Returns sorted (scanner_instance, default_scan_type, target_type) for full scans."""
        legacy_pipeline = {
            "nmap": (1, "quick", "host"),
            "nikto": (2, "basic", "url"),
            "whatweb": (3, "default", "url"),
            "enum4linux": (4, "basic_smb", "host"),
            "nuclei": (5, "default", "url"),
        }
        pipeline = []
        for name, scanner in self.scanners.items():
            meta = scanner.get_metadata() if hasattr(scanner, "get_metadata") else {}
            include = meta.get("include_in_pipeline", getattr(scanner, "include_in_pipeline", None))

            if include is True:
                order = meta.get("pipeline_order", getattr(scanner, "pipeline_order", 50))
                t_type = meta.get("target_type", getattr(scanner, "target_type", "host"))
                scan_types = self._extract_scan_types(scanner)
                default_scan = (
                    getattr(scanner, "default_pipeline_scan", None)
                    or meta.get("default_pipeline_scan")
                    or (scan_types[0] if scan_types else "default")
                )
                pipeline.append((order, scanner, default_scan, t_type))
            elif include is None and name in legacy_pipeline:
                order, default_scan, t_type = legacy_pipeline[name]
                pipeline.append((order, scanner, default_scan, t_type))

        pipeline.sort(key=lambda item: item[0])
        return [(item[1], item[2], item[3]) for item in pipeline]