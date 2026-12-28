from scanners.reconnaissance.nmap.nmap_scanner import NmapScanner
from scanners.reconnaissance.Nikto.nikto_scanner import NiktoScanner
from scanners.reconnaissance.nuclei.nuclei_scanner import NucleiScanner
from scanners.network.tcpdump.tcpdump_scanner import TcpdumpScanner
from scanners.reconnaissance.whatweb.whatweb_scanner import WhatwebScanner
from scanners.enumeration.enum4linux.enum4linux_scanner import Enum4linuxScanner
from scanners.network.hping3.hping3_scanner import Hping3Scanner
from scanners.web.gobuster.gobuster_scanner import GobusterScanner
from scanners.auth.hydra.hydra_scanner import HydraScanner

SCANNER_CLASSES = {
    "nmap": NmapScanner,
    "nikto": NiktoScanner,
    "nuclei": NucleiScanner,
    "tcpdump": TcpdumpScanner,
    "whatweb": WhatwebScanner,
    "enum4linux": Enum4linuxScanner,
    "hping3": Hping3Scanner,
    "gobuster": GobusterScanner,
    "hydra": HydraScanner,
}
def get_scanner_metadata() -> list[dict]:
    return [
        {
            "name": "nmap",
            "display_name": "Nmap Scanner",
            "category": "reconnaissance",
            "target_type": "host",
            "scan_types": ["quick", "service", "os", "aggressive", "full"],
        },
        {
            "name": "nikto",
            "display_name": "Nikto",
            "category": "web",
            "target_type": "url",
            "scan_types": ["basic", "ssl", "redirects", "info", "injection"],
        },
        {
            "name": "whatweb",
            "display_name": "WhatWeb",
            "category": "reconnaissance",
            "target_type": "url",
            "scan_types": ["default", "aggressive"],
        },
        {
            "name": "nuclei",
            "display_name": "Nuclei",
            "category": "vulnerability",
            "target_type": "url",
            "scan_types": ["default", "cve", "misconfig", "exposures"],
        },
        {
            "name": "credential_scanner",
            "display_name": "Credential Security Scanner",
            "category": "credentials",
            "target_type": "file",
            "scan_types": ["hash_identification", "hashcat", "john"],
        },
        {
            "name": "tcpdump",
            "display_name": "tcpdump",
            "category": "network",
            "target_type": "interface",
            "description": "Passive network traffic packet capture and security exposure inspection",
            "scan_types": ["quick_capture", "http_sniff", "packet_dump", "custom_capture"],
        },
        {
            "name": "hping3",
            "display_name": "hping3",
            "category": "network",
            "target_type": "host",
            "description": "Active Layer 3/4 packet probing, latency auditing, and reachability inspection",
            "scan_types": ["icmp_ping", "syn_probe", "syn_probe_https"],
        },
        {
            "name": "enum4linux",
            "display_name": "Enum4linux",
            "category": "enumeration",
            "target_type": "host",
            "description": "SMB and Windows/Samba host enumeration",
            "scan_types": [
                "basic_smb",
                "user_enum",
                "share_enum",
                "group_enum",
                "password_policy",
                "rid_cycling",
                "aggressive_enum",
                "custom_options",
            ],
        },
        {
            "name": "gobuster",
            "display_name": "Gobuster",
            "category": "web",
            "target_type": "url",
            "description": "Fast directory, file, and vhost discovery using Gobuster.",
            "scan_types": ["dir", "dir_common", "vhost"],
            "include_in_pipeline": False,
            "pipeline_order": 60,
        },
        {
            "name": "hydra",
            "display_name": "THC-Hydra",
            "category": "auth",
            "target_type": "host",
            "description": "Opt-in network login testing (SSH, FTP, HTTP-form, SMB) for authorized lab targets.",
            "scan_types": ["ssh", "ftp", "smb", "http_form"],
            "include_in_pipeline": False,
            "pipeline_order": 80,
        }
        
    ]
