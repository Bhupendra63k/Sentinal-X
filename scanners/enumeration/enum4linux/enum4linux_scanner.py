import subprocess
import shutil
import time
import uuid
from core.base_scanner import BaseScanner
from core.finding import Finding

class Enum4linuxScanner(BaseScanner):
    def __init__(self):
        self.name = "enum4linux"
        self.category = "enumeration"
        self.target_type = "host"
        self.description = "Comprehensive SMB enumeration wrapper supporting userlist, shares, RID cycling, policies, and OS info."
        self.scan_types = [
            "basic_smb",
            "user_enum",
            "share_enum",
            "group_enum",
            "password_policy",
            "rid_cycling",
            "aggressive_enum",
            "custom_options"
        ]

    def validate_target(self, target: str) -> bool:
        return bool(target and target.strip())

    def scan(self, scan_type: str, target: str, **kwargs) -> dict:
        options = kwargs.get("options") or kwargs
        scan_id = str(uuid.uuid4())
        clean_target = target.strip()
        binary = shutil.which("enum4linux")
        if not binary:
            return {
                "scan_id": scan_id,
                "scanner": self.name,
                "scan_type": scan_type,
                "status": "FAILED",
                "target": clean_target,
                "duration": 0.0,
                "findings": [],
                "error": "enum4linux binary not found in system PATH."
            }

        cmd = [binary]

        if scan_type == "user_enum" or options.get("user_list"):
            cmd.append("-U")
        if options.get("machine_list") or options.get("M"):
            cmd.append("-M")
        if scan_type == "share_enum" or options.get("share_list"):
            cmd.append("-S")
        if scan_type == "password_policy" or options.get("password_policy"):
            cmd.append("-P")
        if scan_type == "group_enum" or options.get("group_list"):
            cmd.append("-G")
        if options.get("detailed") or options.get("d"):
            cmd.append("-d")
        if options.get("username"):
            cmd.extend(["-u", options.get("username")])
        if options.get("password"):
            cmd.extend(["-p", options.get("password")])
        if scan_type == "rid_cycling" or options.get("rid_cycling") or options.get("r"):
            cmd.append("-r")
        if options.get("rid_range"):
            cmd.extend(["-R", options.get("rid_range")])
        if options.get("keep_searching_rids"):
            cmd.extend(["-K", str(options.get("keep_searching_rids"))])
        if options.get("ldap") or options.get("l"):
            cmd.append("-l")
        if options.get("share_brute_file"):
            cmd.extend(["-s", options.get("share_brute_file")])
        if options.get("known_users"):
            cmd.extend(["-k", options.get("known_users")])
        if options.get("os_info") or options.get("o"):
            cmd.append("-o")
        if options.get("printer_info") or options.get("i"):
            cmd.append("-i")
        if options.get("workgroup") or options.get("w"):
            cmd.extend(["-w", options.get("workgroup")])
        if options.get("nmblookup") or options.get("n"):
            cmd.append("-n")
        if options.get("verbose") or options.get("v"):
            cmd.append("-v")
        if scan_type == "aggressive_enum" or options.get("aggressive") or options.get("A"):
            cmd.append("-A")

        if len(cmd) == 1 and scan_type == "basic_smb":
            cmd.append("-a")

        cmd.append(clean_target)

        start_time = time.time()
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            duration = round(time.time() - start_time, 2)
            output = res.stdout + "\n" + res.stderr

            findings = []
            if "OS:[" in output or "Server :" in output:
                findings.append(Finding(
                    finding_id="ENUM-SMB-OS",
                    scanner=self.name,
                    title="SMB OS Information Disclosed",
                    severity="Info",
                    description="Successfully retrieved operating system details via SMB enumeration.",
                    recommendation="Restrict null session access to sensitive SMB properties."
                ).to_dict())
            if "share" in output.lower():
                findings.append(Finding(
                    finding_id="ENUM-SMB-SHARES",
                    scanner=self.name,
                    title="SMB Shares Enumerated",
                    severity="Low",
                    description="Discovered shared resources on the target remote host.",
                    recommendation="Review share permissions and ensure anonymous access is disabled."
                ).to_dict())

            return {
                "scan_id": scan_id,
                "scanner": self.name,
                "scan_type": scan_type,
                "status": "COMPLETED",
                "target": clean_target,
                "duration": duration,
                "summary": {"total_findings": len(findings)},
                "findings": findings,
                "raw_output": output,
                "error": None
            }
        except Exception as e:
            duration = round(time.time() - start_time, 2)
            return {
                "scan_id": scan_id,
                "scanner": self.name,
                "scan_type": scan_type,
                "status": "FAILED",
                "target": clean_target,
                "duration": duration,
                "findings": [],
                "raw_output": "",
                "error": str(e)
            }

    def execute(self, target: str, scan_type: str = "basic_smb", options: dict = None) -> dict:
        options = options or {}
        return self.scan(scan_type=scan_type, target=target, options=options)