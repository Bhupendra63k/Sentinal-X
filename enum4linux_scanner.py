import re
import shlex
import shutil
import subprocess
import time
import uuid
from core.base_scanner import BaseScanner
from core.finding import Finding

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*m")


class Enum4linuxScanner(BaseScanner):
    def __init__(self):
        self.name = "enum4linux"
        self.category = "enumeration"
        self.target_type = "host"
        self.description = (
            "Comprehensive SMB enumeration wrapper supporting userlist, shares, "
            "RID cycling, policies, and OS info."
        )
        self.scan_types = [
            "default",
            "basic_smb",
            "user_enum",
            "share_enum",
            "group_enum",
            "password_policy",
            "rid_cycling",
            "aggressive_enum",
            "custom_options",
        ]

    def validate_target(self, target: str) -> bool:
        return bool(target and target.strip())

    def _strip_ansi(self, text: str) -> str:
        return ANSI_ESCAPE_RE.sub("", text or "")

    def _is_truthy(self, val) -> bool:
        if isinstance(val, bool):
            return val
        if isinstance(val, str):
            return val.strip().lower() in {"1", "true", "yes", "on"}
        return bool(val)

    def _clean_line(self, line: str) -> str:
        s = re.sub(r"\s+", " ", (line or "").strip())
        if not s or set(s) <= {"=", "-", "*", "+", "."}:
            return ""
        s = re.sub(r"^\[\+\]\s*", "", s).strip()
        return s

    def _format_finding(
        self,
        finding_id: str,
        target: str,
        title: str,
        severity: str,
        description: str,
        recommendation: str,
    ) -> dict:
        try:
            raw = Finding(
                finding_id=finding_id,
                scanner=self.name,
                target=target,
                title=title,
                severity=severity,
                description=description,
                recommendation=recommendation,
            ).to_dict()
        except TypeError:
            raw = {}

        return {
            "finding_id": raw.get("finding_id", finding_id),
            "title": raw.get("title", title),
            "severity": raw.get("severity", severity),
            "description": raw.get("description", description),
            "evidence": raw.get("evidence", ""),
            "recommendation": raw.get("recommendation", recommendation),
        }

    def _extract_lines(self, output: str, pattern: str, limit: int = 6) -> list[str]:
        matches = []
        seen = set()
        regex = re.compile(pattern, re.IGNORECASE)
        for line in output.splitlines():
            clean = self._clean_line(line)
            if not clean or not regex.search(clean):
                continue
            key = clean.lower()
            if key in seen:
                continue
            seen.add(key)
            matches.append(clean)
            if len(matches) >= limit:
                break
        return matches

    def _format_users(self, output: str, limit: int = 12) -> list[str]:
        users = []
        seen = set()
        for line in output.splitlines():
            clean = self._clean_line(line)
            if not clean:
                continue
            m_acct = re.search(r"RID:\s*(0x[0-9a-fA-F]+|\d+).*?Account:\s*([^\s]+)", clean)
            if m_acct:
                item = f"{m_acct.group(2)} ({m_acct.group(1)})"
                if item.lower() not in seen:
                    seen.add(item.lower())
                    users.append(item)
                continue
            m_user = re.search(r"user:\[([^\]]+)\](?:\s+rid:\[([^\]]+)\])?", clean, re.IGNORECASE)
            if m_user:
                uname = m_user.group(1).strip()
                rid = (m_user.group(2) or "").strip()
                item = f"{uname} ({rid})" if rid else uname
                if item.lower() not in seen:
                    seen.add(item.lower())
                    users.append(item)
        return users[:limit]

    def _format_groups(self, output: str, limit: int = 10) -> list[str]:
        groups = []
        seen = set()
        for line in output.splitlines():
            clean = self._clean_line(line)
            if not clean:
                continue
            if clean.lower().startswith(("getting builtin", "getting domain")):
                continue
            m_dom = re.search(r"(S-1-[0-9-]+)\s+([^\s]+)\s+\(Domain Group\)", clean, re.IGNORECASE)
            if m_dom:
                item = f"{m_dom.group(2)} ({m_dom.group(1)})"
                if item.lower() not in seen:
                    seen.add(item.lower())
                    groups.append(item)
                continue
            m_grp = re.search(r"group:\[([^\]]+)\]", clean, re.IGNORECASE)
            if m_grp:
                gname = m_grp.group(1).strip()
                if gname.lower() not in seen:
                    seen.add(gname.lower())
                    groups.append(gname)
        if groups:
            return groups[:limit]
        return self._extract_lines(output, r"(domain\s+group|builtin\s+group)", limit=limit)

    def _format_shares(self, output: str, limit: int = 10) -> list[str]:
        shares = []
        seen = set()
        for line in output.splitlines():
            clean = self._clean_line(line)
            if not clean:
                continue
            m_map = re.search(r"//[^/\s]+/([^\s]+)\s+Mapping:\s+(OK|DENIED|N/A)", clean, re.IGNORECASE)
            if m_map:
                item = f"{m_map.group(1)} [{m_map.group(2).upper()}]"
                if item.lower() not in seen:
                    seen.add(item.lower())
                    shares.append(item)
                continue
            m_row = re.match(r"^([A-Za-z0-9_.$ -]+?)\s+(Disk|IPC|Printer)\b(.*)$", clean, re.IGNORECASE)
            if m_row and m_row.group(1).lower() not in {"sharename", "---------"}:
                sname = m_row.group(1).strip()
                stype = m_row.group(2).strip()
                item = f"{sname} ({stype})"
                if item.lower() not in seen:
                    seen.add(item.lower())
                    shares.append(item)
        return shares[:limit]

    def _build_findings(self, output: str, target: str) -> list[dict]:
        findings = []
        lower_out = output.lower()

        os_matches = self._extract_lines(
            output,
            r"(got domain/workgroup name:|got os info|server string|os version|platform_id|netbios\s+computer\s+name)",
            limit=4,
        )
        if os_matches:
            findings.append(
                self._format_finding(
                    finding_id="ENUM-SMB-OS",
                    target=target,
                    title="SMB Host & OS Information Detected",
                    severity="Info",
                    description=" | ".join(os_matches),
                    recommendation="Restrict null session access and limit unnecessary SMB metadata exposure.",
                )
            )

        user_items = self._format_users(output)
        if user_items or "users on" in lower_out or "enumdomusers" in lower_out:
            findings.append(
                self._format_finding(
                    finding_id="ENUM-SMB-USERS",
                    target=target,
                    title="SMB User Accounts Enumerated",
                    severity="Low",
                    description=", ".join(user_items) if user_items else "SMB user enumeration returned account data.",
                    recommendation="Disable anonymous/null session user enumeration on SMB/RPC services.",
                )
            )

        group_items = self._format_groups(output)
        if group_items:
            findings.append(
                self._format_finding(
                    finding_id="ENUM-SMB-GROUPS",
                    target=target,
                    title="SMB Group Information Enumerated",
                    severity="Info",
                    description=", ".join(group_items),
                    recommendation="Review group memberships and restrict unauthenticated RPC group queries.",
                )
            )

        share_items = self._format_shares(output)
        if share_items or "share enumeration" in lower_out:
            findings.append(
                self._format_finding(
                    finding_id="ENUM-SMB-SHARES",
                    target=target,
                    title="SMB Shares Enumerated",
                    severity="Low",
                    description=", ".join(share_items) if share_items else "Discovered shared resources on the target host.",
                    recommendation="Review share permissions and ensure anonymous/guest access is disabled.",
                )
            )

        policy_matches = self._extract_lines(
            output,
            r"(password\s+complexity|minimum\s+password\s+length|password\s+history|lockout\s+threshold)",
            limit=6,
        )
        if policy_matches:
            findings.append(
                self._format_finding(
                    finding_id="ENUM-SMB-POLICY",
                    target=target,
                    title="SMB Password Policy Retrieved",
                    severity="Info",
                    description=" | ".join(policy_matches),
                    recommendation="Enforce strong password length, complexity, and account lockout policies.",
                )
            )

        rid_matches = self._extract_lines(output, r"(enumerating users using sid\s+s-1-5|rid\s+cycling)", limit=3)
        if rid_matches and not user_items:
            findings.append(
                self._format_finding(
                    finding_id="ENUM-SMB-RID",
                    target=target,
                    title="SMB RID / SID Enumeration Output",
                    severity="Low",
                    description=" | ".join(rid_matches),
                    recommendation="Restrict SID-to-name and RID cycling queries to authenticated users.",
                )
            )

        return findings

    def scan(self, scan_type: str, target: str, **kwargs) -> dict:
        options = kwargs.get("options") or {}
        if not isinstance(options, dict):
            options = {}

        scan_id = str(uuid.uuid4())
        clean_target = (target or "").strip()
        binary = shutil.which("enum4linux")

        if not binary:
            return {
                "scan_id": scan_id,
                "status": "FAILED",
                "duration": 0.0,
                "summary": {"total_findings": 0},
                "findings": [],
                "error": "enum4linux binary not found in system PATH.",
            }

        cmd = [binary]
        has_specific_enum_flag = False

        if scan_type in ("default", "basic_smb"):
            cmd.append("-a")
            has_specific_enum_flag = True

        if scan_type == "user_enum" or self._is_truthy(options.get("user_list")):
            if "-U" not in cmd:
                cmd.append("-U")
            has_specific_enum_flag = True

        if self._is_truthy(options.get("machine_list")) or self._is_truthy(options.get("M")):
            if "-M" not in cmd:
                cmd.append("-M")
            has_specific_enum_flag = True

        if scan_type == "share_enum" or self._is_truthy(options.get("share_list")):
            if "-S" not in cmd:
                cmd.append("-S")
            has_specific_enum_flag = True

        if scan_type == "group_enum" or self._is_truthy(options.get("group_list")):
            if "-G" not in cmd:
                cmd.append("-G")
            has_specific_enum_flag = True

        if scan_type == "password_policy" or self._is_truthy(options.get("password_policy")):
            if "-P" not in cmd:
                cmd.append("-P")
            has_specific_enum_flag = True

        if (
            scan_type == "rid_cycling"
            or self._is_truthy(options.get("rid_cycling"))
            or self._is_truthy(options.get("r"))
        ):
            if "-r" not in cmd:
                cmd.append("-r")
            has_specific_enum_flag = True

        if (
            scan_type == "aggressive_enum"
            or self._is_truthy(options.get("aggressive"))
            or self._is_truthy(options.get("A"))
        ):
            if "-A" not in cmd:
                cmd.append("-A")
            has_specific_enum_flag = True

        if self._is_truthy(options.get("detailed")) or self._is_truthy(options.get("d")):
            if "-d" not in cmd:
                cmd.append("-d")

        username = str(options.get("username") or "").strip()
        if username:
            cmd.extend(["-u", username])

        password = str(options.get("password") or "")
        if password != "":
            cmd.extend(["-p", password])

        rid_range = str(options.get("rid_range") or "").strip()
        if rid_range:
            cmd.extend(["-R", rid_range])
            if "-r" not in cmd:
                cmd.append("-r")
            has_specific_enum_flag = True

        keep_rids = str(options.get("keep_searching_rids") or "").strip()
        if keep_rids:
            cmd.extend(["-K", keep_rids])

        if self._is_truthy(options.get("ldap")) or self._is_truthy(options.get("l")):
            if "-l" not in cmd:
                cmd.append("-l")
            has_specific_enum_flag = True

        share_brute_file = str(options.get("share_brute_file") or "").strip()
        if share_brute_file:
            cmd.extend(["-s", share_brute_file])
            has_specific_enum_flag = True

        known_users = str(options.get("known_users") or "").strip()
        if known_users:
            cmd.extend(["-k", known_users])
            has_specific_enum_flag = True

        if self._is_truthy(options.get("os_info")) or self._is_truthy(options.get("o")):
            if "-o" not in cmd:
                cmd.append("-o")
            has_specific_enum_flag = True

        if self._is_truthy(options.get("printer_info")) or self._is_truthy(options.get("i")):
            if "-i" not in cmd:
                cmd.append("-i")
            has_specific_enum_flag = True

        workgroup = str(options.get("workgroup") or options.get("w") or "").strip()
        if workgroup:
            cmd.extend(["-w", workgroup])

        if self._is_truthy(options.get("nmblookup")) or self._is_truthy(options.get("n")):
            if "-n" not in cmd:
                cmd.append("-n")
            has_specific_enum_flag = True

        if self._is_truthy(options.get("verbose")) or self._is_truthy(options.get("v")):
            if "-v" not in cmd:
                cmd.append("-v")

        extra_flags = str(options.get("extra_flags") or options.get("custom_flags") or "").strip()
        if extra_flags:
            parsed_flags = shlex.split(extra_flags)
            cmd.extend(parsed_flags)
            has_specific_enum_flag = True

        if not has_specific_enum_flag:
            cmd.append("-a")

        cmd.append(clean_target)

        start_time = time.time()
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
            duration = round(time.time() - start_time, 2)
            raw_combined = "\n".join(part for part in (res.stdout, res.stderr) if part).strip()
            output = self._strip_ansi(raw_combined)
            findings = self._build_findings(output, clean_target)

            return {
                "scan_id": scan_id,
                "status": "COMPLETED",
                "duration": duration,
                "summary": {"total_findings": len(findings)},
                "findings": findings,
                "error": None,
            }
        except subprocess.TimeoutExpired as exc:
            duration = round(time.time() - start_time, 2)
            partial_stdout = (
                exc.stdout.decode("utf-8", errors="replace")
                if isinstance(exc.stdout, bytes)
                else (exc.stdout or "")
            )
            partial_stderr = (
                exc.stderr.decode("utf-8", errors="replace")
                if isinstance(exc.stderr, bytes)
                else (exc.stderr or "")
            )
            output = self._strip_ansi(
                "\n".join(part.strip() for part in (partial_stdout, partial_stderr) if part and part.strip())
            )
            findings = self._build_findings(output, clean_target)

            return {
                "scan_id": scan_id,
                "status": "COMPLETED" if findings else "FAILED",
                "duration": duration,
                "summary": {"total_findings": len(findings)},
                "findings": findings,
                "error": None if findings else "enum4linux scan timed out after 180 seconds.",
            }
        except Exception as e:
            duration = round(time.time() - start_time, 2)
            return {
                "scan_id": scan_id,
                "status": "FAILED",
                "duration": duration,
                "summary": {"total_findings": 0},
                "findings": [],
                "error": str(e),
            }

    def execute(self, target: str, scan_type: str = "basic_smb", options: dict = None) -> dict:
        options = options or {}
        return self.scan(scan_type=scan_type, target=target, options=options)
