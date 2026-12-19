"""SMB service plugin (Stage 2, ports 139/445).

Passive checks: parse SMB NSE results already present in the scan XML
(``smb2-security-mode``, ``smb-protocols``, ``smb-vuln-*``,
``smb-os-discovery``, ``smb-enum-shares``).

Active check: one SMB2 NEGOTIATE probe (no login, no session, no writes) to
determine the negotiated dialect and whether message signing is required.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from typing import Callable

from ..banner import banner_excerpt
from ..models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Host,
    ScriptResult,
    Service,
    Severity,
)
from ..nmap import NmapParseError, parse_nmap_xml_bytes
from ..smb_protocol import SmbProtocolError, negotiate_smb2
from .base import CheckContext, ServicePlugin

SMB_SERVICE_NAMES = frozenset({"smb", "microsoft-ds", "netbios-ssn"})
SMB_PORTS = frozenset({445, 139})
_DEEP_NSE_SCRIPTS = ",".join(
    [
        "smb2-security-mode",
        "smb-security-mode",
        "smb-protocols",
        "smb-enum-shares",
        "smb-enum-users",
        "smb-enum-groups",
        "smb-enum-domains",
        "smb-os-discovery",
        "smb-vuln-ms17-010",
    ]
)

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_VULNERABLE_RE = re.compile(r"(?i)(?<!not )\bVULNERABLE\b")
_SMB1_RE = re.compile(r"NT LM 0\.12", re.IGNORECASE)
_SHARE_FIELD_RE = re.compile(
    r"^(Type|Comment|Users|Max Users|Path|Anonymous access|Current user access):\s*(.*)$"
)
_OS_LABELS = ("OS:", "Computer name:", "Domain name:", "FQDN:")
_DOMAIN_FIELD_PREFIXES = (
    "Groups:",
    "Users:",
    "Creation time:",
    "Passwords:",
    "Properties:",
    "Account lockout:",
)

_SIGNING_NEXT_STEPS = (
    "SMB relay attacks may be possible; verify the signing requirement manually.",
)
_VULN_NEXT_STEPS = (
    "Treat this as a strong NSE lead; verify the target's patch state manually before doing anything further.",
    "Racon never exploits a target.",
)
_SMB1_NEXT_STEPS = (
    "SMBv1 is a legacy protocol; verify whether it is really enabled and consider disabling it.",
)
_SHARE_NEXT_STEPS = (
    "Inspect the share contents manually; do not modify files unless it is in scope.",
)


def _detree_line(raw: str) -> str:
    """Remove an Nmap NSE tree prefix while keeping relative indentation."""
    line = raw.rstrip()
    stripped = line.lstrip()
    if stripped.startswith("|_"):
        rest = stripped[2:]
    elif stripped.startswith("|"):
        rest = stripped[1:]
    else:
        return line
    if rest.startswith(" "):
        rest = rest[1:]
    return rest


def _line_text(raw: str) -> str:
    return _detree_line(raw).strip()


def _find_line(output: str, needle: str) -> str | None:
    needle = needle.lower()
    for raw in output.splitlines():
        text = _line_text(raw)
        if needle in text.lower():
            return text
    return None


def _has_smb_access(value: str) -> bool:
    return value.strip().lower() not in {"", "<none>", "none", "-", "n/a"}


def _looks_like_auth_denial(text: str) -> bool:
    upper = text.upper()
    return any(
        token in upper
        for token in (
            "NT_STATUS_ACCESS_DENIED",
            "NT_STATUS_LOGON_FAILURE",
            "AUTHENTICATION FAILED",
            "ACCESS DENIED",
            "SESSION SETUP FAILED",
        )
    )


def parse_smbclient_shares(output: str) -> list[dict[str, str]]:
    """Parse the Sharename/Type/Comment table from smbclient -L output."""
    shares: list[dict[str, str]] = []
    in_table = False
    for raw in (output or "").splitlines():
        if not in_table:
            if "Sharename" in raw and "Type" in raw:
                in_table = True
            continue
        stripped = raw.strip()
        if not stripped:
            break
        if set(stripped) <= {"-", " "}:
            continue
        parts = re.split(r"\s{2,}", stripped)
        if len(parts) < 2:
            continue
        name = parts[0].strip()
        if not name or name.lower() in {"server", "workgroup"}:
            break
        shares.append(
            {
                "name": name,
                "type": parts[1].strip(),
                "comment": parts[2].strip() if len(parts) > 2 else "",
            }
        )
    return shares


def parse_smbmap_shares(output: str) -> list[dict[str, str]]:
    """Parse the Share/Permissions/Remark table from smbmap output."""
    shares: list[dict[str, str]] = []
    in_table = False
    for raw in (output or "").splitlines():
        stripped = raw.strip()
        if not in_table:
            if "Share" in raw and "Permissions" in raw and "Remark" in raw:
                in_table = True
            continue
        if not stripped:
            if shares:
                break
            continue
        if set(stripped) <= {"-", " "}:
            continue
        parts = re.split(r"\s{2,}", stripped)
        if len(parts) < 2:
            continue
        shares.append(
            {
                "name": parts[0].strip(),
                "permissions": parts[1].strip(),
                "remark": parts[2].strip() if len(parts) > 2 else "",
            }
        )
    return shares


def parse_enum4linux_users(output: str) -> list[str]:
    """Extract usernames from classic enum4linux and enum4linux-ng output."""
    users: list[str] = []
    for raw in (output or "").splitlines():
        text = raw.strip()
        for match in re.finditer(r"user:\[([^\]]+)\]", text, re.IGNORECASE):
            name = match.group(1).strip()
            if name:
                users.append(name)
        match = re.search(
            r"S-1-5-21-\d+-\d+-\d+-\d+\s+(.+?)\s+\([^)]*User\)",
            text,
            re.IGNORECASE,
        )
        if match:
            users.append(match.group(1))
    return list(dict.fromkeys(users))


def parse_enum4linux_groups(output: str) -> list[str]:
    """Extract group names from classic enum4linux / enum4linux-ng output."""
    groups: list[str] = []
    for raw in (output or "").splitlines():
        text = raw.strip()
        for match in re.finditer(r"group:\[([^\]]+)\]", text, re.IGNORECASE):
            name = match.group(1).strip()
            if name:
                groups.append(name)
        match = re.search(
            r"S-1-5-21-\d+-\d+-\d+-\d+\s+(.+?)\s+\([^)]*Group\)",
            text,
            re.IGNORECASE,
        )
        if match:
            groups.append(match.group(1))
    return list(dict.fromkeys(groups))


def parse_smb_enum_shares(output: str) -> list[dict[str, str]]:
    """Parse the share blocks of NSE ``smb-enum-shares`` output."""
    shares: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    share_indent: int | None = None

    for raw in (output or "").splitlines():
        line = _detree_line(raw)
        text = line.strip()
        if not text:
            continue
        if text.lower().startswith("account_used:"):
            continue
        match = _SHARE_FIELD_RE.match(text)
        if match:
            if current is not None:
                key = match.group(1).lower().replace(" ", "_")
                current[key] = match.group(2).strip()
            continue
        if ":" in text:
            continue
        indent = len(line) - len(line.lstrip(" "))
        if current is None or share_indent is None or indent <= share_indent:
            current = {"name": text}
            shares.append(current)
            share_indent = indent

    for share in shares:
        share.setdefault("anonymous_access", "")
        share.setdefault("current_user_access", "")
    return shares


def parse_smb_users(output: str) -> list[str]:
    """Extract ``DOMAIN\\user`` names from NSE ``smb-enum-users`` output."""
    detailed: list[str] = []
    compact: list[str] = []
    for raw in (output or "").splitlines():
        text = _line_text(raw)
        match = re.search(
            r"([A-Za-z0-9_.-]+)\\([^\s]+)\s+\(RID:\s*\d+\)", text
        )
        if match:
            name = f"{match.group(1)}\\{match.group(2)}"
            if name not in detailed:
                detailed.append(name)
            continue
        match = re.match(r"Domain:\s*([^;]+);\s*Users:\s*(.*)$", text)
        if match:
            domain = match.group(1).strip()
            for item in match.group(2).split(","):
                user = item.strip()
                if user and user.lower() not in {"n/a", "<empty>"}:
                    compact.append(f"{domain}\\{user}")
    return detailed or list(dict.fromkeys(compact))


def parse_smb_groups(output: str) -> list[tuple[str, list[str]]]:
    """Extract (group, members) from NSE ``smb-enum-groups`` output."""
    groups: list[tuple[str, list[str]]] = []
    for raw in (output or "").splitlines():
        text = _line_text(raw)
        match = re.match(r"(.+?)\s+\(RID:\s*\d+\):\s*(.*)$", text)
        if not match:
            continue
        name = match.group(1).strip()
        members = [
            member.strip()
            for member in match.group(2).split(",")
            if member.strip() and member.strip() != "<empty>"
        ]
        groups.append((name, members))
    return groups


def parse_smb_domains(output: str) -> list[dict[str, object]]:
    """Extract domain blocks from NSE ``smb-enum-domains`` output."""
    domains: list[dict[str, object]] = []
    current: dict[str, object] | None = None
    heading_indent: int | None = None
    for raw in (output or "").splitlines():
        line = _detree_line(raw)
        text = line.strip()
        if not text or text.lower().startswith("smb-enum-domains:"):
            continue
        if any(text.startswith(prefix) for prefix in _DOMAIN_FIELD_PREFIXES):
            if current is not None:
                fields = current["fields"]
                assert isinstance(fields, list)
                fields.append(text)
            continue
        if ":" in text:
            continue
        indent = len(line) - len(line.lstrip(" "))
        if current is None or heading_indent is None or indent <= heading_indent:
            current = {"name": text, "fields": []}
            domains.append(current)
            heading_indent = indent
    return domains


def _is_smb_service(service: Service) -> bool:
    name = (service.name or "").strip().lower()
    return name in SMB_SERVICE_NAMES or service.port in SMB_PORTS


def _is_primary_smb_service(host: Host, service: Service) -> bool:
    """True for the service that should process host-level SMB NSE scripts."""
    candidates = [item for item in host.services if _is_smb_service(item)]
    if not candidates:
        return False

    def priority(item: Service) -> tuple[int, str, int]:
        if item.protocol == "tcp" and item.port == 445:
            rank = 0
        elif item.protocol == "tcp" and item.port == 139:
            rank = 1
        else:
            rank = 2
        return (rank, item.protocol, item.port)

    return min(candidates, key=priority) is service


class SmbPlugin(ServicePlugin):
    name = "smb"
    service_names = SMB_SERVICE_NAMES
    ports = SMB_PORTS

    def __init__(
        self,
        *,
        deep: bool = False,
        username: str | None = None,
        password: str | None = None,
        domain: str | None = None,
        tool_timeout: float = 300.0,
        runner: Callable[..., subprocess.CompletedProcess] | None = None,
    ) -> None:
        self._deep = deep
        self._username = (username or "").strip() or None
        self._password = password or ""
        self._domain = (domain or "").strip() or None
        self._tool_timeout = tool_timeout
        self._runner = runner

    def run(
        self, host: Host, service: Service, ctx: CheckContext
    ) -> list[Finding]:
        findings: list[Finding] = []

        # Host-level NSE results (hostrule SMB scripts) are handled once per
        # host, by the primary SMB service, so 139 + 445 do not duplicate them.
        scripts: list[ScriptResult] = []
        if _is_primary_smb_service(host, service):
            scripts.extend(host.scripts)
        scripts.extend(service.scripts)

        seen: set[tuple[str, str]] = set()
        for script in scripts:
            key = ((script.id or "").lower(), script.output or "")
            if key in seen:
                continue
            seen.add(key)
            findings.extend(self._nse_findings(host, service, ctx, script))

        # SMB over NetBIOS session service (139) needs a different handshake,
        # so the direct-TCP SMB2 probe is only used on other TCP ports.
        if service.protocol == "tcp" and service.port != 139:
            findings.extend(self._negotiate_check(host, service, ctx))
        if self._deep and _is_primary_smb_service(host, service):
            findings.extend(self._deep_checks(host, service, ctx))
        return findings

    # ---------------------------------------------------------------- deep

    def _run_tool(
        self, command: list[str]
    ) -> tuple[int | None, str, str, str | None]:
        run = self._runner or subprocess.run
        try:
            completed = run(
                command,
                capture_output=True,
                timeout=self._tool_timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return None, "", "", f"timed out after {self._tool_timeout:g}s"
        except OSError as exc:
            return None, "", "", f"could not run: {exc}"

        def decode(value: object) -> str:
            if value is None:
                return ""
            if isinstance(value, bytes):
                return value.decode("utf-8", errors="replace")
            return str(value)

        return completed.returncode, decode(completed.stdout), decode(completed.stderr), None

    def _deep_checks(
        self, host: Host, service: Service, ctx: CheckContext
    ) -> list[Finding]:
        findings: list[Finding] = []
        nmap = shutil.which("nmap")
        smbclient = shutil.which("smbclient")
        smbmap = shutil.which("smbmap")
        enum4linux = shutil.which("enum4linux-ng") or shutil.which("enum4linux")
        findings.extend(self._deep_nmap(host, service, ctx, nmap))
        if smbclient:
            findings.extend(self._deep_smbclient(host, service, ctx, smbclient))
            if self._username is not None:
                findings.extend(
                    self._deep_smbclient(
                        host, service, ctx, smbclient, authenticated=True
                    )
                )
        else:
            ctx.warn("deep SMB: smbclient not found; share listing skipped")
        findings.extend(self._deep_smbmap(host, service, ctx, smbmap))
        findings.extend(self._deep_enum4linux(host, service, ctx, enum4linux))
        return findings

    def _deep_nmap(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        executable: str | None,
    ) -> list[Finding]:
        if not executable:
            ctx.warn("deep SMB: nmap not found; NSE script run skipped")
            return []
        command = [
            executable,
            "-Pn",
            "-p",
            str(service.port),
            "--script",
            _DEEP_NSE_SCRIPTS,
        ]
        if self._username is not None:
            script_args = (
                f"smbusername={self._username},"
                f"smbpassword={self._password}"
            )
            if self._domain:
                script_args += f",smbdomain={self._domain}"
            command.extend(["--script-args", script_args])
        command.extend(["-oX", "-", host.address])
        code, stdout, stderr, error = self._run_tool(command)
        if error:
            ctx.warn(f"deep SMB NSE: {error}")
            return []
        if code != 0:
            detail = _one_line(stderr)[:200] or "no stderr"
            ctx.warn(f"deep SMB NSE: nmap exited with code {code}: {detail}")
            return []
        if not stdout.strip():
            ctx.warn("deep SMB NSE: nmap returned no XML output")
            return []
        ctx.save_artifact("smb-nse.xml", stdout)
        try:
            parsed_scan = parse_nmap_xml_bytes(stdout.encode("utf-8"))
        except NmapParseError as exc:
            ctx.warn(f"deep SMB NSE: could not parse nmap XML: {exc}")
            return []
        findings: list[Finding] = []
        matched = [item for item in parsed_scan.hosts if item.address == host.address]
        for parsed_host in matched or parsed_scan.hosts:
            scripts = list(parsed_host.scripts)
            scripts.extend(
                script
                for parsed_service in parsed_host.services
                for script in parsed_service.scripts
            )
            for script in scripts:
                findings.extend(self._nse_findings(host, service, ctx, script))
        return findings

    def _deep_smbclient(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        executable: str | None,
        *,
        authenticated: bool = False,
    ) -> list[Finding]:
        if not executable:
            return []
        command = [executable, "-L", f"//{host.address}", "--port", str(service.port)]
        if authenticated:
            command.extend(["-U", f"{self._username}%{self._password}"])
            if self._domain:
                command.extend(["-W", self._domain])
            artifact_name = "smbclient-auth.txt"
        else:
            command.append("-N")
            artifact_name = "smbclient-list.txt"
        code, stdout, stderr, error = self._run_tool(command)
        if error:
            ctx.warn(f"deep SMB smbclient: {error}")
            return []
        combined = stdout + (f"\n[stderr]\n{stderr}" if stderr.strip() else "")
        artifact = ctx.save_artifact(artifact_name, combined)
        if code != 0:
            if not _looks_like_auth_denial(combined):
                detail = _one_line(stderr or stdout)[:200] or "no output"
                ctx.warn(f"deep SMB smbclient exited with code {code}: {detail}")
            return []
        shares = parse_smbclient_shares(stdout)
        if authenticated:
            names = ", ".join(share["name"] for share in shares)
            excerpt = (
                "Authenticated share listing succeeded; shares: " + names
                if names
                else "Authenticated share listing succeeded; no shares parsed"
            )
            return [
                Finding(
                    id="smb-authenticated-share-list",
                    host=host.address,
                    port=service.port,
                    protocol=service.protocol,
                    service=service.name or "smb",
                    title="SMB share listing succeeded with supplied credentials",
                    category=Category.INFO,
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source="smbclient-auth",
                            excerpt=banner_excerpt(excerpt),
                            artifact=artifact,
                        )
                    ],
                    next_steps=list(_SHARE_NEXT_STEPS),
                )
            ]
        if shares:
            excerpt = "Null session allowed; shares: " + ", ".join(
                share["name"] for share in shares
            )
        else:
            excerpt = "Null session allowed; smbclient -L succeeded with no shares parsed"
        return [
            Finding(
                id="smb-null-session",
                host=host.address,
                port=service.port,
                protocol=service.protocol,
                service=service.name or "smb",
                title="SMB null session allowed (anonymous share listing)",
                category=Category.AUTH,
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                evidence=[
                    Evidence(
                        source="smbclient-list",
                        excerpt=banner_excerpt(excerpt),
                        artifact=artifact,
                    )
                ],
                next_steps=list(_SHARE_NEXT_STEPS),
            )
        ]

    def _deep_smbmap(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        executable: str | None,
    ) -> list[Finding]:
        if not executable:
            ctx.warn("deep SMB: smbmap not found; skipped")
            return []
        command = [executable, "-H", host.address, "-P", str(service.port)]
        if self._username is not None:
            command.extend(["-u", self._username, "-p", self._password])
            if self._domain:
                command.extend(["-d", self._domain])
        code, stdout, stderr, error = self._run_tool(command)
        if error:
            ctx.warn(f"deep SMB smbmap: {error}")
            return []
        combined = stdout + (f"\n[stderr]\n{stderr}" if stderr.strip() else "")
        artifact = ctx.save_artifact("smbmap.txt", combined)
        if code != 0:
            if not _looks_like_auth_denial(combined):
                detail = _one_line(stderr or stdout)[:200] or "no output"
                ctx.warn(f"deep SMB smbmap exited with code {code}: {detail}")
            return []

        findings: list[Finding] = []
        for share in parse_smbmap_shares(stdout):
            name = share.get("name", "").strip()
            permissions = share.get("permissions", "").strip()
            if not name or name.casefold() == "ipc$":
                continue
            if not permissions or "NO ACCESS" in permissions.upper():
                continue
            if self._username is None:
                finding_id = f"smb-anon-share:{name.casefold()}"
                title = f"Anonymous access to SMB share: {name}"
                severity = (
                    Severity.HIGH
                    if "W" in permissions.upper()
                    else Severity.MEDIUM
                )
            else:
                finding_id = f"smb-share:{name.casefold()}"
                title = f"SMB share accessible: {name}"
                severity = Severity.INFO
            detail = f"{name}: {permissions}"
            if share.get("remark"):
                detail += f" ({share['remark']})"
            findings.append(
                Finding(
                    id=finding_id,
                    host=host.address,
                    port=service.port,
                    protocol=service.protocol,
                    service=service.name or "smb",
                    title=title,
                    category=Category.EXPOSURE,
                    severity=severity,
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source="smbmap",
                            excerpt=banner_excerpt(detail),
                            artifact=artifact,
                        )
                    ],
                    next_steps=list(_SHARE_NEXT_STEPS),
                )
            )
        if findings:
            return findings
        return [
            Finding(
                id="smbmap-enumeration",
                host=host.address,
                port=service.port,
                protocol=service.protocol,
                service=service.name or "smb",
                title="smbmap enumeration completed",
                category=Category.INFO,
                severity=Severity.INFO,
                confidence=Confidence.CONFIRMED,
                evidence=[
                    Evidence(
                        source="smbmap",
                        excerpt=banner_excerpt(stdout) or "(no output)",
                        artifact=artifact,
                    )
                ],
            )
        ]

    def _deep_enum4linux(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        executable: str | None,
    ) -> list[Finding]:
        if not executable:
            ctx.warn("deep SMB: enum4linux not found; skipped")
            return []
        flag = "-A" if "enum4linux-ng" in executable.lower() else "-a"
        command = [executable, flag]
        if self._username is not None:
            command.extend(["-u", self._username, "-p", self._password])
            if self._domain:
                command.extend(["-w", self._domain])
        command.append(host.address)
        code, stdout, stderr, error = self._run_tool(command)
        if error:
            ctx.warn(f"deep SMB enum4linux: {error}")
            return []
        combined = stdout + (f"\n[stderr]\n{stderr}" if stderr.strip() else "")
        artifact = ctx.save_artifact("enum4linux.txt", combined)
        if code != 0:
            if not _looks_like_auth_denial(combined):
                detail = _one_line(stderr or stdout)[:200] or "no output"
                ctx.warn(f"deep SMB enum4linux exited with code {code}: {detail}")
            return []

        findings: list[Finding] = []
        users = parse_enum4linux_users(stdout)
        if users:
            findings.append(
                Finding(
                    id="smb-users-enumerated",
                    host=host.address,
                    port=service.port,
                    protocol=service.protocol,
                    service=service.name or "smb",
                    title=f"SMB users enumerated ({len(users)})",
                    category=Category.INFO,
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source="enum4linux",
                            excerpt=banner_excerpt(", ".join(users)),
                            artifact=artifact,
                        )
                    ],
                )
            )
        groups = parse_enum4linux_groups(stdout)
        if groups:
            findings.append(
                Finding(
                    id="smb-groups-enumerated",
                    host=host.address,
                    port=service.port,
                    protocol=service.protocol,
                    service=service.name or "smb",
                    title=f"SMB groups enumerated ({len(groups)})",
                    category=Category.INFO,
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source="enum4linux",
                            excerpt=banner_excerpt(", ".join(groups)),
                            artifact=artifact,
                        )
                    ],
                )
            )
        if findings:
            return findings
        return [
            Finding(
                id="enum4linux-enumeration",
                host=host.address,
                port=service.port,
                protocol=service.protocol,
                service=service.name or "smb",
                title="enum4linux enumeration completed",
                category=Category.INFO,
                severity=Severity.INFO,
                confidence=Confidence.CONFIRMED,
                evidence=[
                    Evidence(
                        source="enum4linux",
                        excerpt=banner_excerpt(stdout) or "(no output)",
                        artifact=artifact,
                    )
                ],
            )
        ]

    # ------------------------------------------------------------------ NSE

    def _save_nse(
        self, ctx: CheckContext, script_id: str, output: str
    ) -> str:
        text = output if output.endswith("\n") else output + "\n"
        return ctx.save_artifact(f"{script_id.lower()}-nse.txt", text)

    def _nse_findings(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        script: ScriptResult,
    ) -> list[Finding]:
        script_id = (script.id or "").lower()
        output = script.output or ""
        if not output.strip():
            return []
        if script_id == "smb2-security-mode":
            return self._signing_from_nse(host, service, ctx, script_id, output)
        if script_id == "smb-security-mode":
            return self._security_mode_from_nse(
                host, service, ctx, script_id, output
            )
        if script_id == "smb-protocols":
            return self._smb1_from_nse(host, service, ctx, script_id, output)
        if script_id.startswith("smb-vuln-"):
            return self._vuln_from_nse(host, service, ctx, script_id, output)
        if script_id == "smb-os-discovery":
            return self._os_from_nse(host, service, ctx, script_id, output)
        if script_id == "smb-enum-shares":
            return self._shares_from_nse(host, service, ctx, script_id, output)
        if script_id == "smb-enum-users":
            return self._users_from_nse(host, service, ctx, script_id, output)
        if script_id == "smb-enum-groups":
            return self._groups_from_nse(host, service, ctx, script_id, output)
        if script_id == "smb-enum-domains":
            return self._domains_from_nse(host, service, ctx, script_id, output)
        return []

    def _signing_from_nse(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        script_id: str,
        output: str,
    ) -> list[Finding]:
        lowered = output.lower()
        if "enabled but not required" in lowered:
            state = "not_required"
            needle = "enabled but not required"
        elif "signing disabled" in lowered:
            state = "disabled"
            needle = "signing disabled"
        else:
            return []
        line = _find_line(output, needle) or needle
        artifact = self._save_nse(ctx, script_id, output)
        return [
            self._signing_finding(
                host,
                service,
                state,
                Evidence(
                    source=f"nmap-xml:nse:{script_id}",
                    excerpt=banner_excerpt(line),
                    artifact=artifact,
                ),
            )
        ]

    def _smb1_from_nse(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        script_id: str,
        output: str,
    ) -> list[Finding]:
        if not _SMB1_RE.search(output):
            return []
        line = _find_line(output, "nt lm 0.12") or "NT LM 0.12"
        artifact = self._save_nse(ctx, script_id, output)
        return [
            Finding(
                id="smb-v1-enabled",
                host=host.address,
                port=service.port,
                protocol=service.protocol,
                service=service.name or "smb",
                title="SMBv1 (NT LM 0.12) is supported",
                category=Category.MISCONFIG,
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                evidence=[
                    Evidence(
                        source=f"nmap-xml:nse:{script_id}",
                        excerpt=banner_excerpt(line),
                        artifact=artifact,
                    )
                ],
                next_steps=list(_SMB1_NEXT_STEPS),
            )
        ]

    def _security_mode_from_nse(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        script_id: str,
        output: str,
    ) -> list[Finding]:
        match = re.search(
            r"message_signing\s*:\s*([^\n]+)", output, re.IGNORECASE
        )
        if not match:
            return []
        value = match.group(1).strip().lower()
        if value.startswith("disabled"):
            state = "disabled"
        elif value.startswith("supported"):
            state = "not_required"
        else:
            return []
        line = _find_line(output, "message_signing") or "message_signing"
        artifact = self._save_nse(ctx, script_id, output)
        return [
            self._signing_finding(
                host,
                service,
                state,
                Evidence(
                    source=f"nmap-xml:nse:{script_id}",
                    excerpt=banner_excerpt(line),
                    artifact=artifact,
                ),
            )
        ]

    def _vuln_from_nse(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        script_id: str,
        output: str,
    ) -> list[Finding]:
        if not _VULNERABLE_RE.search(output):
            return []
        match_line = next(
            (
                _line_text(raw)
                for raw in output.splitlines()
                if _VULNERABLE_RE.search(raw)
            ),
            None,
        )
        if not match_line:
            return []
        cves = sorted(
            {match.group(0).upper() for match in _CVE_RE.finditer(output)}
        )
        artifact = self._save_nse(ctx, script_id, output)
        if script_id == "smb-vuln-ms17-010":
            title = "MS17-010 (EternalBlue) reported vulnerable by Nmap"
        else:
            title = f"Nmap script {script_id} reports the target as vulnerable"
        return [
            Finding(
                id=script_id,
                host=host.address,
                port=service.port,
                protocol=service.protocol,
                service=service.name or "smb",
                title=title,
                category=Category.VULNERABILITY,
                severity=Severity.HIGH,
                confidence=Confidence.LIKELY,
                evidence=[
                    Evidence(
                        source=f"nmap-xml:nse:{script_id}",
                        excerpt=banner_excerpt(match_line),
                        artifact=artifact,
                    )
                ],
                cve=cves,
                next_steps=list(_VULN_NEXT_STEPS),
            )
        ]

    def _os_from_nse(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        script_id: str,
        output: str,
    ) -> list[Finding]:
        parts: list[str] = []
        for raw in output.splitlines():
            text = _line_text(raw)
            if any(text.startswith(label) for label in _OS_LABELS):
                if text not in parts:
                    parts.append(text)
        if not parts:
            return []
        artifact = self._save_nse(ctx, script_id, output)
        return [
            Finding(
                id="smb-os-discovery",
                host=host.address,
                port=service.port,
                protocol=service.protocol,
                service=service.name or "smb",
                title="SMB OS discovery information",
                category=Category.INFO,
                severity=Severity.INFO,
                confidence=Confidence.CONFIRMED,
                evidence=[
                    Evidence(
                        source=f"nmap-xml:nse:{script_id}",
                        excerpt=banner_excerpt("; ".join(parts)),
                        artifact=artifact,
                    )
                ],
            )
        ]

    def _shares_from_nse(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        script_id: str,
        output: str,
    ) -> list[Finding]:
        shares = parse_smb_enum_shares(output)
        findings: list[Finding] = []
        artifact: str | None = None
        for share in shares:
            name = (share.get("name") or "").strip()
            if not name or name.casefold() == "ipc$":
                continue
            anonymous_access = share.get("anonymous_access", "")
            if not _has_smb_access(anonymous_access):
                continue
            if artifact is None:
                artifact = self._save_nse(ctx, script_id, output)
            writable = "w" in anonymous_access.lower()
            share_type = share.get("type", "")
            detail = (
                f"{name} ({share_type}): Anonymous access: {anonymous_access}"
                if share_type
                else f"{name}: Anonymous access: {anonymous_access}"
            )
            findings.append(
                Finding(
                    id=f"smb-anon-share:{name.casefold()}",
                    host=host.address,
                    port=service.port,
                    protocol=service.protocol,
                    service=service.name or "smb",
                    title=f"Anonymous access to SMB share: {name}",
                    category=Category.EXPOSURE,
                    severity=(
                        Severity.HIGH if writable else Severity.MEDIUM
                    ),
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source=f"nmap-xml:nse:{script_id}",
                            excerpt=banner_excerpt(detail),
                            artifact=artifact,
                        )
                    ],
                    next_steps=list(_SHARE_NEXT_STEPS),
                )
            )
        return findings

    def _users_from_nse(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        script_id: str,
        output: str,
    ) -> list[Finding]:
        users = parse_smb_users(output)
        if not users:
            return []
        artifact = self._save_nse(ctx, script_id, output)
        return [
            Finding(
                id="smb-users-enumerated",
                host=host.address,
                port=service.port,
                protocol=service.protocol,
                service=service.name or "smb",
                title=f"SMB users enumerated ({len(users)})",
                category=Category.INFO,
                severity=Severity.INFO,
                confidence=Confidence.CONFIRMED,
                evidence=[
                    Evidence(
                        source=f"nmap-xml:nse:{script_id}",
                        excerpt=banner_excerpt(", ".join(users)),
                        artifact=artifact,
                    )
                ],
            )
        ]

    def _groups_from_nse(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        script_id: str,
        output: str,
    ) -> list[Finding]:
        groups = parse_smb_groups(output)
        if not groups:
            return []
        artifact = self._save_nse(ctx, script_id, output)
        summary = "; ".join(
            f"{name}: {', '.join(members) if members else '<empty>'}"
            for name, members in groups
        )
        return [
            Finding(
                id="smb-groups-enumerated",
                host=host.address,
                port=service.port,
                protocol=service.protocol,
                service=service.name or "smb",
                title=f"SMB groups enumerated ({len(groups)})",
                category=Category.INFO,
                severity=Severity.INFO,
                confidence=Confidence.CONFIRMED,
                evidence=[
                    Evidence(
                        source=f"nmap-xml:nse:{script_id}",
                        excerpt=banner_excerpt(summary),
                        artifact=artifact,
                    )
                ],
            )
        ]

    def _domains_from_nse(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        script_id: str,
        output: str,
    ) -> list[Finding]:
        domains = parse_smb_domains(output)
        if not domains:
            return []
        artifact = self._save_nse(ctx, script_id, output)
        names = ", ".join(str(domain["name"]) for domain in domains)
        summary_parts: list[str] = []
        for domain in domains:
            fields = domain["fields"]
            assert isinstance(fields, list)
            interesting = [
                field
                for field in fields
                if field.startswith("Passwords:") or field.startswith("Account lockout")
            ]
            if interesting:
                summary_parts.append(
                    f"{domain['name']}: " + "; ".join(interesting)
                )
        excerpt = " | ".join(summary_parts) if summary_parts else names
        return [
            Finding(
                id="smb-domains-enumerated",
                host=host.address,
                port=service.port,
                protocol=service.protocol,
                service=service.name or "smb",
                title=f"SMB domains enumerated: {names}",
                category=Category.INFO,
                severity=Severity.INFO,
                confidence=Confidence.CONFIRMED,
                evidence=[
                    Evidence(
                        source=f"nmap-xml:nse:{script_id}",
                        excerpt=banner_excerpt(excerpt),
                        artifact=artifact,
                    )
                ],
            )
        ]

    # ------------------------------------------------------------- active

    def _signing_finding(
        self,
        host: Host,
        service: Service,
        state: str,
        evidence: Evidence,
    ) -> Finding:
        if state == "not_required":
            finding_id = "smb-signing-not-required"
            title = "SMB signing is not required"
        elif state == "disabled":
            finding_id = "smb-signing-disabled"
            title = "SMB signing is disabled"
        else:  # pragma: no cover - callers only pass the two states above
            raise ValueError(state)
        return Finding(
            id=finding_id,
            host=host.address,
            port=service.port,
            protocol=service.protocol,
            service=service.name or "smb",
            title=title,
            category=Category.MISCONFIG,
            severity=Severity.MEDIUM,
            confidence=Confidence.CONFIRMED,
            evidence=[evidence],
            next_steps=list(_SIGNING_NEXT_STEPS),
        )

    def _negotiate_check(
        self, host: Host, service: Service, ctx: CheckContext
    ) -> list[Finding]:
        try:
            result = negotiate_smb2(host.address, service.port, ctx.timeout)
        except SmbProtocolError as exc:
            ctx.warn(f"SMB2 negotiate probe failed: {exc}")
            return []

        state = result.signing_state
        label = {
            "required": "signing required",
            "not_required": "signing enabled but not required",
            "disabled": "signing disabled",
        }[state]
        artifact_text = "\n".join(
            [
                "# Racon SMB2 negotiate probe",
                f"# target: {host.address}:{service.port}/{service.protocol}",
                f"# dialect: {result.dialect_name} (0x{result.dialect:04x})",
                f"# security_mode: 0x{result.security_mode:04x} ({label})",
                f"# capabilities: 0x{result.capabilities:08x}",
                f"# elapsed: {result.elapsed:.3f}s",
                "---",
                f"raw_response: {len(result.raw)} bytes",
                result.raw.hex(),
                "",
            ]
        )
        artifact = ctx.save_artifact("smb-negotiate.txt", artifact_text)
        excerpt = banner_excerpt(
            f"SMB {result.dialect_name}; security mode "
            f"0x{result.security_mode:04x}: {label}"
        )
        if state == "required":
            return [
                Finding(
                    id="smb-negotiate",
                    host=host.address,
                    port=service.port,
                    protocol=service.protocol,
                    service=service.name or "smb",
                    title=f"SMB signing is required (SMB {result.dialect_name})",
                    category=Category.INFO,
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source="smb2-negotiate",
                            excerpt=excerpt,
                            artifact=artifact,
                        )
                    ],
                )
            ]
        return [
            self._signing_finding(
                host,
                service,
                state,
                Evidence(
                    source="smb2-negotiate",
                    excerpt=excerpt,
                    artifact=artifact,
                ),
            )
        ]
