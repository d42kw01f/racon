"""SNMP service plugin (161/UDP).

Default checks:
- NSE reuse for snmp-brute and the common SNMP enumeration scripts

Deep checks:
- community discovery with Nmap snmp-brute (default Nmap list or a custom list)
- enumeration with Nmap SNMP scripts using the first valid community
- optional explicit community via --snmp-community (skips discovery)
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
from .base import CheckContext, ServicePlugin

SNMP_SERVICE_NAMES = frozenset({"snmp"})
SNMP_PORTS = frozenset({161})
_DEEP_SNMP_SCRIPTS = ",".join(
    [
        "snmp-info",
        "snmp-sysdescr",
        "snmp-interfaces",
        "snmp-netstat",
        "snmp-processes",
        "snmp-win32-system",
        "snmp-win32-users",
        "snmp-win32-shares",
        "snmp-win32-services",
        "snmp-win32-software",
    ]
)
_SNMP_SCRIPT_TITLES = {
    "snmp-info": "SNMP engine information",
    "snmp-sysdescr": "SNMP system description",
    "snmp-interfaces": "SNMP network interfaces",
    "snmp-netstat": "SNMP listening ports",
    "snmp-processes": "SNMP running processes",
    "snmp-win32-system": "SNMP Windows system information",
    "snmp-win32-users": "SNMP Windows users",
    "snmp-win32-shares": "SNMP Windows shares",
    "snmp-win32-services": "SNMP Windows services",
    "snmp-win32-software": "SNMP installed software",
}
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9_.-]+")
_BRUTE_LINE_RE = re.compile(
    r"^\s*(?P<community>.+?)\s+-\s+Valid credentials\s*$", re.I
)


def _one_line(value: object) -> str:
    return " ".join(str(value).split())


def parse_snmp_brute(output: str) -> list[str]:
    communities: list[str] = []
    for raw in (output or "").splitlines():
        match = _BRUTE_LINE_RE.match(raw)
        if not match:
            continue
        community = match.group("community").strip()
        if community and community not in communities:
            communities.append(community)
    return communities


def _is_snmp_service(service: Service) -> bool:
    name = (service.name or "").strip().lower()
    return name in SNMP_SERVICE_NAMES or service.port in SNMP_PORTS


def _is_primary_snmp_service(host: Host, service: Service) -> bool:
    candidates = [item for item in host.services if _is_snmp_service(item)]
    if not candidates:
        return False

    def priority(item: Service) -> tuple[int, int, str, int]:
        return (
            0 if item.port == 161 else 1,
            0 if item.protocol == "udp" else 1,
            item.protocol,
            item.port,
        )

    return min(candidates, key=priority) is service


class SnmpPlugin(ServicePlugin):
    name = "snmp"
    service_names = SNMP_SERVICE_NAMES
    ports = SNMP_PORTS

    def __init__(
        self,
        *,
        deep: bool = False,
        community: str | None = None,
        communities: str | None = None,
        tool_timeout: float = 300.0,
        runner: Callable[..., subprocess.CompletedProcess] | None = None,
    ) -> None:
        self._deep = deep
        self._community = (community or "").strip() or None
        self._communities = str(communities) if communities else None
        self._tool_timeout = tool_timeout
        self._runner = runner

    def run(
        self, host: Host, service: Service, ctx: CheckContext
    ) -> list[Finding]:
        if not _is_primary_snmp_service(host, service):
            return []
        findings: list[Finding] = []
        seen: set[tuple[str, str]] = set()
        for script in service.scripts:
            key = ((script.id or "").lower(), script.output or "")
            if key in seen:
                continue
            seen.add(key)
            findings.extend(self._nse_findings(host, service, ctx, script))
        if self._deep:
            findings.extend(self._deep_checks(host, service, ctx))
        return findings

    # ---------------------------------------------------------------- NSE

    def _save_nse(
        self, ctx: CheckContext, script_id: str, output: str
    ) -> str:
        safe = _SAFE_NAME_RE.sub("_", script_id or "script")
        text = output if output.endswith("\n") else output + "\n"
        return ctx.save_artifact(f"{safe.lower()}-nse.txt", text)

    def _nse_findings(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        script: ScriptResult,
    ) -> list[Finding]:
        script_id = (script.id or "").strip().lower()
        output = script.output or ""
        if not output.strip():
            return []

        if script_id == "snmp-brute":
            communities = parse_snmp_brute(output)
            if not communities:
                return []
            artifact = self._save_nse(ctx, script.id, output)
            if len(communities) == 1:
                title = "SNMP community string accepted"
            else:
                title = f"SNMP community strings accepted ({len(communities)})"
            return [
                Finding(
                    id="snmp-community",
                    host=host.address,
                    port=service.port,
                    protocol=service.protocol,
                    service=service.name or "snmp",
                    title=title,
                    category=Category.AUTH,
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source="nse",
                            excerpt=banner_excerpt(", ".join(communities)),
                            artifact=artifact,
                        )
                    ],
                    next_steps=[
                        "Restrict SNMP access to trusted management hosts and change weak community strings."
                    ],
                )
            ]

        title = _SNMP_SCRIPT_TITLES.get(script_id)
        if title is None:
            return []
        artifact = self._save_nse(ctx, script.id, output)
        return [
            Finding(
                id=script_id,
                host=host.address,
                port=service.port,
                protocol=service.protocol,
                service=service.name or "snmp",
                title=title,
                category=Category.INFO,
                severity=Severity.INFO,
                confidence=Confidence.CONFIRMED,
                evidence=[
                    Evidence(
                        source="nse",
                        excerpt=banner_excerpt(output),
                        artifact=artifact,
                    )
                ],
            )
        ]

    # --------------------------------------------------------------- deep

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

    def _parse_nmap_scripts(
        self, host: Host, service: Service, ctx: CheckContext, stdout: str
    ) -> list[Finding]:
        findings: list[Finding] = []
        try:
            parsed_scan = parse_nmap_xml_bytes(stdout.encode("utf-8"))
        except NmapParseError as exc:
            ctx.warn(f"deep SNMP: could not parse nmap XML: {exc}")
            return findings
        hosts = [
            item for item in parsed_scan.hosts if item.address == host.address
        ] or parsed_scan.hosts
        for parsed_host in hosts:
            scripts = list(parsed_host.scripts)
            scripts.extend(
                script
                for parsed_service in parsed_host.services
                for script in parsed_service.scripts
            )
            seen: set[tuple[str, str]] = set()
            for script in scripts:
                key = ((script.id or "").lower(), script.output or "")
                if key in seen:
                    continue
                seen.add(key)
                findings.extend(self._nse_findings(host, service, ctx, script))
        return findings

    def _deep_checks(
        self, host: Host, service: Service, ctx: CheckContext
    ) -> list[Finding]:
        nmap = shutil.which("nmap")
        if not nmap:
            ctx.warn("deep SNMP: nmap not found; SNMP enumeration skipped")
            return []
        community = self._community
        findings: list[Finding] = []
        if community is None:
            discovery = [
                nmap,
                "-Pn",
                "-sU",
                "-p",
                str(service.port),
                "--script",
                "snmp-brute",
            ]
            if self._communities:
                discovery.extend(
                    [
                        "--script-args",
                        f"snmp-brute.communitiesdb={self._communities}",
                    ]
                )
            discovery.extend(["-oX", "-", host.address])
            code, stdout, stderr, error = self._run_tool(discovery)
            if error:
                ctx.warn(f"deep SNMP community discovery: {error}")
                return []
            if code != 0:
                detail = _one_line(stderr)[:200] or "no stderr"
                ctx.warn(
                    f"deep SNMP community discovery: nmap exited with code {code}: {detail}"
                )
                return []
            if not stdout.strip():
                ctx.warn("deep SNMP community discovery: nmap returned no XML output")
                return []
            ctx.save_artifact("snmp-brute.xml", stdout)
            findings.extend(
                self._parse_nmap_scripts(host, service, ctx, stdout)
            )
            try:
                parsed_scan = parse_nmap_xml_bytes(stdout.encode("utf-8"))
            except NmapParseError:
                return findings
            communities: list[str] = []
            for parsed_host in parsed_scan.hosts:
                scripts = list(parsed_host.scripts)
                scripts.extend(
                    script
                    for parsed_service in parsed_host.services
                    for script in parsed_service.scripts
                )
                for script in scripts:
                    if (script.id or "").strip().lower() == "snmp-brute":
                        communities.extend(parse_snmp_brute(script.output or ""))
            communities = list(dict.fromkeys(communities))
            if not communities:
                return findings
            community = communities[0]

        enumeration = [
            nmap,
            "-Pn",
            "-sU",
            "-p",
            str(service.port),
            "--script",
            _DEEP_SNMP_SCRIPTS,
            "--script-args",
            f"creds.snmp={community},snmp.version=v2c",
            "-oX",
            "-",
            host.address,
        ]
        code, stdout, stderr, error = self._run_tool(enumeration)
        if error:
            ctx.warn(f"deep SNMP enumeration: {error}")
            return findings
        if code != 0:
            detail = _one_line(stderr)[:200] or "no stderr"
            ctx.warn(
                f"deep SNMP enumeration: nmap exited with code {code}: {detail}"
            )
            return findings
        if not stdout.strip():
            ctx.warn("deep SNMP enumeration: nmap returned no XML output")
            return findings
        ctx.save_artifact("snmp-enum.xml", stdout)
        findings.extend(self._parse_nmap_scripts(host, service, ctx, stdout))
        return findings
