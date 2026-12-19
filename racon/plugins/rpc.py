"""RPC / rpcbind / NFS service plugin (ports 111 and 2049).

Default checks:
- NSE reuse for rpcinfo, nfs-showmount, nfs-ls and nfs-statfs

Deep checks:
- run rpcinfo, nfs-showmount, nfs-ls and nfs-statfs with Nmap
- flag NFS exports accessible to any host and exports writable by the
  current access (from nfs-ls access flags)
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

RPC_SERVICE_NAMES = frozenset(
    {
        "rpcbind",
        "sunrpc",
        "portmapper",
        "nfs",
        "nfs_acl",
        "mountd",
        "rquotad",
        "nlockmgr",
        "status",
    }
)
RPC_PORTS = frozenset({111, 2049})
_DEEP_RPC_SCRIPTS = "rpcinfo,nfs-showmount,nfs-ls,nfs-statfs"
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9_.-]+")
_WRITABLE_ACCESS = {"Modify", "Extend", "Delete"}


def parse_nfs_exports(output: str) -> list[dict[str, object]]:
    """Parse nfs-showmount/ showmount -e lines into path + client list."""
    exports: list[dict[str, object]] = []
    for raw in (output or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        path = parts[0]
        if not path.startswith("/"):
            continue
        if set(path) <= {"-", " "}:
            continue
        exports.append({"path": path, "clients": parts[1:]})
    return exports


def parse_nfs_ls_volumes(output: str) -> list[dict[str, object]]:
    """Extract volume paths and access flags from nfs-ls output."""
    lines = (output or "").splitlines()
    volumes: list[dict[str, object]] = []
    for index, raw in enumerate(lines):
        stripped = raw.strip()
        if not stripped.startswith("Volume "):
            continue
        path = stripped[len("Volume ") :].strip()
        access: list[str] = []
        for following in lines[index + 1 : index + 3]:
            text = following.strip()
            if text.lower().startswith("access:"):
                access = text.split(":", 1)[1].split()
                break
        writable = any(token in _WRITABLE_ACCESS for token in access)
        volumes.append({"path": path, "access": access, "writable": writable})
    return volumes


def _is_rpc_service(service: Service) -> bool:
    name = (service.name or "").strip().lower()
    return name in RPC_SERVICE_NAMES or service.port in RPC_PORTS


def _is_primary_rpc_service(host: Host, service: Service) -> bool:
    candidates = [item for item in host.services if _is_rpc_service(item)]
    if not candidates:
        return False

    def priority(item: Service) -> tuple[int, int, int, str]:
        order = {111: 0, 2049: 1}.get(item.port, 2)
        return (
            order,
            0 if item.protocol == "tcp" else 1,
            item.port,
            item.protocol,
        )

    return min(candidates, key=priority) is service


def _rpc_ports(host: Host, service: Service) -> list[int]:
    ports = {111, 2049, service.port}
    for item in host.services:
        if _is_rpc_service(item):
            ports.add(item.port)
    return sorted(ports)


class RpcPlugin(ServicePlugin):
    name = "rpc"
    service_names = RPC_SERVICE_NAMES
    ports = RPC_PORTS

    def __init__(
        self,
        *,
        deep: bool = False,
        tool_timeout: float = 300.0,
        runner: Callable[..., subprocess.CompletedProcess] | None = None,
    ) -> None:
        self._deep = deep
        self._tool_timeout = tool_timeout
        self._runner = runner

    def run(
        self, host: Host, service: Service, ctx: CheckContext
    ) -> list[Finding]:
        if not _is_primary_rpc_service(host, service):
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
        if script_id not in {"rpcinfo", "nfs-showmount", "nfs-ls", "nfs-statfs"}:
            return []
        artifact = self._save_nse(ctx, script.id, output)
        common = {
            "host": host.address,
            "port": service.port,
            "protocol": service.protocol,
            "service": service.name or "rpc",
        }

        if script_id == "rpcinfo":
            return [
                Finding(
                    id="rpcinfo",
                    title="RPC programs registered with rpcbind",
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
                    **common,
                )
            ]

        if script_id == "nfs-showmount":
            exports = parse_nfs_exports(output)
            if not exports:
                return []
            detail = "; ".join(
                f"{item['path']} -> {', '.join(item['clients'])}"
                for item in exports
            )
            findings = [
                Finding(
                    id="nfs-exports",
                    title=f"NFS exports available ({len(exports)})",
                    category=Category.INFO,
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source="nse",
                            excerpt=banner_excerpt(detail),
                            artifact=artifact,
                        )
                    ],
                    **common,
                )
            ]
            wildcard = [
                item
                for item in exports
                if "*" in item["clients"] or "0.0.0.0/0" in item["clients"]
            ]
            if wildcard:
                title = (
                    "NFS export accessible to any host"
                    if len(wildcard) == 1
                    else f"NFS exports accessible to any host ({len(wildcard)})"
                )
                wildcard_detail = "; ".join(
                    f"{item['path']} ({' '.join(item['clients'])})"
                    for item in wildcard
                )
                findings.append(
                    Finding(
                        id="nfs-world-export",
                        title=title,
                        category=Category.EXPOSURE,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED,
                        evidence=[
                            Evidence(
                                source="nse",
                                excerpt=banner_excerpt(wildcard_detail),
                                artifact=artifact,
                            )
                        ],
                        next_steps=[
                            "Restrict NFS exports to required hosts and review export options."
                        ],
                        **common,
                    )
                )
            return findings

        if script_id == "nfs-ls":
            volumes = parse_nfs_ls_volumes(output)
            findings = [
                Finding(
                    id="nfs-ls",
                    title="NFS file listings",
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
                    **common,
                )
            ]
            writable = [item for item in volumes if item["writable"]]
            if writable:
                title = (
                    "NFS export writable by current access"
                    if len(writable) == 1
                    else f"NFS exports writable by current access ({len(writable)})"
                )
                writable_detail = "; ".join(
                    f"{item['path']}: {' '.join(item['access'])}"
                    for item in writable
                )
                findings.append(
                    Finding(
                        id="nfs-writable-exports",
                        title=title,
                        category=Category.EXPOSURE,
                        severity=Severity.HIGH,
                        confidence=Confidence.CONFIRMED,
                        evidence=[
                            Evidence(
                                source="nse",
                                excerpt=banner_excerpt(writable_detail),
                                artifact=artifact,
                            )
                        ],
                        next_steps=[
                            "Review write access on these NFS exports; do not modify files unless it is in scope."
                        ],
                        **common,
                    )
                )
            return findings

        if script_id == "nfs-statfs":
            return [
                Finding(
                    id="nfs-statfs",
                    title="NFS filesystem statistics",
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
                    **common,
                )
            ]
        return []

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

    def _deep_checks(
        self, host: Host, service: Service, ctx: CheckContext
    ) -> list[Finding]:
        nmap = shutil.which("nmap")
        if not nmap:
            ctx.warn("deep RPC: nmap not found; NFS/rpcbind enumeration skipped")
            return []
        ports = ",".join(str(port) for port in _rpc_ports(host, service))
        command = [
            nmap,
            "-Pn",
            "-p",
            ports,
            "--script",
            _DEEP_RPC_SCRIPTS,
            "-oX",
            "-",
            host.address,
        ]
        code, stdout, stderr, error = self._run_tool(command)
        if error:
            ctx.warn(f"deep RPC NSE: {error}")
            return []
        if code != 0:
            detail = " ".join(stderr.split())[:200] or "no stderr"
            ctx.warn(f"deep RPC NSE: nmap exited with code {code}: {detail}")
            return []
        if not stdout.strip():
            ctx.warn("deep RPC NSE: nmap returned no XML output")
            return []
        ctx.save_artifact("rpc-nse.xml", stdout)
        try:
            parsed_scan = parse_nmap_xml_bytes(stdout.encode("utf-8"))
        except NmapParseError as exc:
            ctx.warn(f"deep RPC NSE: could not parse nmap XML: {exc}")
            return []
        findings: list[Finding] = []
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
