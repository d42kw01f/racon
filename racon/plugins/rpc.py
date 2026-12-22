"""RPC / rpcbind / NFS service plugin (ports 111 and 2049).

Default checks:
- NSE reuse for rpcinfo, nfs-showmount, nfs-ls and nfs-statfs

Deep checks:
- run rpcinfo, nfs-showmount, nfs-ls and nfs-statfs with Nmap
- flag NFS exports accessible to any host and exports writable by the
  current access (from nfs-ls access flags)
- with nfs_mount (requires root), mount discovered exports read-only,
  list their files and optionally download readable regular files
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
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
_NFS_MOUNT_OPTIONS = "ro,nolock,soft,timeo=30,retrans=2"
_NFS_MAX_EXPORTS = 8
_NFS_FIND_MAX_DEPTH = 6
_NFS_MAX_LIST_ENTRIES = 1000
_NFS_DOWNLOAD_MAX_FILES = 20
_NFS_DOWNLOAD_MAX_BYTES = 2 * 1024 * 1024
_NFS_DOWNLOAD_MAX_TOTAL_BYTES = 20 * 1024 * 1024
_NFS_TOOL_TIMEOUT = 30.0


@dataclass(frozen=True)
class NfsEntry:
    kind: str
    size: int
    path: str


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


def parse_nfs_find_listing(output: str) -> list[NfsEntry]:
    """Parse ``find -printf '%y\\t%s\\t%P\\n'`` output safely."""
    entries: list[NfsEntry] = []
    for raw in (output or "").splitlines():
        parts = raw.split("\t", 2)
        if len(parts) < 3:
            continue
        kind, size_text, path_text = parts
        if kind not in {"f", "d", "l"}:
            continue
        path = path_text.strip()
        if not path or path in {".", ".."} or path.startswith("/"):
            continue
        pure = PurePosixPath(path)
        if ".." in pure.parts or "." in pure.parts:
            continue
        try:
            size = int(size_text)
        except ValueError:
            size = 0
        entries.append(NfsEntry(kind=kind, size=max(0, size), path=path))
    return entries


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
        nfs_mount: bool = False,
        nfs_download: bool = False,
    ) -> None:
        self._deep = deep
        self._tool_timeout = tool_timeout
        self._runner = runner
        self._nfs_mount = nfs_mount or nfs_download
        self._nfs_download = nfs_download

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
            deep_findings, exports = self._deep_checks(host, service, ctx)
            findings.extend(deep_findings)
            if self._nfs_mount and exports:
                findings.extend(self._browse_exports(host, service, ctx, exports))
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
        self, command: list[str], *, timeout: float | None = None
    ) -> tuple[int | None, str, str, str | None]:
        run = self._runner or subprocess.run
        limit = self._tool_timeout if timeout is None else timeout
        try:
            completed = run(
                command,
                capture_output=True,
                timeout=limit,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return None, "", "", f"timed out after {limit:g}s"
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
    ) -> tuple[list[Finding], list[str]]:
        nmap = shutil.which("nmap")
        if not nmap:
            ctx.warn("deep RPC: nmap not found; NFS/rpcbind enumeration skipped")
            return [], []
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
            return [], []
        if code != 0:
            detail = " ".join(stderr.split())[:200] or "no stderr"
            ctx.warn(f"deep RPC NSE: nmap exited with code {code}: {detail}")
            return [], []
        if not stdout.strip():
            ctx.warn("deep RPC NSE: nmap returned no XML output")
            return [], []
        ctx.save_artifact("rpc-nse.xml", stdout)
        try:
            parsed_scan = parse_nmap_xml_bytes(stdout.encode("utf-8"))
        except NmapParseError as exc:
            ctx.warn(f"deep RPC NSE: could not parse nmap XML: {exc}")
            return [], []
        findings: list[Finding] = []
        exports: list[str] = []
        volumes: list[str] = []
        seen_exports: set[str] = set()
        seen_volumes: set[str] = set()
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
                script_id = (script.id or "").strip().lower()
                output = script.output or ""
                if script_id == "nfs-showmount":
                    for item in parse_nfs_exports(output):
                        path = str(item["path"])
                        if path not in seen_exports:
                            seen_exports.add(path)
                            exports.append(path)
                elif script_id == "nfs-ls":
                    for item in parse_nfs_ls_volumes(output):
                        path = str(item["path"])
                        if path not in seen_volumes:
                            seen_volumes.add(path)
                            volumes.append(path)
                findings.extend(self._nse_findings(host, service, ctx, script))
        return findings, exports or volumes

    @staticmethod
    def _tool_error_detail(
        code: int | None,
        stdout: str,
        stderr: str,
        error: str | None,
    ) -> str:
        if error:
            return error
        detail = " ".join((stderr or stdout).split())[:200]
        return f"exit code {code}: {detail or 'no output'}"

    def _browse_exports(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        exports: list[str],
    ) -> list[Finding]:
        geteuid = getattr(os, "geteuid", None)
        if geteuid is None or geteuid() != 0:
            ctx.warn(
                "NFS browse: mounting exports requires root (run with sudo); skipped"
            )
            return []
        mount_bin = shutil.which("mount")
        umount_bin = shutil.which("umount")
        find_bin = shutil.which("find")
        tools = {"mount": mount_bin, "umount": umount_bin, "find": find_bin}
        missing = [name for name, path in tools.items() if not path]
        if missing:
            ctx.warn(
                "NFS browse: missing " + ", ".join(missing) + "; skipped"
            )
            return []
        assert mount_bin and umount_bin and find_bin

        selected = exports[:_NFS_MAX_EXPORTS]
        if len(exports) > len(selected):
            ctx.warn(
                f"NFS browse: mounting only the first {_NFS_MAX_EXPORTS} of "
                f"{len(exports)} exports"
            )
        tool_timeout = min(self._tool_timeout, _NFS_TOOL_TIMEOUT)
        temp_root = Path(tempfile.mkdtemp(prefix="racon-nfs-"))
        findings: list[Finding] = []
        common = {
            "host": host.address,
            "port": service.port,
            "protocol": service.protocol,
            "service": service.name or "rpc",
        }
        try:
            for index, raw_export in enumerate(selected, 1):
                export_path = (
                    raw_export if raw_export.startswith("/") else "/" + raw_export
                )
                source = (
                    f"[{host.address}]:{export_path}"
                    if ":" in host.address
                    else f"{host.address}:{export_path}"
                )
                mountpoint = temp_root / f"export-{index:02d}"
                mountpoint.mkdir()
                mounted = False
                try:
                    code, stdout, stderr, error = self._run_tool(
                        [
                            mount_bin,
                            "-t",
                            "nfs",
                            "-o",
                            _NFS_MOUNT_OPTIONS,
                            source,
                            str(mountpoint),
                        ],
                        timeout=tool_timeout,
                    )
                    if error or code != 0:
                        detail = self._tool_error_detail(
                            code, stdout, stderr, error
                        )
                        ctx.warn(f"NFS browse: mount {source} failed: {detail}")
                        continue
                    mounted = True

                    code, stdout, stderr, error = self._run_tool(
                        [
                            find_bin,
                            str(mountpoint),
                            "-xdev",
                            "-mindepth",
                            "1",
                            "-maxdepth",
                            str(_NFS_FIND_MAX_DEPTH),
                            "-printf",
                            r"%y\t%s\t%P\n",
                        ],
                        timeout=tool_timeout,
                    )
                    if error or code != 0:
                        detail = self._tool_error_detail(
                            code, stdout, stderr, error
                        )
                        ctx.warn(
                            f"NFS browse: listing {export_path} failed: {detail}"
                        )
                        continue

                    raw_lines = stdout.splitlines()
                    truncated = len(raw_lines) > _NFS_MAX_LIST_ENTRIES
                    if truncated:
                        raw_lines = raw_lines[:_NFS_MAX_LIST_ENTRIES]
                        ctx.warn(
                            f"NFS browse: listing {export_path} truncated at "
                            f"{_NFS_MAX_LIST_ENTRIES} entries"
                        )
                    entries = parse_nfs_find_listing("\n".join(raw_lines))
                    listing_text = "\n".join(
                        [
                            "# Racon NFS read-only export listing",
                            f"# target: {host.address}",
                            f"# export: {export_path}",
                            f"# source: {source}",
                            f"# mount options: {_NFS_MOUNT_OPTIONS}",
                            f"# find max depth: {_NFS_FIND_MAX_DEPTH}",
                            f"# max entries: {_NFS_MAX_LIST_ENTRIES}",
                            f"# truncated: {'yes' if truncated else 'no'}",
                            f"# entries: {len(entries)}",
                            "TYPE  SIZE  PATH",
                            *raw_lines,
                        ]
                    ) + "\n"
                    artifact = ctx.save_artifact(
                        f"nfs-browse-{index:02d}.txt", listing_text
                    )

                    downloaded: list[tuple[str, int, str]] = []
                    if self._nfs_download:
                        downloaded = self._download_nfs_files(
                            ctx, mountpoint, index, entries
                        )
                    dirs = sum(1 for entry in entries if entry.kind == "d")
                    files = sum(1 for entry in entries if entry.kind == "f")
                    detail = (
                        f"{export_path}: {dirs} directories, {files} files"
                    )
                    if downloaded:
                        detail += f"; downloaded {len(downloaded)} files"
                    preview = ", ".join(
                        entry.path + ("/" if entry.kind == "d" else "")
                        for entry in entries[:12]
                    )
                    if preview:
                        detail += "; " + preview
                    if truncated:
                        detail += (
                            f"; listing truncated at {_NFS_MAX_LIST_ENTRIES} entries"
                        )
                    noun = "entry" if len(entries) == 1 else "entries"
                    findings.append(
                        Finding(
                            id=f"nfs-browse:{index}",
                            title=(
                                f"NFS export browsed read-only: {export_path} "
                                f"({len(entries)} {noun})"
                            ),
                            category=Category.INFO,
                            severity=Severity.INFO,
                            confidence=Confidence.CONFIRMED,
                            evidence=[
                                Evidence(
                                    source="nfs-browse",
                                    excerpt=banner_excerpt(detail),
                                    artifact=artifact,
                                )
                            ],
                            next_steps=[
                                "Review the read-only NFS file listing; retrieve only files within scope."
                            ],
                            **common,
                        )
                    )
                    if downloaded:
                        findings.append(
                            Finding(
                                id=f"nfs-download:{index}",
                                title=(
                                    f"NFS files downloaded from {export_path} "
                                    f"({len(downloaded)})"
                                ),
                                category=Category.INFO,
                                severity=Severity.INFO,
                                confidence=Confidence.CONFIRMED,
                                evidence=[
                                    Evidence(
                                        source="nfs-download",
                                        excerpt=f"{path} ({size} bytes)",
                                        artifact=artifact_path,
                                    )
                                    for path, size, artifact_path in downloaded
                                ],
                                next_steps=[
                                    "Review downloaded NFS files locally and handle sensitive data according to the engagement scope."
                                ],
                                **common,
                            )
                        )
                finally:
                    cleaned = True
                    if mounted:
                        code, stdout, stderr, error = self._run_tool(
                            [umount_bin, "-l", str(mountpoint)],
                            timeout=tool_timeout,
                        )
                        if error or code != 0:
                            detail = self._tool_error_detail(
                                code, stdout, stderr, error
                            )
                            ctx.warn(
                                f"NFS browse: could not unmount {export_path}: {detail}"
                            )
                            cleaned = False
                    if cleaned:
                        try:
                            mountpoint.rmdir()
                        except OSError:
                            pass
        finally:
            try:
                temp_root.rmdir()
            except OSError:
                pass
        return findings

    def _download_nfs_files(
        self,
        ctx: CheckContext,
        mountpoint: Path,
        export_index: int,
        entries: list[NfsEntry],
    ) -> list[tuple[str, int, str]]:
        downloaded: list[tuple[str, int, str]] = []
        total = 0
        for entry in entries:
            if entry.kind != "f":
                continue
            if len(downloaded) >= _NFS_DOWNLOAD_MAX_FILES:
                break
            if entry.size > _NFS_DOWNLOAD_MAX_BYTES:
                continue
            if total + entry.size > _NFS_DOWNLOAD_MAX_TOTAL_BYTES:
                continue
            parts = PurePosixPath(entry.path).parts
            if not parts or any(part in {"", ".", ".."} for part in parts):
                continue
            source = mountpoint.joinpath(*parts)
            try:
                with source.open("rb") as handle:
                    data = handle.read(_NFS_DOWNLOAD_MAX_BYTES + 1)
            except OSError as exc:
                ctx.warn(f"NFS download: could not read {entry.path}: {exc}")
                continue
            if len(data) > _NFS_DOWNLOAD_MAX_BYTES:
                ctx.warn(
                    f"NFS download: skipped {entry.path} (larger than "
                    f"{_NFS_DOWNLOAD_MAX_BYTES} bytes)"
                )
                continue
            if total + len(data) > _NFS_DOWNLOAD_MAX_TOTAL_BYTES:
                ctx.warn(
                    f"NFS download: total size limit reached for export {export_index}"
                )
                break
            destination = (
                ctx.artifact_dir
                / "nfs-downloads"
                / f"export-{export_index:02d}"
                / Path(*parts)
            )
            try:
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(data)
                artifact = destination.relative_to(ctx.run_dir).as_posix()
            except (OSError, ValueError) as exc:
                ctx.warn(
                    f"NFS download: could not save {entry.path}: {exc}"
                )
                continue
            total += len(data)
            downloaded.append((entry.path, len(data), artifact))
        return downloaded
