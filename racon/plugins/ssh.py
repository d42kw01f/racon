"""SSH service plugin (port 22 / service name ssh).

Default checks:
- SSH banner grab and parse (version, protocol, comments)
- NSE reuse for ssh2-enum-algos, ssh-hostkey, ssh-auth-methods, sshv1

Deep checks:
- run those NSE scripts with Nmap (optional ssh.user)
- ssh-audit algorithm audit (weak/failed algorithm lines parsed)
- ssh-keyscan host keys with SHA256 fingerprints
"""

from __future__ import annotations

import base64
import hashlib
import re
import shutil
import socket
import subprocess
from collections.abc import Sequence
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

SSH_SERVICE_NAMES = frozenset({"ssh", "openssh", "ssh-alt"})
SSH_PORTS = frozenset({22})
_DEEP_SSH_SCRIPTS = "ssh2-enum-algos,ssh-hostkey,ssh-auth-methods,sshv1"
_MAX_SHARED_SSH_USERS = 25
_SSH_AUTH_METHODS = (
    "publickey",
    "password",
    "keyboard-interactive",
    "gssapi-with-mic",
    "hostbased",
    "none",
)

_WEAK_KEX = {
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group-exchange-sha1",
    "diffie-hellman-group14-sha1",
}
_WEAK_HOSTKEYS = {"ssh-dss", "ssh-rsa"}
_WEAK_CIPHERS = {
    "arcfour",
    "arcfour128",
    "arcfour256",
    "3des-cbc",
    "blowfish-cbc",
    "cast128-cbc",
    "rijndael-cbc@lysator.liu.se",
    "aes128-cbc",
    "aes192-cbc",
    "aes256-cbc",
}
_WEAK_MACS = {
    "hmac-md5",
    "hmac-md5-96",
    "hmac-sha1",
    "hmac-sha1-96",
    "hmac-ripemd160",
    "hmac-ripemd160@openssh.com",
    "umac-64@openssh.com",
    "umac-64-etm@openssh.com",
}
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9_.-]+")
_HOSTKEY_RE = re.compile(
    r"(?:(?P<bits>\d+)\s+)?"
    r"(?P<fingerprint>(?:[0-9a-fA-F]{2}:){15,}[0-9a-fA-F]{2}|SHA256:[A-Za-z0-9+/=]+)"
    r"\s+\((?P<type>[A-Za-z0-9-]+)\)"
)


def _one_line(value: object) -> str:
    return " ".join(str(value).split())


def parse_ssh_banner(text: str) -> dict[str, str] | None:
    """Return protocol/software/comment from the first SSH- banner line."""
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line.startswith("SSH-"):
            continue
        parts = line.split("-", 2)
        if len(parts) < 3:
            return {
                "banner": line,
                "protocol": parts[1] if len(parts) > 1 else "",
                "software": "",
                "comment": "",
            }
        software_part = parts[2]
        first, _, rest = software_part.partition(" ")
        return {
            "banner": line,
            "protocol": parts[1],
            "software": first,
            "comment": rest.strip(),
        }
    return None


def parse_ssh2_algos(output: str) -> dict[str, list[str]]:
    """Parse the sections emitted by NSE ssh2-enum-algos."""
    algos: dict[str, list[str]] = {}
    current: str | None = None
    for raw in (output or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        header = re.match(r"^([a-z0-9_]*_algorithms)(?:\s*\(\d+\))?\s*$", line, re.I)
        if header:
            current = header.group(1).lower()
            algos.setdefault(current, [])
            continue
        if current is None:
            continue
        if " " in line or line.endswith(":"):
            continue
        algos[current].append(line)
    return algos


def parse_ssh_auth_methods(output: str) -> list[str]:
    methods: list[str] = []
    in_section = False
    for raw in (output or "").splitlines():
        line = raw.strip()
        if "supported authentication methods" in line.lower():
            in_section = True
            continue
        if not in_section or not line:
            continue
        lower = line.lower()
        if lower.startswith("banner:") or lower.startswith("failed to"):
            break
        if lower in _SSH_AUTH_METHODS:
            if lower not in methods:
                methods.append(lower)
            continue
        if re.fullmatch(r"[a-z][a-z0-9-]+", lower):
            if lower not in methods:
                methods.append(lower)
        else:
            break
    return methods


def parse_ssh_hostkeys_nse(output: str) -> list[dict[str, str]]:
    """Parse ssh-hostkey lines such as ``2048 8a:d3:... (RSA)``."""
    keys: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for match in _HOSTKEY_RE.finditer(output or ""):
        key_type = match.group("type")
        fingerprint = match.group("fingerprint")
        key = (key_type, fingerprint)
        if key in seen:
            continue
        seen.add(key)
        keys.append(
            {
                "type": key_type,
                "bits": match.group("bits") or "",
                "fingerprint": fingerprint,
            }
        )
    return keys


def parse_ssh_keyscan(output: str) -> list[dict[str, str]]:
    keys: list[dict[str, str]] = []
    for raw in (output or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        if len(fields) < 3:
            continue
        key_type, encoded = fields[1], fields[2]
        try:
            blob = base64.b64decode(encoded, validate=True)
        except Exception:
            continue
        digest = hashlib.sha256(blob).digest()
        fingerprint = base64.b64encode(digest).decode("ascii").rstrip("=")
        keys.append({"type": key_type, "fingerprint": f"SHA256:{fingerprint}"})
    return keys


def weak_ssh_algos(algos: dict[str, list[str]]) -> list[str]:
    weak: list[str] = []
    for section, values in algos.items():
        name = section.lower()
        if "kex" in name:
            bad, label = _WEAK_KEX, "kex"
        elif "host_key" in name or "hostkey" in name:
            bad, label = _WEAK_HOSTKEYS, "hostkey"
        elif "encryption" in name or "cipher" in name:
            bad, label = _WEAK_CIPHERS, "cipher"
        elif "mac" in name:
            bad, label = _WEAK_MACS, "mac"
        else:
            continue
        for value in values:
            if value in bad:
                entry = f"{label}: {value}"
                if entry not in weak:
                    weak.append(entry)
    return weak


def parse_ssh_audit_weak(output: str) -> list[str]:
    weak: list[str] = []
    for raw in (output or "").splitlines():
        line = " ".join(raw.split())
        if re.search(r"\[(?:fail|warn)\]", line, re.I):
            if line not in weak:
                weak.append(line)
    return weak


def _is_ssh_service(service: Service) -> bool:
    name = (service.name or "").strip().lower()
    return name in SSH_SERVICE_NAMES or service.port in SSH_PORTS


class SshPlugin(ServicePlugin):
    name = "ssh"
    service_names = SSH_SERVICE_NAMES
    ports = SSH_PORTS

    def __init__(
        self,
        *,
        deep: bool = False,
        user: str | None = None,
        extra_users: Sequence[str] | None = None,
        tool_timeout: float = 300.0,
        runner: Callable[..., subprocess.CompletedProcess] | None = None,
    ) -> None:
        self._deep = deep
        self._user = (user or "").strip() or None
        self._extra_users = tuple(
            dict.fromkeys(
                cleaned
                for cleaned in (
                    (value or "").strip() for value in (extra_users or ())
                )
                if cleaned
            )
        )
        self._tool_timeout = tool_timeout
        self._runner = runner

    def run(
        self, host: Host, service: Service, ctx: CheckContext
    ) -> list[Finding]:
        if not _is_ssh_service(service):
            return []
        findings: list[Finding] = []
        findings.extend(self._banner_check(host, service, ctx))

        seen: set[tuple[str, str]] = set()
        for script in service.scripts:
            key = ((script.id or "").lower(), script.output or "")
            if key in seen:
                continue
            seen.add(key)
            findings.extend(self._nse_findings(host, service, ctx, script))

        if self._deep:
            findings.extend(
                self._deep_nmap(host, service, ctx, shutil.which("nmap"))
            )
            findings.extend(
                self._deep_ssh_audit(host, service, ctx, shutil.which("ssh-audit"))
            )
            findings.extend(
                self._deep_ssh_keyscan(
                    host, service, ctx, shutil.which("ssh-keyscan")
                )
            )
        return findings

    # ------------------------------------------------------------- banner

    def _banner_check(
        self, host: Host, service: Service, ctx: CheckContext
    ) -> list[Finding]:
        data = b""
        try:
            with socket.create_connection(
                (host.address, service.port), timeout=ctx.timeout
            ) as sock:
                sock.settimeout(ctx.timeout)
                while len(data) < 512 and b"\n" not in data:
                    chunk = sock.recv(512 - len(data))
                    if not chunk:
                        break
                    data += chunk
        except OSError:
            return []
        if not data:
            return []
        text = data.decode("utf-8", "replace")
        artifact = ctx.save_artifact(
            "ssh-banner.txt", text if text.endswith("\n") else text + "\n"
        )
        parsed = parse_ssh_banner(text)
        if parsed is None or not parsed["software"]:
            return []
        detail = f"SSH-{parsed['protocol']} {parsed['software']}"
        if parsed["comment"]:
            detail += f" ({parsed['comment']})"
        findings = [
            Finding(
                id="ssh-banner",
                host=host.address,
                port=service.port,
                protocol=service.protocol,
                service=service.name or "ssh",
                title=f"SSH server: {parsed['software']}",
                category=Category.INFO,
                severity=Severity.INFO,
                confidence=Confidence.CONFIRMED,
                evidence=[
                    Evidence(
                        source="ssh-banner",
                        excerpt=banner_excerpt(detail),
                        artifact=artifact,
                    )
                ],
            )
        ]
        if parsed["protocol"] in {"1.5", "1.99"}:
            findings.append(
                Finding(
                    id="ssh-v1-supported",
                    host=host.address,
                    port=service.port,
                    protocol=service.protocol,
                    service=service.name or "ssh",
                    title="SSH protocol 1 supported",
                    category=Category.MISCONFIG,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source="ssh-banner",
                            excerpt=banner_excerpt(parsed["banner"]),
                            artifact=artifact,
                        )
                    ],
                    next_steps=[
                        "Disable legacy SSH protocol 1 support; use SSH protocol 2 only."
                    ],
                )
            )
        return findings

    # ---------------------------------------------------------------- NSE

    def _save_nse(
        self, ctx: CheckContext, script_id: str, output: str
    ) -> str:
        safe = _SAFE_NAME_RE.sub("_", script_id) or "script"
        text = output if output.endswith("\n") else output + "\n"
        return ctx.save_artifact(f"{safe.lower()}-nse.txt", text)

    def _nse_findings(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        script: ScriptResult,
        *,
        username: str | None = None,
    ) -> list[Finding]:
        script_id = (script.id or "").strip().lower()
        output = script.output or ""
        if script_id == "ssh2-enum-algos":
            algos = parse_ssh2_algos(output)
            if not algos:
                return []
            artifact = self._save_nse(ctx, script.id, output)
            summary = " | ".join(
                f"{name}: {', '.join(values)}"
                for name, values in algos.items()
                if values
            )
            findings = [
                Finding(
                    id="ssh-algorithms",
                    host=host.address,
                    port=service.port,
                    protocol=service.protocol,
                    service=service.name or "ssh",
                    title="SSH algorithms offered",
                    category=Category.INFO,
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source="nse",
                            excerpt=banner_excerpt(summary),
                            artifact=artifact,
                        )
                    ],
                )
            ]
            weak = weak_ssh_algos(algos)
            if weak:
                findings.append(
                    self._weak_algorithm_finding(
                        host, service, "nse", "; ".join(weak), artifact
                    )
                )
            return findings

        if script_id == "ssh-auth-methods":
            methods = parse_ssh_auth_methods(output)
            if not methods:
                return []
            safe_user = (
                _SAFE_NAME_RE.sub("_", username)[:40] if username else None
            )
            artifact = self._save_nse(
                ctx,
                f"{script.id}-{safe_user}" if safe_user else script.id,
                output,
            )
            finding_id = "ssh-auth-methods"
            title = "SSH authentication methods: " + ", ".join(methods)
            excerpt = "Supported methods: " + ", ".join(methods)
            if username:
                finding_id += f":{username}"
                title = (
                    f"SSH authentication methods for {username}: "
                    + ", ".join(methods)
                )
                excerpt = f"User: {username}; {excerpt}"
            return [
                Finding(
                    id=finding_id,
                    host=host.address,
                    port=service.port,
                    protocol=service.protocol,
                    service=service.name or "ssh",
                    title=title,
                    category=Category.INFO,
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source="nse",
                            excerpt=banner_excerpt(excerpt),
                            artifact=artifact,
                        )
                    ],
                )
            ]

        if script_id == "ssh-hostkey":
            keys = parse_ssh_hostkeys_nse(output)
            if not keys:
                return []
            artifact = self._save_nse(ctx, script.id, output)
            parts = []
            for key in keys:
                bits = f"{key['bits']} " if key["bits"] else ""
                parts.append(f"{bits}{key['fingerprint']} ({key['type']})")
            return [
                Finding(
                    id="ssh-hostkeys",
                    host=host.address,
                    port=service.port,
                    protocol=service.protocol,
                    service=service.name or "ssh",
                    title="SSH host keys",
                    category=Category.INFO,
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source="nse",
                            excerpt=banner_excerpt("; ".join(parts)),
                            artifact=artifact,
                        )
                    ],
                )
            ]

        if script_id == "sshv1":
            if "supports sshv1" not in output.lower():
                return []
            artifact = self._save_nse(ctx, script.id, output)
            return [
                Finding(
                    id="ssh-v1-supported",
                    host=host.address,
                    port=service.port,
                    protocol=service.protocol,
                    service=service.name or "ssh",
                    title="SSH protocol 1 supported",
                    category=Category.MISCONFIG,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source="nse",
                            excerpt=banner_excerpt(_one_line(output)),
                            artifact=artifact,
                        )
                    ],
                    next_steps=[
                        "Disable legacy SSH protocol 1 support; use SSH protocol 2 only."
                    ],
                )
            ]
        return []

    def _weak_algorithm_finding(
        self,
        host: Host,
        service: Service,
        source: str,
        detail: str,
        artifact: str,
    ) -> Finding:
        return Finding(
            id="ssh-weak-algorithms",
            host=host.address,
            port=service.port,
            protocol=service.protocol,
            service=service.name or "ssh",
            title="SSH weak/legacy algorithms offered",
            category=Category.MISCONFIG,
            severity=Severity.MEDIUM,
            confidence=Confidence.CONFIRMED,
            evidence=[
                Evidence(
                    source=source,
                    excerpt=banner_excerpt(detail),
                    artifact=artifact,
                )
            ],
            next_steps=[
                "Review the algorithm audit and disable weak/legacy SSH algorithms."
            ],
        )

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

    def _deep_nmap(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        executable: str | None,
    ) -> list[Finding]:
        if not executable:
            ctx.warn("deep SSH: nmap not found; NSE script run skipped")
            return []
        command = [
            executable,
            "-Pn",
            "-p",
            str(service.port),
            "--script",
            _DEEP_SSH_SCRIPTS,
            "--script-args",
        ]
        script_args = "ssh_hostkey=sha256"
        if self._user:
            script_args += f",ssh.user={self._user}"
        command.append(script_args)
        command.extend(["-oX", "-", host.address])
        code, stdout, stderr, error = self._run_tool(command)
        if error:
            ctx.warn(f"deep SSH NSE: {error}")
            return []
        if code != 0:
            detail = _one_line(stderr)[:200] or "no stderr"
            ctx.warn(f"deep SSH NSE: nmap exited with code {code}: {detail}")
            return []
        if not stdout.strip():
            ctx.warn("deep SSH NSE: nmap returned no XML output")
            return []
        ctx.save_artifact("ssh-nse.xml", stdout)
        try:
            parsed_scan = parse_nmap_xml_bytes(stdout.encode("utf-8"))
        except NmapParseError as exc:
            ctx.warn(f"deep SSH NSE: could not parse nmap XML: {exc}")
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
        if self._extra_users:
            findings.extend(
                self._deep_extra_user_auth(
                    host, service, ctx, executable
                )
            )
        return findings

    def _deep_extra_user_auth(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        executable: str,
    ) -> list[Finding]:
        users = [
            username
            for username in self._extra_users
            if not self._user
            or username.casefold() != self._user.casefold()
        ]
        if len(users) > _MAX_SHARED_SSH_USERS:
            ctx.warn(
                f"deep SSH: checking only the first {_MAX_SHARED_SSH_USERS} "
                f"of {len(users)} shared usernames"
            )
            users = users[:_MAX_SHARED_SSH_USERS]
        findings: list[Finding] = []
        for index, username in enumerate(users, 1):
            command = [
                executable,
                "-Pn",
                "-p",
                str(service.port),
                "--script",
                "ssh-auth-methods",
                "--script-args",
                f"ssh.user={username}",
                "-oX",
                "-",
                host.address,
            ]
            code, stdout, stderr, error = self._run_tool(command)
            if error:
                ctx.warn(
                    f"deep SSH auth methods for {username}: {error}"
                )
                continue
            if code != 0:
                detail = _one_line(stderr)[:200] or "no stderr"
                ctx.warn(
                    f"deep SSH auth methods for {username}: nmap exited "
                    f"with code {code}: {detail}"
                )
                continue
            if not stdout.strip():
                ctx.warn(
                    f"deep SSH auth methods for {username}: nmap returned "
                    "no XML output"
                )
                continue
            ctx.save_artifact(
                f"ssh-auth-methods-user-{index:02d}.xml", stdout
            )
            try:
                parsed_scan = parse_nmap_xml_bytes(stdout.encode("utf-8"))
            except NmapParseError as exc:
                ctx.warn(
                    f"deep SSH auth methods for {username}: could not parse "
                    f"nmap XML: {exc}"
                )
                continue
            hosts = [
                item
                for item in parsed_scan.hosts
                if item.address == host.address
            ] or parsed_scan.hosts
            for parsed_host in hosts:
                scripts = list(parsed_host.scripts)
                scripts.extend(
                    script
                    for parsed_service in parsed_host.services
                    for script in parsed_service.scripts
                )
                for script in scripts:
                    if (script.id or "").strip().lower() != "ssh-auth-methods":
                        continue
                    findings.extend(
                        self._nse_findings(
                            host,
                            service,
                            ctx,
                            script,
                            username=username,
                        )
                    )
        return findings

    def _deep_ssh_audit(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        executable: str | None,
    ) -> list[Finding]:
        if not executable:
            ctx.warn("deep SSH: ssh-audit not found; algorithm audit skipped")
            return []
        command = [
            executable,
            "-b",
            "--skip-rate-test",
            "-p",
            str(service.port),
            host.address,
        ]
        code, stdout, stderr, error = self._run_tool(command)
        if error:
            ctx.warn(f"deep SSH ssh-audit: {error}")
            return []
        if (
            code not in (0, 2, 3)
            and "skip-rate-test" in stderr.lower()
            and "unrecognized" in stderr.lower()
        ):
            # Older ssh-audit versions do not support --skip-rate-test.
            command = [executable, "-b", "-p", str(service.port), host.address]
            code, stdout, stderr, error = self._run_tool(command)
            if error:
                ctx.warn(f"deep SSH ssh-audit: {error}")
                return []
        combined = stdout + (f"\n[stderr]\n{stderr}" if stderr.strip() else "")
        if code not in (0, 2, 3):
            detail = _one_line(stderr or stdout)[:200] or "no output"
            ctx.warn(f"deep SSH ssh-audit exited with code {code}: {detail}")
            return []
        if not combined.strip():
            return []
        artifact = ctx.save_artifact("ssh-audit.txt", combined)
        weak = parse_ssh_audit_weak(stdout)
        if weak:
            return [
                self._weak_algorithm_finding(
                    host, service, "ssh-audit", " | ".join(weak), artifact
                )
            ]
        return [
            Finding(
                id="ssh-audit",
                host=host.address,
                port=service.port,
                protocol=service.protocol,
                service=service.name or "ssh",
                title="ssh-audit completed",
                category=Category.INFO,
                severity=Severity.INFO,
                confidence=Confidence.CONFIRMED,
                evidence=[
                    Evidence(
                        source="ssh-audit",
                        excerpt=banner_excerpt(stdout),
                        artifact=artifact,
                    )
                ],
            )
        ]

    def _deep_ssh_keyscan(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        executable: str | None,
    ) -> list[Finding]:
        if not executable:
            ctx.warn("deep SSH: ssh-keyscan not found; host-key collection skipped")
            return []
        timeout = max(1, int(ctx.timeout))
        command = [
            executable,
            "-p",
            str(service.port),
            "-T",
            str(timeout),
            host.address,
        ]
        code, stdout, stderr, error = self._run_tool(command)
        if error:
            ctx.warn(f"deep SSH ssh-keyscan: {error}")
            return []
        combined = stdout + (f"\n[stderr]\n{stderr}" if stderr.strip() else "")
        artifact = ctx.save_artifact("ssh-keyscan.txt", combined)
        keys = parse_ssh_keyscan(stdout)
        if not keys:
            if code != 0:
                detail = _one_line(stderr or stdout)[:200] or "no output"
                ctx.warn(
                    f"deep SSH ssh-keyscan exited with code {code}: {detail}"
                )
            return []
        parts = [f"{key['type']} {key['fingerprint']}" for key in keys]
        return [
            Finding(
                id="ssh-hostkeys",
                host=host.address,
                port=service.port,
                protocol=service.protocol,
                service=service.name or "ssh",
                title="SSH host keys",
                category=Category.INFO,
                severity=Severity.INFO,
                confidence=Confidence.CONFIRMED,
                evidence=[
                    Evidence(
                        source="ssh-keyscan",
                        excerpt=banner_excerpt("; ".join(parts)),
                        artifact=artifact,
                    )
                ],
            )
        ]
