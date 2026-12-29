"""SMTP service plugin (ports 25, 465 and 587).

Default checks:
- native SMTP greeting banner
- EHLO capabilities and AUTH mechanisms (implicit TLS on port 465)
- NSE reuse for smtp-commands, smtp-enum-users, smtp-ntlm-info,
  smtp-open-relay and smtp-vuln-* (VULNERABLE results)

Deep checks:
- run the SMTP NSE scripts above with Nmap (optional smtp.domain and userdb)
- MX / SPF / DMARC lookups for --smtp-domain via the system resolver
"""

from __future__ import annotations

import re
import shutil
import socket
import ssl
import subprocess
from typing import Callable

import dns.resolver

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

SMTP_SERVICE_NAMES = frozenset({"smtp", "smtps", "submission", "smtp-alt"})
SMTP_PORTS = frozenset({25, 465, 587})
_DEEP_SMTP_SCRIPTS = "smtp-commands,smtp-enum-users,smtp-ntlm-info,smtp-open-relay"
_DEFAULT_HELO_DOMAIN = "racon.local"
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9_.-]+")
_KNOWN_NSE_SCRIPTS = {
    "smtp-commands",
    "smtp-enum-users",
    "smtp-ntlm-info",
    "smtp-open-relay",
}


def _one_line(value: object) -> str:
    return " ".join(str(value).split())


def _unverified_ssl_context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _parse_ehlo_capabilities(lines: list[str]) -> list[str]:
    capabilities: list[str] = []
    for line in lines[1:]:
        text = line[4:].strip() if len(line) >= 4 else ""
        if text and text not in capabilities:
            capabilities.append(text)
    return capabilities


def _parse_auth_methods(capabilities: list[str]) -> list[str]:
    methods: list[str] = []
    for capability in capabilities:
        upper = capability.upper()
        if not (upper.startswith("AUTH ") or upper.startswith("AUTH=")):
            continue
        payload = capability[5:].lstrip(" =")
        for token in re.split(r"[\s,]+", payload):
            method = token.strip().upper()
            if method and method not in methods:
                methods.append(method)
    return methods


def parse_smtp_enum_users(output: str) -> list[tuple[str, str]]:
    """Parse NSE smtp-enum-users lines such as ``RCPT, root``."""
    entries: list[tuple[str, str]] = []
    for raw in (output or "").splitlines():
        match = re.match(r"^\s*(RCPT|VRFY|EXPN)\s*,\s*(.+?)\s*$", raw, re.I)
        if not match:
            continue
        entry = (match.group(1).upper(), match.group(2).strip())
        if entry[1] and entry not in entries:
            entries.append(entry)
    return entries


def parse_smtp_ntlm_info(output: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for raw in (output or "").splitlines():
        match = re.match(r"^\s*([A-Za-z0-9_ ]+):\s*(.+?)\s*$", raw)
        if match:
            fields[match.group(1).strip()] = match.group(2).strip()
    return fields


def is_open_relay_output(output: str) -> bool:
    text = (output or "").lower()
    if "not an open relay" in text:
        return False
    return "is an open relay" in text or "open relay (" in text


def lookup_mail_dns(domain: str, timeout: float = 5.0) -> dict[str, list[str]]:
    """Resolve MX, SPF (TXT) and DMARC (TXT) for a domain via the system resolver."""
    result: dict[str, list[str]] = {"MX": [], "SPF": [], "DMARC": []}
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout

    def txt_values(owner: str) -> list[str]:
        values: list[str] = []
        try:
            answers = resolver.resolve(owner, "TXT")
        except Exception:
            return values
        for rdata in answers:
            try:
                text = b"".join(rdata.strings).decode("utf-8", "replace")
            except Exception:
                continue
            if text:
                values.append(text)
        return values

    try:
        for rdata in resolver.resolve(domain, "MX"):
            try:
                exchange = rdata.exchange.to_text().rstrip(".")
            except Exception:
                exchange = str(rdata.exchange).rstrip(".")
            result["MX"].append(f"{rdata.preference} {exchange}")
    except Exception:
        pass
    for text in txt_values(domain):
        if text.lower().startswith("v=spf1"):
            result["SPF"].append(text)
    for text in txt_values(f"_dmarc.{domain}"):
        if text.lower().startswith("v=dmarc1"):
            result["DMARC"].append(text)
    return result


def _is_smtp_service(service: Service) -> bool:
    name = (service.name or "").strip().lower()
    return name in SMTP_SERVICE_NAMES or service.port in SMTP_PORTS


def _is_primary_smtp_service(host: Host, service: Service) -> bool:
    candidates = [item for item in host.services if _is_smtp_service(item)]
    if not candidates:
        return False

    def priority(item: Service) -> tuple[int, int, str]:
        order = {25: 0, 587: 1, 465: 2}.get(item.port, 3)
        return (order, item.port, item.protocol)

    return min(candidates, key=priority) is service


class _SmtpSession:
    """Small SMTP line client used for banner/EHLO enumeration."""

    def __init__(
        self, host: str, port: int, timeout: float, *, implicit_tls: bool = False
    ) -> None:
        self.transcript: list[str] = []
        self._buffer = b""
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        if implicit_tls:
            self.sock = _unverified_ssl_context().wrap_socket(
                self.sock, server_hostname=host
            )

    def _readline(self) -> str | None:
        while b"\n" not in self._buffer:
            chunk = self.sock.recv(4096)
            if not chunk:
                return None
            self._buffer += chunk
        line, self._buffer = self._buffer.split(b"\n", 1)
        return line.rstrip(b"\r").decode("utf-8", "replace")

    def read_response(self) -> list[str]:
        lines: list[str] = []
        while True:
            try:
                line = self._readline()
            except (OSError, ssl.SSLError):
                break
            if line is None:
                break
            lines.append(line)
            if len(line) < 4 or line[3] == " ":
                break
        if lines:
            self.transcript.append("S: " + "\nS: ".join(lines))
        return lines

    def send_line(self, text: str) -> None:
        self.transcript.append("C: " + text)
        self.sock.sendall(text.encode("utf-8") + b"\r\n")

    def close(self) -> None:
        try:
            self.sock.sendall(b"QUIT\r\n")
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


class SmtpPlugin(ServicePlugin):
    name = "smtp"
    service_names = SMTP_SERVICE_NAMES
    ports = SMTP_PORTS

    def __init__(
        self,
        *,
        deep: bool = False,
        domain: str | None = None,
        users: str | None = None,
        extra_users_file: str | None = None,
        tool_timeout: float = 300.0,
        runner: Callable[..., subprocess.CompletedProcess] | None = None,
    ) -> None:
        self._deep = deep
        cleaned = (domain or "").strip().rstrip(".").lower()
        self._domain = cleaned or None
        self._users = str(users) if users else None
        self._extra_users_file = (
            str(extra_users_file) if extra_users_file else None
        )
        self._tool_timeout = tool_timeout
        self._runner = runner

    def run(
        self, host: Host, service: Service, ctx: CheckContext
    ) -> list[Finding]:
        if not _is_smtp_service(service):
            return []
        findings: list[Finding] = []
        findings.extend(self._native_session(host, service, ctx))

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
            if (
                self._domain
                and _is_primary_smtp_service(host, service)
            ):
                findings.extend(self._mail_dns_check(host, service, ctx))
        return findings

    # ------------------------------------------------------------ native

    def _native_session(
        self, host: Host, service: Service, ctx: CheckContext
    ) -> list[Finding]:
        name = (service.name or "").strip().lower()
        implicit_tls = service.port == 465 or name == "smtps"
        try:
            session = _SmtpSession(
                host.address,
                service.port,
                ctx.timeout,
                implicit_tls=implicit_tls,
            )
        except Exception as exc:
            ctx.save_artifact(
                "smtp-session.txt",
                f"# SMTP connection failed: {type(exc).__name__}: {_one_line(exc)}\n",
            )
            return []

        greeting: list[str] = []
        capabilities: list[str] = []
        auth_methods: list[str] = []
        ehlo_ok = False
        try:
            greeting = session.read_response()
            if greeting:
                hello_name = self._domain or _DEFAULT_HELO_DOMAIN
                session.send_line(f"EHLO {hello_name}")
                response = session.read_response()
                if response and response[0].startswith("250"):
                    ehlo_ok = True
                    capabilities = _parse_ehlo_capabilities(response)
                    auth_methods = _parse_auth_methods(capabilities)
                else:
                    session.send_line(f"HELO {hello_name}")
                    session.read_response()
        except (OSError, ssl.SSLError):
            pass
        finally:
            session.close()

        transcript = "\n".join(session.transcript)
        if not transcript.strip():
            return []
        artifact = ctx.save_artifact(
            "smtp-session.txt", transcript + "\n"
        )
        findings: list[Finding] = []
        if greeting:
            findings.append(
                Finding(
                    id="smtp-banner",
                    host=host.address,
                    port=service.port,
                    protocol=service.protocol,
                    service=service.name or "smtp",
                    title="SMTP server banner",
                    category=Category.INFO,
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source="smtp",
                            excerpt=banner_excerpt(_one_line(greeting[0])),
                            artifact=artifact,
                        )
                    ],
                )
            )
        if ehlo_ok:
            detail = (
                "; ".join(capabilities)
                if capabilities
                else "EHLO accepted; no capabilities advertised"
            )
            findings.append(
                Finding(
                    id="smtp-commands",
                    host=host.address,
                    port=service.port,
                    protocol=service.protocol,
                    service=service.name or "smtp",
                    title="SMTP commands / capabilities",
                    category=Category.INFO,
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source="smtp",
                            excerpt=banner_excerpt(detail),
                            artifact=artifact,
                        )
                    ],
                )
            )
        if auth_methods:
            findings.append(
                Finding(
                    id="smtp-auth-methods",
                    host=host.address,
                    port=service.port,
                    protocol=service.protocol,
                    service=service.name or "smtp",
                    title="SMTP authentication methods: "
                    + ", ".join(auth_methods),
                    category=Category.INFO,
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source="smtp",
                            excerpt=banner_excerpt(
                                "AUTH mechanisms: " + ", ".join(auth_methods)
                            ),
                            artifact=artifact,
                        )
                    ],
                )
            )
        return findings

    # --------------------------------------------------------------- NSE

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
        *,
        extra_source: str | None = None,
    ) -> list[Finding]:
        script_id = (script.id or "").strip().lower()
        output = script.output or ""

        if script_id.startswith("smtp-vuln-"):
            upper = output.upper()
            if "VULNERABLE" not in upper or "NOT VULNERABLE" in upper:
                return []
            artifact = self._save_nse(ctx, script.id, output)
            cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", output, re.I)))
            detail = _one_line(output)
            if cves:
                detail = " | ".join(cves) + " | " + detail
            return [
                Finding(
                    id=script_id,
                    host=host.address,
                    port=service.port,
                    protocol=service.protocol,
                    service=service.name or "smtp",
                    title=f"SMTP vulnerability reported by {script_id}",
                    category=Category.VULNERABILITY,
                    severity=Severity.HIGH,
                    confidence=Confidence.LIKELY,
                    evidence=[
                        Evidence(
                            source="nse",
                            excerpt=banner_excerpt(detail),
                            artifact=artifact,
                        )
                    ],
                    next_steps=[
                        "Verify the reported vulnerability manually before acting on it."
                    ],
                )
            ]

        if script_id not in _KNOWN_NSE_SCRIPTS:
            return []
        if not output.strip():
            return []
        source_slug = (
            re.sub(r"[^a-z0-9]+", "-", extra_source.lower()).strip("-")
            if extra_source
            else None
        )
        artifact = self._save_nse(
            ctx,
            f"{script.id}-{source_slug}" if source_slug else script.id,
            output,
        )

        if script_id == "smtp-commands":
            return [
                Finding(
                    id="smtp-commands",
                    host=host.address,
                    port=service.port,
                    protocol=service.protocol,
                    service=service.name or "smtp",
                    title="SMTP commands / capabilities",
                    category=Category.INFO,
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source="nse",
                            excerpt=banner_excerpt(_one_line(output)),
                            artifact=artifact,
                        )
                    ],
                )
            ]

        if script_id == "smtp-enum-users":
            entries = parse_smtp_enum_users(output)
            if not entries:
                return []
            unique_users = {user for _method, user in entries}
            detail = "; ".join(f"{method}: {user}" for method, user in entries)
            finding_id = "smtp-users-enumerated"
            title = f"SMTP users enumerated ({len(unique_users)})"
            if source_slug:
                finding_id += f":{source_slug}"
                title = (
                    f"SMTP users enumerated from {extra_source} "
                    f"({len(unique_users)})"
                )
            return [
                Finding(
                    id=finding_id,
                    host=host.address,
                    port=service.port,
                    protocol=service.protocol,
                    service=service.name or "smtp",
                    title=title,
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
                )
            ]

        if script_id == "smtp-ntlm-info":
            fields = parse_smtp_ntlm_info(output)
            if not fields:
                return []
            detail = "; ".join(f"{key}: {value}" for key, value in fields.items())
            return [
                Finding(
                    id="smtp-ntlm-info",
                    host=host.address,
                    port=service.port,
                    protocol=service.protocol,
                    service=service.name or "smtp",
                    title="SMTP NTLM information disclosed",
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
                    next_steps=[
                        "Use the disclosed host/domain names to guide authorized enumeration."
                    ],
                )
            ]

        if script_id == "smtp-open-relay":
            if not is_open_relay_output(output):
                return []
            return [
                Finding(
                    id="smtp-open-relay",
                    host=host.address,
                    port=service.port,
                    protocol=service.protocol,
                    service=service.name or "smtp",
                    title="SMTP server is an open relay",
                    category=Category.MISCONFIG,
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source="nse",
                            excerpt=banner_excerpt(_one_line(output)),
                            artifact=artifact,
                        )
                    ],
                    next_steps=[
                        "Restrict relaying to authenticated or otherwise authorized senders."
                    ],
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

    def _deep_nmap(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        executable: str | None,
    ) -> list[Finding]:
        if not executable:
            ctx.warn("deep SMTP: nmap not found; SMTP NSE script run skipped")
            return []
        command = [
            executable,
            "-Pn",
            "-p",
            str(service.port),
            "--script",
            _DEEP_SMTP_SCRIPTS,
        ]
        script_args: list[str] = []
        if self._domain:
            script_args.append(f"smtp.domain={self._domain}")
        if self._users:
            script_args.append(f"userdb={self._users}")
        if script_args:
            command.extend(["--script-args", ",".join(script_args)])
        command.extend(["-oX", "-", host.address])
        code, stdout, stderr, error = self._run_tool(command)
        if error:
            ctx.warn(f"deep SMTP NSE: {error}")
            return []
        if code != 0:
            detail = _one_line(stderr)[:200] or "no stderr"
            ctx.warn(f"deep SMTP NSE: nmap exited with code {code}: {detail}")
            return []
        if not stdout.strip():
            ctx.warn("deep SMTP NSE: nmap returned no XML output")
            return []
        ctx.save_artifact("smtp-nse.xml", stdout)
        findings = self._parse_deep_xml(host, service, ctx, stdout)
        if (
            self._extra_users_file is not None
            and self._extra_users_file != self._users
        ):
            findings.extend(
                self._deep_shared_users(
                    host,
                    service,
                    ctx,
                    executable,
                    self._extra_users_file,
                )
            )
        return findings

    def _parse_deep_xml(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        stdout: str,
        *,
        extra_source: str | None = None,
    ) -> list[Finding]:
        try:
            parsed_scan = parse_nmap_xml_bytes(stdout.encode("utf-8"))
        except NmapParseError as exc:
            ctx.warn(f"deep SMTP NSE: could not parse nmap XML: {exc}")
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
                findings.extend(
                    self._nse_findings(
                        host,
                        service,
                        ctx,
                        script,
                        extra_source=extra_source,
                    )
                )
        return findings

    def _deep_shared_users(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        executable: str,
        users_file: str,
    ) -> list[Finding]:
        command = [
            executable,
            "-Pn",
            "-p",
            str(service.port),
            "--script",
            "smtp-enum-users",
        ]
        script_args: list[str] = []
        if self._domain:
            script_args.append(f"smtp.domain={self._domain}")
        script_args.append(f"userdb={users_file}")
        command.extend(
            ["--script-args", ",".join(script_args), "-oX", "-", host.address]
        )
        code, stdout, stderr, error = self._run_tool(command)
        if error:
            ctx.warn(f"deep SMTP shared username list: {error}")
            return []
        if code != 0:
            detail = _one_line(stderr)[:200] or "no stderr"
            ctx.warn(
                f"deep SMTP shared username list: nmap exited with code "
                f"{code}: {detail}"
            )
            return []
        if not stdout.strip():
            ctx.warn(
                "deep SMTP shared username list: nmap returned no XML output"
            )
            return []
        ctx.save_artifact("smtp-users-nse.xml", stdout)
        return self._parse_deep_xml(
            host,
            service,
            ctx,
            stdout,
            extra_source="shared username list",
        )

    def _mail_dns_check(
        self, host: Host, service: Service, ctx: CheckContext
    ) -> list[Finding]:
        if not self._domain:
            return []
        records = lookup_mail_dns(self._domain, timeout=ctx.timeout)
        lines: list[str] = []
        for record_type in ("MX", "SPF", "DMARC"):
            for value in records.get(record_type, []):
                lines.append(f"{record_type}: {value}")
        if not lines:
            return []
        artifact = ctx.save_artifact(
            "smtp-mail-dns.txt",
            f"# domain: {self._domain}\n" + "\n".join(lines) + "\n",
        )
        return [
            Finding(
                id="smtp-mail-dns",
                host=host.address,
                port=service.port,
                protocol=service.protocol,
                service=service.name or "smtp",
                title=f"Mail DNS records for {self._domain}",
                category=Category.INFO,
                severity=Severity.INFO,
                confidence=Confidence.CONFIRMED,
                evidence=[
                    Evidence(
                        source="dns-resolver",
                        excerpt=banner_excerpt(" | ".join(lines)),
                        artifact=artifact,
                    )
                ],
            )
        ]
