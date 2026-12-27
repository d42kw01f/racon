"""HTTP/HTTPS service plugin (ports 80, 443 and common web ports).

Default checks:
- native GET / (status, headers, HTML title) and GET /robots.txt
- NSE reuse for http-title, http-headers, http-methods, http-auth-finder,
  http-enum, http-git, ssl-cert and ssl-enum-ciphers

Deep checks:
- run the HTTP NSE scripts with Nmap (plus ssl-cert and ssl-enum-ciphers on
  HTTPS services). All checks are read-only.
"""

from __future__ import annotations

import html
import http.client
import re
import shutil
import ssl
import subprocess
from dataclasses import dataclass
from typing import Callable

from .. import __version__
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

HTTP_SERVICE_NAMES = frozenset(
    {
        "http",
        "https",
        "ssl/http",
        "http-proxy",
        "http-alt",
        "https-alt",
        "http-mgmt",
        "http-wmap",
    }
)
HTTP_PORTS = frozenset(
    {
        80,
        443,
        3000,
        5000,
        7001,
        8000,
        8008,
        8080,
        8081,
        8088,
        8443,
        8888,
        9000,
        9090,
    }
)
_DEEP_HTTP_SCRIPTS = (
    "http-title,http-headers,http-methods,http-auth-finder,"
    "http-enum,http-git"
)
_DEEP_HTTPS_SCRIPTS = _DEEP_HTTP_SCRIPTS + ",ssl-cert,ssl-enum-ciphers"
_KNOWN_HTTP_NSE = frozenset(
    {
        "http-title",
        "http-headers",
        "http-methods",
        "http-auth-finder",
        "http-enum",
        "http-git",
        "ssl-cert",
        "ssl-enum-ciphers",
    }
)
_RISKY_HTTP_METHODS = frozenset(
    {
        "PUT",
        "DELETE",
        "PATCH",
        "TRACE",
        "CONNECT",
        "PROPFIND",
        "MKCOL",
        "COPY",
        "MOVE",
        "LOCK",
        "UNLOCK",
    }
)
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9_.-]+")
_MAX_BODY_BYTES = 512 * 1024
_TITLE_RE = re.compile(r"<title\b[^>]*>(.*?)</title\s*>", re.I | re.S)
_TAG_RE = re.compile(r"<[^>]+>")
_CHARSET_RE = re.compile(r"charset\s*=\s*[\"']?([A-Za-z0-9._-]+)", re.I)
_LEGACY_TLS_RE = re.compile(r"^(SSLv3|TLSv1\.0|TLSv1\.1):?\s*$", re.I)


def _one_line(value: object) -> str:
    return " ".join(str(value).split())


def _unverified_ssl_context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _is_http_service(service: Service) -> bool:
    name = (service.name or "").strip().lower()
    return name in HTTP_SERVICE_NAMES or service.port in HTTP_PORTS


def _is_https(service: Service) -> bool:
    name = (service.name or "").strip().lower()
    if service.tunnel == "ssl":
        return True
    if name in {"https", "https-alt", "ssl/http"}:
        return True
    return service.port in {443, 8443}


def _header(fetch: "HttpFetch", name: str) -> str | None:
    wanted = name.lower()
    for key, value in fetch.headers:
        if key.lower() == wanted:
            return value
    return None


def _decode_body(body: bytes, headers: tuple[tuple[str, str], ...]) -> str:
    charset = "utf-8"
    for key, value in headers:
        if key.lower() == "content-type":
            match = _CHARSET_RE.search(value)
            if match:
                charset = match.group(1)
                break
    try:
        return body.decode(charset, errors="replace")
    except LookupError:
        return body.decode("utf-8", errors="replace")


def extract_html_title(text: str) -> str:
    match = _TITLE_RE.search(text or "")
    if not match:
        return ""
    title = _TAG_RE.sub(" ", match.group(1))
    title = html.unescape(title)
    return banner_excerpt(_one_line(title), 160)


def parse_robots_txt(text: str) -> list[str]:
    entries: list[str] = []
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if key not in {"allow", "disallow", "sitemap"} or not value:
            continue
        entry = f"{key.title()}: {value}"
        if entry not in entries:
            entries.append(entry)
    return entries


def _clean_nse_line(raw: str) -> str:
    line = raw.strip()
    while line[:1] in {"|", "_"}:
        line = line[1:].strip()
    return line


def parse_http_enum_paths(output: str) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    seen: set[str] = set()
    for raw in (output or "").splitlines():
        line = _clean_nse_line(raw)
        if not line.startswith("/"):
            continue
        path, _separator, description = line.partition(":")
        path = path.strip()
        if not path or path in seen:
            continue
        seen.add(path)
        entries.append((path, description.strip()))
    return entries


def parse_http_methods(output: str) -> list[str]:
    for raw in (output or "").splitlines():
        line = _clean_nse_line(raw)
        match = re.search(r"supported methods:\s*(.*)", line, re.I)
        if not match:
            continue
        methods: list[str] = []
        for token in re.split(r"[\s,]+", match.group(1)):
            method = token.strip().upper()
            if method and method not in methods:
                methods.append(method)
        return methods
    return []


def parse_legacy_tls_protocols(output: str) -> list[str]:
    protocols: list[str] = []
    for raw in (output or "").splitlines():
        line = _clean_nse_line(raw)
        match = _LEGACY_TLS_RE.match(line)
        if not match:
            continue
        name = match.group(1)
        upper = name.upper()
        canonical = {
            "SSLV3": "SSLv3",
            "TLSV1.0": "TLSv1.0",
            "TLSV1.1": "TLSv1.1",
        }.get(upper, name)
        if canonical not in protocols:
            protocols.append(canonical)
    return protocols


@dataclass(frozen=True)
class HttpFetch:
    scheme: str
    path: str
    status: int | None = None
    reason: str = ""
    headers: tuple[tuple[str, str], ...] = ()
    body: bytes = b""
    error: str | None = None
    truncated: bool = False


class HttpPlugin(ServicePlugin):
    name = "http"
    service_names = HTTP_SERVICE_NAMES
    ports = HTTP_PORTS

    def __init__(
        self,
        *,
        deep: bool = False,
        host_header: str | None = None,
        tool_timeout: float = 300.0,
        runner: Callable[..., subprocess.CompletedProcess] | None = None,
) -> None:
        self._deep = deep
        self._host_header_value = (host_header or "").strip() or None
        self._tool_timeout = tool_timeout
        self._runner = runner

    def run(
        self, host: Host, service: Service, ctx: CheckContext
    ) -> list[Finding]:
        if not _is_http_service(service):
            return []
        findings = self._native_checks(host, service, ctx)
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
        return findings

    # ----------------------------------------------------------- native

    def _auto_host_header(
        self, host: Host, service: Service, https: bool
    ) -> str:
        name = host.address
        if ":" in name and not name.startswith("["):
            name = f"[{name}]"
        default_port = 443 if https else 80
        if service.port != default_port:
            name = f"{name}:{service.port}"
        return name

    def _host_header(
        self, host: Host, service: Service, https: bool
    ) -> str:
        return self._host_header_value or self._auto_host_header(
            host, service, https
        )

    def _fetch(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        path: str,
        scheme: str,
        host_header: str,
    ) -> HttpFetch:
        connection: http.client.HTTPConnection | None = None
        try:
            if scheme == "https":
                connection = http.client.HTTPSConnection(
                    host.address,
                    service.port,
                    timeout=ctx.timeout,
                    context=_unverified_ssl_context(),
                )
            else:
                connection = http.client.HTTPConnection(
                    host.address, service.port, timeout=ctx.timeout
                )
            connection.request(
                "GET",
                path,
                headers={
                    "Host": host_header,
                    "User-Agent": f"Racon/{__version__}",
                    "Accept": "*/*",
                    "Connection": "close",
                },
            )
            response = connection.getresponse()
            body = response.read(_MAX_BODY_BYTES + 1)
            truncated = len(body) > _MAX_BODY_BYTES
            if truncated:
                body = body[:_MAX_BODY_BYTES]
            return HttpFetch(
                scheme=scheme,
                path=path,
                status=response.status,
                reason=response.reason or "",
                headers=tuple(
                    (str(key), str(value))
                    for key, value in response.getheaders()
                ),
                body=body,
                truncated=truncated,
            )
        except (OSError, http.client.HTTPException, ssl.SSLError, ValueError) as exc:
            return HttpFetch(
                scheme=scheme,
                path=path,
                error=f"{type(exc).__name__}: {exc}",
            )
        finally:
            if connection is not None:
                connection.close()

    def _http_transcript(
        self,
        host: Host,
        service: Service,
        host_header: str,
        fetch: HttpFetch,
    ) -> str:
        status = f"{fetch.status} {fetch.reason}".strip()
        lines = [
            "# Racon HTTP response",
            f"# target: {host.address}:{service.port} ({fetch.scheme})",
            f"# request: GET {fetch.path} HTTP/1.1",
            f"# host: {host_header}",
            f"# status: {status}",
            f"# truncated: {'yes' if fetch.truncated else 'no'}",
            "",
        ]
        lines.extend(f"{key}: {value}" for key, value in fetch.headers)
        lines.append("")
        lines.append(_decode_body(fetch.body, fetch.headers))
        return "\n".join(lines).rstrip("\n") + "\n"

    def _native_checks(
        self, host: Host, service: Service, ctx: CheckContext
    ) -> list[Finding]:
        if not _is_http_service(service):
            return []
        https = _is_https(service)
        scheme = "https" if https else "http"
        host_header = self._host_header(host, service, https)
        root = self._fetch(host, service, ctx, "/", scheme, host_header)
        if root.error is not None:
            ctx.warn(
                f"HTTP {scheme}://{host.address}:{service.port}/ request failed: "
                f"{root.error}"
            )
            return []

        artifact = ctx.save_artifact(
            "http-root.txt",
            self._http_transcript(host, service, host_header, root),
        )
        common = {
            "host": host.address,
            "port": service.port,
            "protocol": service.protocol,
            "service": service.name or "http",
        }
        title = extract_html_title(
            _decode_body(root.body, root.headers)
        ) if root.body else ""
        status_text = f"HTTP {root.status} {root.reason}".strip()
        detail_parts = [status_text]
        for header_name in ("server", "x-powered-by", "location", "content-type"):
            value = _header(root, header_name)
            if value:
                detail_parts.append(f"{header_name.title()}: {_one_line(value)}")
        if title:
            detail_parts.append(f"Title: {title}")
        findings = [
            Finding(
                id="http-root",
                title=f"HTTP service reachable ({status_text})",
                category=Category.INFO,
                severity=Severity.INFO,
                confidence=Confidence.CONFIRMED,
                evidence=[
                    Evidence(
                        source="http",
                        excerpt=banner_excerpt("; ".join(detail_parts)),
                        artifact=artifact,
                    )
                ],
                **common,
            )
        ]

        www_auth = _header(root, "www-authenticate")
        if www_auth:
            auth_scheme = _one_line(www_auth).split(" ", 1)[0] or "authentication"
            findings.append(
                Finding(
                    id="http-auth",
                    title=f"HTTP authentication required ({auth_scheme})",
                    category=Category.INFO,
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source="http",
                            excerpt=banner_excerpt(www_auth),
                            artifact=artifact,
                        )
                    ],
                    **common,
                )
            )

        robots = self._fetch(
            host, service, ctx, "/robots.txt", scheme, host_header
        )
        if robots.error is None:
            robots_artifact = ctx.save_artifact(
                "http-robots.txt",
                self._http_transcript(host, service, host_header, robots),
            )
            if robots.status == 200:
                entries = parse_robots_txt(
                    _decode_body(robots.body, robots.headers)
                )
                if entries:
                    findings.append(
                        Finding(
                            id="http-robots",
                            title=f"robots.txt lists {len(entries)} path(s)",
                            category=Category.INFO,
                            severity=Severity.INFO,
                            confidence=Confidence.CONFIRMED,
                            evidence=[
                                Evidence(
                                    source="http-robots",
                                    excerpt=banner_excerpt("; ".join(entries)),
                                    artifact=robots_artifact,
                                )
                            ],
                            **common,
                        )
                    )
        return findings

    # -------------------------------------------------------------- NSE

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
        if script_id not in _KNOWN_HTTP_NSE or not output.strip():
            return []
        artifact = self._save_nse(ctx, script.id, output)
        common = {
            "host": host.address,
            "port": service.port,
            "protocol": service.protocol,
            "service": service.name or "http",
        }
        excerpt = banner_excerpt(output)

        if script_id == "http-title":
            title = banner_excerpt(_one_line(output), 100)
            return [
                Finding(
                    id="http-title",
                    title=f"HTTP title: {title}",
                    category=Category.INFO,
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source="nse", excerpt=excerpt, artifact=artifact
                        )
                    ],
                    **common,
                )
            ]
        if script_id == "http-headers":
            return [
                Finding(
                    id="http-headers",
                    title="HTTP response headers",
                    category=Category.INFO,
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source="nse", excerpt=excerpt, artifact=artifact
                        )
                    ],
                    **common,
                )
            ]
        if script_id == "http-methods":
            methods = parse_http_methods(output)
            findings = [
                Finding(
                    id="http-methods",
                    title=(
                        "HTTP methods allowed: " + ", ".join(methods)
                        if methods
                        else "HTTP methods response"
                    ),
                    category=Category.INFO,
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source="nse", excerpt=excerpt, artifact=artifact
                        )
                    ],
                    **common,
                )
            ]
            risky = [
                method for method in methods if method in _RISKY_HTTP_METHODS
            ]
            if risky:
                findings.append(
                    Finding(
                        id="http-risky-methods",
                        title=(
                            "HTTP server advertises risky methods: "
                            + ", ".join(risky)
                        ),
                        category=Category.EXPOSURE,
                        severity=Severity.LOW,
                        confidence=Confidence.CONFIRMED,
                        evidence=[
                            Evidence(
                                source="nse",
                                excerpt=banner_excerpt(output),
                                artifact=artifact,
                            )
                        ],
                        next_steps=[
                            "Review whether these HTTP methods should be enabled for this service."
                        ],
                        **common,
                    )
                )
            return findings
        if script_id == "http-auth-finder":
            return [
                Finding(
                    id="http-auth-finder",
                    title="HTTP authentication detected",
                    category=Category.INFO,
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source="nse", excerpt=excerpt, artifact=artifact
                        )
                    ],
                    **common,
                )
            ]
        if script_id == "http-enum":
            paths = parse_http_enum_paths(output)
            if not paths:
                return []
            return [
                Finding(
                    id="http-enum-paths",
                    title=f"HTTP paths discovered ({len(paths)})",
                    category=Category.INFO,
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source="nse",
                            excerpt=banner_excerpt(
                                "; ".join(
                                    f"{path} ({description})"
                                    if description
                                    else path
                                    for path, description in paths
                                )
                            ),
                            artifact=artifact,
                        )
                    ],
                    **common,
                )
            ]
        if script_id == "http-git":
            lower = output.lower()
            if "git repository found" not in lower:
                return []
            confidence = (
                Confidence.LIKELY
                if "potential git repository found" in lower
                else Confidence.CONFIRMED
            )
            return [
                Finding(
                    id="http-git-exposure",
                    title="Git repository exposed on web server",
                    category=Category.EXPOSURE,
                    severity=Severity.HIGH,
                    confidence=confidence,
                    evidence=[
                        Evidence(
                            source="nse", excerpt=excerpt, artifact=artifact
                        )
                    ],
                    next_steps=[
                        "Remove the .git directory from the web root and review repository data exposure."
                    ],
                    **common,
                )
            ]
        if script_id == "ssl-cert":
            return [
                Finding(
                    id="ssl-cert",
                    title="TLS certificate details",
                    category=Category.INFO,
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source="nse", excerpt=excerpt, artifact=artifact
                        )
                    ],
                    **common,
                )
            ]
        if script_id == "ssl-enum-ciphers":
            findings = [
                Finding(
                    id="ssl-enum-ciphers",
                    title="TLS protocols and ciphers",
                    category=Category.INFO,
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source="nse", excerpt=excerpt, artifact=artifact
                        )
                    ],
                    **common,
                )
            ]
            legacy = parse_legacy_tls_protocols(output)
            if legacy:
                findings.append(
                    Finding(
                        id="tls-legacy-protocols",
                        title="Legacy TLS/SSL protocols supported: "
                        + ", ".join(legacy),
                        category=Category.MISCONFIG,
                        severity=Severity.LOW,
                        confidence=Confidence.CONFIRMED,
                        evidence=[
                            Evidence(
                                source="nse",
                                excerpt=banner_excerpt(output),
                                artifact=artifact,
                            )
                        ],
                        next_steps=[
                            "Disable legacy TLS/SSL protocols on this service."
                        ],
                        **common,
                    )
                )
            return findings
        return []

    # ------------------------------------------------------------- deep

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
            ctx.warn("deep HTTP: nmap not found; HTTP NSE script run skipped")
            return []
        scripts = (
            _DEEP_HTTPS_SCRIPTS if _is_https(service) else _DEEP_HTTP_SCRIPTS
        )
        command = [
            executable,
            "-Pn",
            "-sV",
            "--version-light",
            "-p",
            str(service.port),
            "--script",
            scripts,
        ]
        if self._host_header_value:
            command.extend(
                ["--script-args", f"http.host={self._host_header_value}"]
            )
        command.extend(["-oX", "-", host.address])
        code, stdout, stderr, error = self._run_tool(command)
        if error:
            ctx.warn(f"deep HTTP NSE: {error}")
            return []
        if code != 0:
            detail = _one_line(stderr)[:200] or "no stderr"
            ctx.warn(f"deep HTTP NSE: nmap exited with code {code}: {detail}")
            return []
        if not stdout.strip():
            ctx.warn("deep HTTP NSE: nmap returned no XML output")
            return []
        ctx.save_artifact("http-nse.xml", stdout)
        try:
            parsed_scan = parse_nmap_xml_bytes(stdout.encode("utf-8"))
        except NmapParseError as exc:
            ctx.warn(f"deep HTTP NSE: could not parse nmap XML: {exc}")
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
                    self._nse_findings(host, service, ctx, script)
                )
        return findings
