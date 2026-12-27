import http.server
import socket
import ssl
import subprocess
import threading
from contextlib import contextmanager
from pathlib import Path
from xml.sax.saxutils import escape

from racon.models import (
    Address,
    Category,
    Confidence,
    Host,
    ScriptResult,
    Service,
    Severity,
)
from racon.plugins import default_plugins
from racon.plugins.base import CheckContext
from racon.plugins.http import (
    HttpPlugin,
    _is_http_service,
    _is_https,
    extract_html_title,
    parse_http_enum_paths,
    parse_http_methods,
    parse_legacy_tls_protocols,
    parse_robots_txt,
)

CERT = Path(__file__).with_name("smtp_test_cert.pem")
KEY = Path(__file__).with_name("smtp_test_key.pem")


@contextmanager
def http_server(
    *,
    tls: bool = False,
    root_status: int = 200,
    root_headers: dict[str, str] | None = None,
    robots: str | None = "User-agent: *\nDisallow: /admin/\nSitemap: https://lab.test/sitemap.xml\n",
    title: str = "Racon Test Site",
    capture_hosts: list[str] | None = None,
):
    extras = root_headers or {}

    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "RaconTest/1.0"

        def do_GET(self):
            if capture_hosts is not None:
                capture_hosts.append(self.headers.get("Host", ""))
            if self.path == "/":
                body = (
                    "<html><head><title>"
                    + title
                    + "</title></head><body>hello</body></html>"
                ).encode("utf-8")
                self.send_response(root_status)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                if root_status == 401:
                    self.send_header(
                        "WWW-Authenticate", 'Basic realm="Racon Test"'
                    )
                for key, value in extras.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/robots.txt" and robots is not None:
                body = robots.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, fmt, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    if tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(CERT, KEY)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": 0.05},
        daemon=True,
    )
    thread.start()
    try:
        yield port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def make_host(port: int, *, tls: bool = False) -> Host:
    service = Service(
        port=port,
        protocol="tcp",
        name="https" if tls else "http",
        tunnel="ssl" if tls else None,
    )
    return Host(
        addresses=[Address("127.0.0.1", "ipv4")],
        hostnames=["web.lab.test"],
        services=[service],
    )


def make_ctx(host: Host, service: Service, workdir: Path) -> CheckContext:
    return CheckContext(
        host=host,
        service=service,
        timeout=2.0,
        run_dir=workdir,
        artifact_dir=workdir
        / "raw"
        / "127.0.0.1"
        / f"{service.protocol}{service.port}",
    )


def by_id(findings):
    return {finding.id: finding for finding in findings}


def xml_output(text: str) -> str:
    return escape(text).replace("\n", "&#10;").replace('"', "&quot;")


def nmap_xml(port: int, scripts: list[tuple[str, str]]) -> str:
    tags = "\n".join(
        f'<script id="{script_id}" output="{xml_output(output)}"/>'
        for script_id, output in scripts
    )
    return f"""<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -Pn -sV -p {port}" version="7.95">
<host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="{port}"><state state="open"/><service name="https" tunnel="ssl"/>
{tags}
</port>
</ports></host>
</nmaprun>"""


NSE_SCRIPTS = [
    ("http-title", "Racon Test Site\n"),
    (
        "http-headers",
        "HTTP/1.1 200 OK\nServer: nginx/1.18.0\nX-Frame-Options: SAMEORIGIN\n",
    ),
    ("http-methods", "Supported Methods: GET HEAD POST PUT OPTIONS\n"),
    ("http-auth-finder", "http://127.0.0.1:8443/admin/ - Basic realm\n"),
    (
        "http-enum",
        "/admin/: Admin login page\n/icons/: Icons and images\n/robots.txt: Robots file\n",
    ),
    (
        "http-git",
        "127.0.0.1:8443/.git/\n  Git repository found!\n  Remotes:\n    https://example.invalid/repo\n",
    ),
    (
        "ssl-cert",
        "Subject: commonName=web.lab.test\nIssuer: commonName=web.lab.test\nNot valid after: 2030-01-01\n",
    ),
    (
        "ssl-enum-ciphers",
        "SSLv3:\n  ciphers:\n    TLS_RSA_WITH_3DES_EDE_CBC_SHA - F\n"
        "TLSv1.0:\n  ciphers:\n    TLS_RSA_WITH_3DES_EDE_CBC_SHA - F\n"
        "TLSv1.2:\n  ciphers:\n    TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 - A\n"
        "least strength: F\n",
    ),
]


def test_http_plugin_is_registered_and_matches_services():
    assert "http" in {plugin.name for plugin in default_plugins()}
    assert _is_http_service(Service(port=8080, name="unknown"))
    assert _is_http_service(Service(port=12345, name="http"))
    assert not _is_http_service(Service(port=22, name="ssh"))
    assert _is_https(Service(port=443, protocol="tcp", name="http"))
    assert _is_https(Service(port=8443, protocol="tcp", name="http"))
    assert _is_https(Service(port=8000, protocol="tcp", name="http", tunnel="ssl"))
    assert not _is_https(Service(port=8080, protocol="tcp", name="http"))


def test_http_parsers():
    assert (
        extract_html_title(
            "<html><head><title> Hello &amp; <b>World</b> </title></head>"
        )
        == "Hello & World"
    )
    assert extract_html_title("<p>no title</p>") == ""
    assert parse_robots_txt(
        "User-agent: *\nDisallow: /admin/  # comment\nAllow: /public/\nSitemap: https://x.test/map.xml\nIgnore: x\n"
    ) == [
        "Disallow: /admin/",
        "Allow: /public/",
        "Sitemap: https://x.test/map.xml",
    ]
    assert parse_http_enum_paths(
        "| http-enum:\n|   /icons/: Icons and images\n|   /admin/: Admin login\n|_  /icons/: duplicate\n"
    ) == [
        ("/icons/", "Icons and images"),
        ("/admin/", "Admin login"),
    ]
    assert parse_http_methods(
        "| http-methods:\n|_  Supported Methods: GET HEAD POST OPTIONS\n"
    ) == ["GET", "HEAD", "POST", "OPTIONS"]
    assert parse_http_methods("no methods line") == []
    legacy = "SSLv3:\n  ciphers:\nTLSv1.0:\n  ciphers:\nTLSv1.2:\n  ciphers:\n"
    assert parse_legacy_tls_protocols(legacy) == ["SSLv3", "TLSv1.0"]


def test_native_http_root_headers_title_and_robots(workdir: Path):
    hosts_seen: list[str] = []
    with http_server(
        root_headers={"X-Powered-By": "TestPHP/1.0"},
        capture_hosts=hosts_seen,
    ) as port:
        host = make_host(port)
        service = host.services[0]
        ctx = make_ctx(host, service, workdir)
        findings = HttpPlugin().run(host, service, ctx)
    found = by_id(findings)
    root = found["http-root"]
    assert root.title == "HTTP service reachable (HTTP 200 OK)"
    assert root.severity is Severity.INFO
    assert "Racon Test Site" in root.evidence[0].excerpt
    assert "RaconTest/1.0" in root.evidence[0].excerpt
    assert "TestPHP/1.0" in root.evidence[0].excerpt
    artifact = root.evidence[0].artifact
    assert artifact == "raw/127.0.0.1/tcp" + str(port) + "/http-root.txt"
    assert (workdir / artifact).read_text(encoding="utf-8").find(
        "GET / HTTP/1.1"
    ) >= 0
    robots = found["http-robots"]
    assert robots.title == "robots.txt lists 2 path(s)"
    assert "Disallow: /admin/" in robots.evidence[0].excerpt
    expected_host = f"127.0.0.1:{port}"
    assert hosts_seen == [expected_host, expected_host]
    assert ctx.warnings == []


def test_native_http_auth_header_and_host_header_override(workdir: Path):
    hosts_seen: list[str] = []
    with http_server(root_status=401, capture_hosts=hosts_seen) as port:
        host = make_host(port)
        service = host.services[0]
        ctx = make_ctx(host, service, workdir)
        findings = HttpPlugin(host_header="vhost.lab.test").run(
            host, service, ctx
        )
    found = by_id(findings)
    auth = found["http-auth"]
    assert auth.title == "HTTP authentication required (Basic)"
    assert "Racon Test" in auth.evidence[0].excerpt
    assert hosts_seen == ["vhost.lab.test", "vhost.lab.test"]


def test_native_https_uses_tls_and_extracts_title(workdir: Path):
    with http_server(tls=True) as port:
        host = make_host(port, tls=True)
        service = host.services[0]
        ctx = make_ctx(host, service, workdir)
        findings = HttpPlugin().run(host, service, ctx)
    found = by_id(findings)
    assert "http-root" in found
    assert "Racon Test Site" in found["http-root"].evidence[0].excerpt
    root_artifact = workdir / found["http-root"].evidence[0].artifact
    assert "(https)" in root_artifact.read_text(encoding="utf-8")
    assert ctx.warnings == []


def test_native_http_connection_error_warns(workdir: Path):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    host = make_host(port, tls=False)
    service = host.services[0]
    ctx = make_ctx(host, service, workdir)
    assert HttpPlugin().run(host, service, ctx) == []
    assert len(ctx.warnings) == 1
    assert "request failed" in ctx.warnings[0]


def test_http_nse_reuse_without_deep(workdir: Path, monkeypatch):
    host = make_host(8443, tls=True)
    service = host.services[0]
    service.scripts = [
        ScriptResult(script_id, output) for script_id, output in NSE_SCRIPTS
    ]
    ctx = make_ctx(host, service, workdir)
    monkeypatch.setattr(
        "racon.plugins.http.HttpPlugin._native_checks",
        lambda self, host, service, ctx: [],
    )

    def should_not_run(*args, **kwargs):
        raise AssertionError("deep Nmap must not run without deep")

    findings = HttpPlugin(runner=should_not_run).run(host, service, ctx)
    found = by_id(findings)
    assert "http-title" in found
    assert "http-headers" in found
    assert "http-methods" in found
    assert found["http-risky-methods"].severity is Severity.LOW
    assert "http-auth-finder" in found
    assert "http-enum-paths" in found
    assert found["http-git-exposure"].severity is Severity.HIGH
    assert "ssl-cert" in found
    assert found["tls-legacy-protocols"].severity is Severity.LOW
    assert found["tls-legacy-protocols"].category is Category.MISCONFIG
    assert found["http-git-exposure"].confidence is Confidence.CONFIRMED
    raw = workdir / "raw" / "127.0.0.1" / "tcp8443"
    assert (raw / "http-enum-nse.txt").is_file()
    assert (raw / "http-git-nse.txt").is_file()
    assert (raw / "http-nse.xml").exists() is False
    assert ctx.warnings == []


def test_http_deep_runs_nmap_scripts_and_parses_output(workdir: Path, monkeypatch):
    host = make_host(8443, tls=True)
    service = host.services[0]
    ctx = make_ctx(host, service, workdir)
    calls = []
    xml = nmap_xml(8443, NSE_SCRIPTS).encode()

    def fake_run(command, **kwargs):
        calls.append(list(command))
        return subprocess.CompletedProcess(command, 0, stdout=xml, stderr=b"")

    monkeypatch.setattr(
        "racon.plugins.http.shutil.which",
        lambda name: "/usr/bin/nmap" if name == "nmap" else None,
    )
    plugin = HttpPlugin(
        deep=True,
        host_header="vhost.lab.test",
        runner=fake_run,
        tool_timeout=5,
    )
    monkeypatch.setattr(
        plugin, "_native_checks", lambda host, service, ctx: []
    )
    findings = plugin.run(host, service, ctx)
    found = by_id(findings)
    assert calls and calls[0][0] == "/usr/bin/nmap"
    command = calls[0]
    assert "-sV" in command
    assert command[command.index("-p") + 1] == "8443"
    scripts = command[command.index("--script") + 1]
    assert "http-title" in scripts and "http-git" in scripts
    assert "ssl-cert" in scripts and "ssl-enum-ciphers" in scripts
    assert command[command.index("--script-args") + 1] == "http.host=vhost.lab.test"
    for finding_id in (
        "http-title",
        "http-headers",
        "http-methods",
        "http-risky-methods",
        "http-auth-finder",
        "http-enum-paths",
        "http-git-exposure",
        "ssl-cert",
        "ssl-enum-ciphers",
        "tls-legacy-protocols",
    ):
        assert finding_id in found
    raw = workdir / "raw" / "127.0.0.1" / "tcp8443"
    assert (raw / "http-nse.xml").is_file()
    assert (raw / "http-title-nse.txt").is_file()
    assert ctx.warnings == []


def test_http_deep_plain_skips_ssl_scripts(workdir: Path, monkeypatch):
    with http_server() as port:
        host = make_host(port)
        service = host.services[0]
        ctx = make_ctx(host, service, workdir)
        calls = []
        xml = nmap_xml(port, [("http-title", "Racon Test Site\n")]).encode()

        def fake_run(command, **kwargs):
            calls.append(list(command))
            return subprocess.CompletedProcess(
                command, 0, stdout=xml, stderr=b""
            )

        monkeypatch.setattr(
            "racon.plugins.http.shutil.which",
            lambda name: "/usr/bin/nmap" if name == "nmap" else None,
        )
        HttpPlugin(deep=True, runner=fake_run, tool_timeout=5).run(
            host, service, ctx
        )
    command = calls[0]
    scripts = command[command.index("--script") + 1]
    assert "ssl-cert" not in scripts
    assert "ssl-enum-ciphers" not in scripts
