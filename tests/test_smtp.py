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
from racon.plugins.smtp import (
    SmtpPlugin,
    is_open_relay_output,
    parse_smtp_enum_users,
    parse_smtp_ntlm_info,
)

CERT = Path(__file__).with_name("smtp_test_cert.pem")
KEY = Path(__file__).with_name("smtp_test_key.pem")

DEFAULT_CAPS = [
    "mail.lab.test",
    "PIPELINING",
    "SIZE 10240000",
    "VRFY",
    "AUTH PLAIN LOGIN",
    "HELP",
]


@contextmanager
def smtp_server(
    *,
    greeting: str = "220 mail.lab.test ESMTP Postfix (Ubuntu)",
    capabilities=None,
    implicit_tls: bool = False,
):
    caps = list(DEFAULT_CAPS if capabilities is None else capabilities)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    listener.settimeout(0.1)
    port = listener.getsockname()[1]
    stop = threading.Event()
    threads = []
    tls_context = None
    if implicit_tls:
        tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_context.load_cert_chain(CERT, KEY)

    def handle(conn):
        try:
            conn.settimeout(2.0)
            if tls_context is not None:
                conn = tls_context.wrap_socket(conn, server_side=True)
            conn.sendall((greeting + "\r\n").encode("utf-8"))
            stream = conn.makefile("rb")
            while True:
                line = stream.readline()
                if not line:
                    break
                command = line.decode("utf-8", "replace").strip()
                upper = command.upper()
                if upper.startswith("EHLO"):
                    for index, capability in enumerate(caps):
                        separator = " " if index == len(caps) - 1 else "-"
                        conn.sendall(
                            f"250{separator}{capability}\r\n".encode("utf-8")
                        )
                elif upper.startswith("HELO"):
                    conn.sendall(b"250 mail.lab.test\r\n")
                elif upper == "QUIT":
                    conn.sendall(b"221 Bye\r\n")
                    break
                elif upper == "RSET":
                    conn.sendall(b"250 OK\r\n")
                else:
                    conn.sendall(b"502 Command not implemented\r\n")
        except (OSError, ssl.SSLError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def serve():
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            worker = threading.Thread(target=handle, args=(conn,), daemon=True)
            threads.append(worker)
            worker.start()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        stop.set()
        listener.close()
        thread.join(timeout=2)
        for worker in threads:
            worker.join(timeout=1)


def make_host(port, *, service_name="smtp", scripts=()):
    return Host(
        addresses=[Address("127.0.0.1", "ipv4")],
        services=[
            Service(
                port=port,
                protocol="tcp",
                name=service_name,
                scripts=list(scripts),
            )
        ],
    )


def make_ctx(host, workdir: Path, timeout: float = 1.0):
    service = host.services[0]
    return CheckContext(
        host=host,
        service=service,
        timeout=timeout,
        run_dir=workdir,
        artifact_dir=workdir / "raw" / "127.0.0.1" / f"tcp{service.port}",
    )


def by_id(findings):
    return {finding.id: finding for finding in findings}


def xml_output(text: str) -> str:
    return escape(text).replace("\n", "&#10;").replace('"', "&quot;")


SMTP_COMMANDS_OUTPUT = (
    "mail.lab.test Hello [127.0.0.1], PIPELINING, SIZE, VRFY, "
    "AUTH PLAIN LOGIN, HELP\n"
    "This server supports the following commands: HELO EHLO RCPT DATA "
    "QUIT AUTH VRFY HELP"
)

NTLM_OUTPUT = (
    "Target_Name: ACTIVESMTP\n"
    "NetBIOS_Domain_Name: ACTIVESMTP\n"
    "NetBIOS_Computer_Name: SMTP-TEST2\n"
    "DNS_Domain_Name: somedomain.com\n"
    "DNS_Computer_Name: smtp-test2.somedomain.com\n"
    "Product_Version: 6.1.7601"
)

RELAY_OUTPUT = (
    "Server is an open relay (1/16 tests)\n"
    "MAIL FROM:<antispam@insecure.org> -> RCPT TO:<relaytest@insecure.org>"
)


def test_smtp_plugin_is_registered():
    assert "smtp" in {plugin.name for plugin in default_plugins()}


def test_smtp_native_banner_ehlo_and_auth(workdir: Path):
    with smtp_server() as port:
        host = make_host(port)
        ctx = make_ctx(host, workdir)

        def should_not_run(*args, **kwargs):
            raise AssertionError("deep tools must not run without --deep")

        findings = SmtpPlugin(runner=should_not_run).run(
            host, host.services[0], ctx
        )
    found = by_id(findings)
    banner = found["smtp-banner"]
    assert banner.severity is Severity.INFO
    assert banner.confidence is Confidence.CONFIRMED
    assert "Postfix (Ubuntu)" in banner.evidence[0].excerpt
    commands = found["smtp-commands"]
    assert "PIPELINING" in commands.evidence[0].excerpt
    assert "SIZE 10240000" in commands.evidence[0].excerpt
    auth = found["smtp-auth-methods"]
    assert auth.title == "SMTP authentication methods: PLAIN, LOGIN"
    artifact = banner.evidence[0].artifact
    assert artifact == f"raw/127.0.0.1/tcp{port}/smtp-session.txt"
    transcript = (workdir / artifact).read_text(encoding="utf-8")
    assert "C: EHLO racon.local" in transcript
    assert "S: 220 mail.lab.test ESMTP Postfix (Ubuntu)" in transcript
    assert ctx.warnings == []


def test_smtp_domain_is_used_in_ehlo(workdir: Path):
    with smtp_server() as port:
        host = make_host(port)
        ctx = make_ctx(host, workdir)
        SmtpPlugin(domain="lab.test").run(host, host.services[0], ctx)
    transcript = (
        workdir / "raw" / "127.0.0.1" / f"tcp{port}" / "smtp-session.txt"
    ).read_text(encoding="utf-8")
    assert "C: EHLO lab.test" in transcript


def test_smtp_implicit_tls_on_smtps_service(workdir: Path):
    with smtp_server(implicit_tls=True) as port:
        host = make_host(port, service_name="smtps")
        ctx = make_ctx(host, workdir)
        findings = SmtpPlugin().run(host, host.services[0], ctx)
    found = by_id(findings)
    assert "smtp-banner" in found
    assert "smtp-commands" in found
    assert "PIPELINING" in found["smtp-commands"].evidence[0].excerpt
    assert ctx.warnings == []


def test_smtp_parsers():
    assert parse_smtp_enum_users(
        "RCPT, root\nVRFY, admin\nRCPT, root\nBanner: ignored\n"
    ) == [("RCPT", "root"), ("VRFY", "admin")]
    assert parse_smtp_enum_users("no results") == []
    fields = parse_smtp_ntlm_info(NTLM_OUTPUT)
    assert fields["DNS_Domain_Name"] == "somedomain.com"
    assert fields["Product_Version"] == "6.1.7601"
    assert is_open_relay_output(RELAY_OUTPUT) is True
    assert is_open_relay_output("Server is not an open relay") is False
    assert is_open_relay_output("") is False


def test_smtp_nse_reuse_creates_findings(workdir: Path):
    scripts = [
        ScriptResult("smtp-commands", SMTP_COMMANDS_OUTPUT),
        ScriptResult(
            "smtp-enum-users", "RCPT, root\nVRFY, admin\nRCPT, root"
        ),
        ScriptResult("smtp-ntlm-info", NTLM_OUTPUT),
        ScriptResult("smtp-open-relay", RELAY_OUTPUT),
        ScriptResult(
            "smtp-vuln-cve2010-4344",
            "VULNERABLE:\nCVE-2010-4344: Exim heap overflow",
        ),
    ]
    with smtp_server() as port:
        host = make_host(port, scripts=scripts)
        ctx = make_ctx(host, workdir)

        def should_not_run(*args, **kwargs):
            raise AssertionError("deep tools must not run without --deep")

        findings = SmtpPlugin(runner=should_not_run).run(
            host, host.services[0], ctx
        )
    found = by_id(findings)
    users = found["smtp-users-enumerated"]
    assert users.title == "SMTP users enumerated (2)"
    assert "RCPT: root" in users.evidence[0].excerpt
    assert "VRFY: admin" in users.evidence[0].excerpt
    ntlm = found["smtp-ntlm-info"]
    assert ntlm.severity is Severity.INFO
    assert "smtp-test2.somedomain.com" in ntlm.evidence[0].excerpt
    relay = found["smtp-open-relay"]
    assert relay.title == "SMTP server is an open relay"
    assert relay.severity is Severity.HIGH
    assert relay.confidence is Confidence.CONFIRMED
    assert relay.category is Category.MISCONFIG
    vuln = found["smtp-vuln-cve2010-4344"]
    assert vuln.severity is Severity.HIGH
    assert vuln.confidence is Confidence.LIKELY
    assert vuln.category is Category.VULNERABILITY
    assert "CVE-2010-4344" in vuln.evidence[0].excerpt
    raw = workdir / "raw" / "127.0.0.1" / f"tcp{port}"
    for script_name in (
        "smtp-commands",
        "smtp-enum-users",
        "smtp-ntlm-info",
        "smtp-open-relay",
        "smtp-vuln-cve2010-4344",
    ):
        assert (raw / f"{script_name}-nse.txt").is_file()
    assert ctx.warnings == []


def test_smtp_deep_runs_nmap_and_mail_dns(monkeypatch, workdir: Path):
    with smtp_server() as port:
        xml = f"""<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -Pn -p {port} --script smtp-commands,smtp-enum-users,smtp-ntlm-info,smtp-open-relay -oX - 127.0.0.1" version="7.95">
<host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="{port}"><state state="open"/><service name="smtp"/>
<script id="smtp-enum-users" output="{xml_output('RCPT, root')}"/>
<script id="smtp-open-relay" output="{xml_output(RELAY_OUTPUT)}"/>
</port></ports></host>
</nmaprun>"""
        calls = []

        def fake_run(command, **kwargs):
            calls.append(command)
            tool = Path(command[0]).name
            if tool == "nmap":
                return subprocess.CompletedProcess(
                    command, 0, stdout=xml.encode(), stderr=b""
                )
            raise AssertionError(f"unexpected tool: {command}")

        lookup_calls = []

        def fake_lookup(domain, timeout=5.0):
            lookup_calls.append((domain, timeout))
            return {
                "MX": ["10 mail.lab.test"],
                "SPF": ["v=spf1 -all"],
                "DMARC": ["v=DMARC1; p=none"],
            }

        monkeypatch.setattr(
            "racon.plugins.smtp.shutil.which",
            lambda name: "/usr/bin/nmap" if name == "nmap" else None,
        )
        monkeypatch.setattr(
            "racon.plugins.smtp.lookup_mail_dns", fake_lookup
        )
        host = make_host(port)
        ctx = make_ctx(host, workdir, timeout=2.0)
        findings = SmtpPlugin(
            deep=True,
            domain="lab.test",
            users="/tmp/smtp-users.txt",
            runner=fake_run,
            tool_timeout=5,
        ).run(host, host.services[0], ctx)

    found = by_id(findings)
    assert "smtp-users-enumerated" in found
    assert "smtp-open-relay" in found
    mail_dns = found["smtp-mail-dns"]
    assert mail_dns.title == "Mail DNS records for lab.test"
    assert "MX: 10 mail.lab.test" in mail_dns.evidence[0].excerpt
    assert "SPF: v=spf1 -all" in mail_dns.evidence[0].excerpt
    assert "DMARC: v=DMARC1; p=none" in mail_dns.evidence[0].excerpt
    assert mail_dns.evidence[0].artifact == (
        f"raw/127.0.0.1/tcp{port}/smtp-mail-dns.txt"
    )
    assert lookup_calls == [("lab.test", 2.0)]
    assert calls == [
        [
            "/usr/bin/nmap",
            "-Pn",
            "-p",
            str(port),
            "--script",
            "smtp-commands,smtp-enum-users,smtp-ntlm-info,smtp-open-relay",
            "--script-args",
            "smtp.domain=lab.test,userdb=/tmp/smtp-users.txt",
            "-oX",
            "-",
            "127.0.0.1",
        ]
    ]
    raw = workdir / "raw" / "127.0.0.1" / f"tcp{port}"
    assert (raw / "smtp-nse.xml").is_file()
    assert ctx.warnings == []


def test_smtp_deep_missing_nmap_warns(monkeypatch, workdir: Path):
    with smtp_server() as port:
        monkeypatch.setattr(
            "racon.plugins.smtp.shutil.which", lambda name: None
        )
        host = make_host(port)
        ctx = make_ctx(host, workdir)
        findings = SmtpPlugin(deep=True).run(host, host.services[0], ctx)
    assert "smtp-banner" in by_id(findings)
    assert len(ctx.warnings) == 1
    assert "nmap" in ctx.warnings[0]


def test_smtp_deep_shared_username_list_adds_run_and_keeps_default(
    monkeypatch, workdir: Path
):
    with smtp_server() as port:
        def xml_for(entries: str) -> bytes:
            return f"""<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -Pn -p {port} --script smtp-enum-users -oX - 127.0.0.1" version="7.95">
<host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="{port}"><state state="open"/><service name="smtp"/>
<script id="smtp-enum-users" output="{xml_output(entries)}"/>
</port></ports></host>
</nmaprun>""".encode()

        default_xml = xml_for("RCPT, admin\n")
        shared_xml = xml_for("RCPT, alice\nRCPT, bob\n")
        shared_users = workdir / "shared-users.txt"
        shared_users.write_text("alice\nbob\n", encoding="utf-8")
        calls = []

        def fake_run(command, **kwargs):
            calls.append(list(command))
            if "userdb=" in " ".join(command):
                return subprocess.CompletedProcess(
                    command, 0, stdout=shared_xml, stderr=b""
                )
            return subprocess.CompletedProcess(
                command, 0, stdout=default_xml, stderr=b""
            )

        monkeypatch.setattr(
            "racon.plugins.smtp.shutil.which",
            lambda name: "/usr/bin/nmap" if name == "nmap" else None,
        )
        host = make_host(port)
        ctx = make_ctx(host, workdir, timeout=2.0)
        findings = SmtpPlugin(
            deep=True,
            extra_users_file=str(shared_users),
            runner=fake_run,
            tool_timeout=5,
        ).run(host, host.services[0], ctx)

    found = by_id(findings)
    assert found["smtp-users-enumerated"].title == (
        "SMTP users enumerated (1)"
    )
    custom = found["smtp-users-enumerated:shared-username-list"]
    assert custom.title == (
        "SMTP users enumerated from shared username list (2)"
    )
    assert "alice" in custom.evidence[0].excerpt
    assert len(calls) == 2
    assert calls[1] == [
        "/usr/bin/nmap",
        "-Pn",
        "-p",
        str(port),
        "--script",
        "smtp-enum-users",
        "--script-args",
        f"userdb={shared_users}",
        "-oX",
        "-",
        "127.0.0.1",
    ]
    raw = workdir / "raw" / "127.0.0.1" / f"tcp{port}"
    assert (raw / "smtp-users-nse.xml").is_file()
    assert "admin" in (
        raw / "smtp-enum-users-nse.txt"
    ).read_text(encoding="utf-8")
    assert "alice" in (
        raw / "smtp-enum-users-shared-username-list-nse.txt"
    ).read_text(encoding="utf-8")
    assert ctx.warnings == []
