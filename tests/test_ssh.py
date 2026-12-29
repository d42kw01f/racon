import base64
import hashlib
import socket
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
from racon.plugins.ssh import (
    SshPlugin,
    parse_ssh2_algos,
    parse_ssh_auth_methods,
    parse_ssh_audit_weak,
    parse_ssh_banner,
    parse_ssh_hostkeys_nse,
    parse_ssh_keyscan,
    weak_ssh_algos,
)


@contextmanager
def ssh_banner_server(banner: str = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    listener.settimeout(0.1)
    port = listener.getsockname()[1]
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.sendall((banner + "\r\n").encode("utf-8"))
            finally:
                conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        stop.set()
        listener.close()
        thread.join(timeout=2)


def make_host(port, *, scripts=()):
    return Host(
        addresses=[Address("127.0.0.1", "ipv4")],
        services=[
            Service(
                port=port,
                protocol="tcp",
                name="ssh",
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


ALGO_OUTPUT = """kex_algorithms (2)
curve25519-sha256
diffie-hellman-group1-sha1
server_host_key_algorithms (2)
ssh-ed25519
ssh-dss
encryption_algorithms (2)
chacha20-poly1305@openssh.com
arcfour256
mac_algorithms (1)
hmac-md5
compression_algorithms (1)
none"""

AUTH_OUTPUT = """Supported authentication methods:
publickey
password
Banner: This is a private system."""

HOSTKEY_OUTPUT = (
    "2048 8a:d3:22:e4:76:4e:6e:77:9f:8b:3e:3c:9f:2e:8c:3a (RSA)\n"
    "256 SHA256:AbCdEf1234567890abcdefghijklmnopqrstuvwxyzABC (ED25519)"
)

SSH_AUDIT_OUTPUT = """(gen) banner: SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10
(kex) diffie-hellman-group14-sha1 -- [warn] using weak hashing algorithm
(enc) aes128-cbc -- [warn] using weak cipher mode
(mac) hmac-sha1 -- [warn] using weak MAC
"""


def test_ssh_plugin_is_registered():
    assert "ssh" in {plugin.name for plugin in default_plugins()}


def test_ssh_banner_is_grabbed_and_parsed(workdir: Path):
    with ssh_banner_server() as port:
        host = make_host(port)
        ctx = make_ctx(host, workdir)

        def should_not_run(*args, **kwargs):
            raise AssertionError("deep tools must not run without --deep")

        findings = SshPlugin(runner=should_not_run).run(
            host, host.services[0], ctx
        )
    found = by_id(findings)
    banner = found["ssh-banner"]
    assert banner.title == "SSH server: OpenSSH_8.9p1"
    assert banner.severity is Severity.INFO
    assert banner.confidence is Confidence.CONFIRMED
    assert "Ubuntu-3ubuntu0.10" in banner.evidence[0].excerpt
    assert banner.evidence[0].artifact == f"raw/127.0.0.1/tcp{port}/ssh-banner.txt"
    assert "SSH-2.0-OpenSSH_8.9p1" in (
        workdir / banner.evidence[0].artifact
    ).read_text(encoding="utf-8")
    assert "ssh-v1-supported" not in found
    assert ctx.warnings == []


def test_ssh_v1_banner_creates_finding(workdir: Path):
    with ssh_banner_server("SSH-1.99-OpenSSH_4.3") as port:
        host = make_host(port)
        ctx = make_ctx(host, workdir)
        findings = SshPlugin().run(host, host.services[0], ctx)
    found = by_id(findings)
    v1 = found["ssh-v1-supported"]
    assert v1.title == "SSH protocol 1 supported"
    assert v1.severity is Severity.MEDIUM
    assert v1.category is Category.MISCONFIG
    assert "SSH-1.99" in v1.evidence[0].excerpt


def test_ssh_parsers():
    parsed_banner = parse_ssh_banner("noise\r\nSSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n")
    assert parsed_banner == {
        "banner": "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3",
        "protocol": "2.0",
        "software": "OpenSSH_9.6p1",
        "comment": "Ubuntu-3",
    }
    assert parse_ssh_banner("not an ssh banner") is None

    algos = parse_ssh2_algos(ALGO_OUTPUT)
    assert algos["kex_algorithms"] == [
        "curve25519-sha256",
        "diffie-hellman-group1-sha1",
    ]
    assert algos["mac_algorithms"] == ["hmac-md5"]
    assert weak_ssh_algos(algos) == [
        "kex: diffie-hellman-group1-sha1",
        "hostkey: ssh-dss",
        "cipher: arcfour256",
        "mac: hmac-md5",
    ]
    assert parse_ssh_auth_methods(AUTH_OUTPUT) == ["publickey", "password"]

    keys = parse_ssh_hostkeys_nse(HOSTKEY_OUTPUT)
    assert [key["type"] for key in keys] == ["RSA", "ED25519"]
    assert keys[0]["bits"] == "2048"
    assert keys[1]["fingerprint"].startswith("SHA256:")

    encoded = base64.b64encode(b"test-host-key-blob").decode("ascii")
    keyscan = parse_ssh_keyscan(
        f"# 127.0.0.1:22 SSH-2.0-OpenSSH\n"
        f"[127.0.0.1]:22 ssh-ed25519 {encoded}\n"
        f"127.0.0.1 ssh-rsa {encoded}\n"
    )
    expected = base64.b64encode(
        hashlib.sha256(b"test-host-key-blob").digest()
    ).decode("ascii").rstrip("=")
    assert keyscan == [
        {"type": "ssh-ed25519", "fingerprint": f"SHA256:{expected}"},
        {"type": "ssh-rsa", "fingerprint": f"SHA256:{expected}"},
    ]
    assert parse_ssh_keyscan("garbage\n") == []
    assert parse_ssh_audit_weak(SSH_AUDIT_OUTPUT) == [
        line
        for line in SSH_AUDIT_OUTPUT.splitlines()
        if "[warn]" in line
    ]


def test_ssh_nse_reuse_creates_findings(workdir: Path):
    scripts = [
        ScriptResult("ssh2-enum-algos", ALGO_OUTPUT),
        ScriptResult("ssh-auth-methods", AUTH_OUTPUT),
        ScriptResult("ssh-hostkey", HOSTKEY_OUTPUT),
        ScriptResult("sshv1", "Server supports SSHv1"),
    ]
    with ssh_banner_server() as port:
        host = make_host(port, scripts=scripts)
        ctx = make_ctx(host, workdir)

        def should_not_run(*args, **kwargs):
            raise AssertionError("deep tools must not run without --deep")

        findings = SshPlugin(runner=should_not_run).run(
            host, host.services[0], ctx
        )
    found = by_id(findings)
    assert found["ssh-algorithms"].severity is Severity.INFO
    assert found["ssh-weak-algorithms"].severity is Severity.MEDIUM
    assert found["ssh-auth-methods"].title == (
        "SSH authentication methods: publickey, password"
    )
    hostkeys = found["ssh-hostkeys"]
    assert "RSA" in hostkeys.evidence[0].excerpt
    assert "SHA256:" in hostkeys.evidence[0].excerpt
    assert found["ssh-v1-supported"].severity is Severity.MEDIUM
    raw = workdir / "raw" / "127.0.0.1" / f"tcp{port}"
    for name in (
        "ssh2-enum-algos-nse.txt",
        "ssh-auth-methods-nse.txt",
        "ssh-hostkey-nse.txt",
        "sshv1-nse.txt",
    ):
        assert (raw / name).is_file()
    assert "diffie-hellman-group1-sha1" in (
        raw / "ssh2-enum-algos-nse.txt"
    ).read_text(encoding="utf-8")
    assert ctx.warnings == []


def test_ssh_deep_runs_three_tools(monkeypatch, workdir: Path):
    with ssh_banner_server() as port:
        strong_algos = """kex_algorithms (1)
curve25519-sha256
server_host_key_algorithms (1)
ssh-ed25519
encryption_algorithms (1)
chacha20-poly1305@openssh.com
mac_algorithms (1)
hmac-sha2-256
compression_algorithms (1)
none"""
        xml = f"""<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -Pn -p {port} --script ssh2-enum-algos,ssh-hostkey,ssh-auth-methods,sshv1 -oX - 127.0.0.1" version="7.95">
<host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="{port}"><state state="open"/><service name="ssh"/>
<script id="ssh2-enum-algos" output="{xml_output(strong_algos)}"/>
<script id="ssh-auth-methods" output="{xml_output("Supported authentication methods:\npublickey\npassword")}"/>
</port></ports></host>
</nmaprun>"""
        encoded = base64.b64encode(b"ssh-host-key-test").decode("ascii")
        keyscan_out = (
            f"# 127.0.0.1:{port} SSH-2.0-OpenSSH_8.9\n"
            f"[127.0.0.1]:{port} ssh-ed25519 {encoded}\n"
            f"127.0.0.1 ssh-rsa {encoded}\n"
        )
        calls = []

        def fake_run(command, **kwargs):
            calls.append(command)
            tool = Path(command[0]).name
            if tool == "nmap":
                return subprocess.CompletedProcess(
                    command, 0, stdout=xml.encode(), stderr=b""
                )
            if tool == "ssh-audit":
                return subprocess.CompletedProcess(
                    command, 2, stdout=SSH_AUDIT_OUTPUT.encode(), stderr=b""
                )
            if tool == "ssh-keyscan":
                return subprocess.CompletedProcess(
                    command, 0, stdout=keyscan_out.encode(), stderr=b""
                )
            raise AssertionError(f"unexpected tool: {command}")

        monkeypatch.setattr(
            "racon.plugins.ssh.shutil.which",
            lambda name: {
                "nmap": "/usr/bin/nmap",
                "ssh-audit": "/usr/bin/ssh-audit",
                "ssh-keyscan": "/usr/bin/ssh-keyscan",
            }.get(name),
        )
        host = make_host(port)
        ctx = make_ctx(host, workdir, timeout=2.0)
        findings = SshPlugin(
            deep=True, user="alice", runner=fake_run, tool_timeout=5
        ).run(host, host.services[0], ctx)

    found = by_id(findings)
    assert "ssh-banner" in found
    assert found["ssh-algorithms"].severity is Severity.INFO
    assert found["ssh-auth-methods"].title == (
        "SSH authentication methods: publickey, password"
    )
    weak = found["ssh-weak-algorithms"]
    assert weak.severity is Severity.MEDIUM
    assert weak.evidence[0].source == "ssh-audit"
    assert "diffie-hellman-group14-sha1" in weak.evidence[0].excerpt
    hostkeys = found["ssh-hostkeys"]
    assert hostkeys.evidence[0].source == "ssh-keyscan"
    assert "ssh-ed25519" in hostkeys.evidence[0].excerpt
    assert "ssh-rsa" in hostkeys.evidence[0].excerpt

    raw = workdir / "raw" / "127.0.0.1" / f"tcp{port}"
    assert (raw / "ssh-nse.xml").is_file()
    assert "diffie-hellman-group14-sha1" in (
        raw / "ssh-audit.txt"
    ).read_text(encoding="utf-8")
    keyscan_text = (raw / "ssh-keyscan.txt").read_text(encoding="utf-8")
    assert "ssh-ed25519" in keyscan_text
    assert "ssh-rsa" in keyscan_text

    by_tool = {Path(command[0]).name: command for command in calls}
    nmap_cmd = by_tool["nmap"]
    assert nmap_cmd[:4] == ["/usr/bin/nmap", "-Pn", "-p", str(port)]
    assert nmap_cmd[nmap_cmd.index("--script") + 1] == (
        "ssh2-enum-algos,ssh-hostkey,ssh-auth-methods,sshv1"
    )
    assert nmap_cmd[nmap_cmd.index("--script-args") + 1] == (
        "ssh_hostkey=sha256,ssh.user=alice"
    )
    assert nmap_cmd[-2:] == ["-", "127.0.0.1"]
    assert by_tool["ssh-audit"] == [
        "/usr/bin/ssh-audit",
        "-b",
        "--skip-rate-test",
        "-p",
        str(port),
        "127.0.0.1",
    ]
    keyscan_cmd = by_tool["ssh-keyscan"]
    assert keyscan_cmd == [
        "/usr/bin/ssh-keyscan",
        "-p",
        str(port),
        "-T",
        "2",
        "127.0.0.1",
    ]
    assert ctx.warnings == []


def test_ssh_deep_missing_tools_warn(monkeypatch, workdir: Path):
    with ssh_banner_server() as port:
        monkeypatch.setattr("racon.plugins.ssh.shutil.which", lambda name: None)
        host = make_host(port)
        ctx = make_ctx(host, workdir)
        findings = SshPlugin(deep=True).run(host, host.services[0], ctx)
    assert "ssh-banner" in by_id(findings)
    joined = "\n".join(ctx.warnings)
    for tool in ("nmap", "ssh-audit", "ssh-keyscan"):
        assert tool in joined
    assert len(ctx.warnings) == 3


def test_ssh_shared_users_run_auth_methods_per_user(workdir: Path):
    port = 2222
    host = make_host(port)
    service = host.services[0]
    ctx = make_ctx(host, workdir)
    calls = []

    def fake_run(command, **kwargs):
        calls.append(list(command))
        script_args = command[command.index("--script-args") + 1]
        username = script_args.split("=", 1)[1]
        xml = f"""<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -Pn -p {port} --script ssh-auth-methods" version="7.95">
<host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="{port}"><state state="open"/><service name="ssh"/>
<script id="ssh-auth-methods" output="{xml_output('Supported authentication methods:\npublickey\npassword')}"/>
</port></ports></host>
</nmaprun>"""
        return subprocess.CompletedProcess(
            command, 0, stdout=xml.encode(), stderr=b""
        )

    plugin = SshPlugin(
        deep=True,
        user="alice",
        extra_users=["alice", "bob", "carol"],
        runner=fake_run,
        tool_timeout=5,
    )
    findings = plugin._deep_extra_user_auth(
        host, service, ctx, "/usr/bin/nmap"
    )
    found = by_id(findings)
    assert set(found) == {"ssh-auth-methods:bob", "ssh-auth-methods:carol"}
    assert found["ssh-auth-methods:bob"].title == (
        "SSH authentication methods for bob: publickey, password"
    )
    assert "User: bob" in found["ssh-auth-methods:bob"].evidence[0].excerpt
    assert len(calls) == 2
    assert calls[0] == [
        "/usr/bin/nmap",
        "-Pn",
        "-p",
        "2222",
        "--script",
        "ssh-auth-methods",
        "--script-args",
        "ssh.user=bob",
        "-oX",
        "-",
        "127.0.0.1",
    ]
    assert calls[1][calls[1].index("--script-args") + 1] == "ssh.user=carol"
    raw = workdir / "raw" / "127.0.0.1" / "tcp2222"
    assert (raw / "ssh-auth-methods-user-01.xml").is_file()
    assert (raw / "ssh-auth-methods-bob-nse.txt").is_file()
    assert ctx.warnings == []
