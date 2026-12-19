import subprocess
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
from racon.plugins.snmp import SnmpPlugin, parse_snmp_brute

ENUM_SCRIPT_TITLES = {
    "snmp-sysdescr": "SNMP system description",
    "snmp-win32-users": "SNMP Windows users",
    "snmp-interfaces": "SNMP network interfaces",
    "snmp-info": "SNMP engine information",
}

ENUM_SCRIPTS = (
    "snmp-info,snmp-sysdescr,snmp-interfaces,snmp-netstat,snmp-processes,"
    "snmp-win32-system,snmp-win32-users,snmp-win32-shares,"
    "snmp-win32-services,snmp-win32-software"
)


def make_host(port=161, *, scripts=()):
    return Host(
        addresses=[Address("127.0.0.1", "ipv4")],
        services=[
            Service(
                port=port,
                protocol="udp",
                name="snmp",
                scripts=list(scripts),
            )
        ],
    )


def make_ctx(host, workdir: Path):
    service = host.services[0]
    return CheckContext(
        host=host,
        service=service,
        timeout=1.0,
        run_dir=workdir,
        artifact_dir=workdir / "raw" / "127.0.0.1" / f"udp{service.port}",
    )


def by_id(findings):
    return {finding.id: finding for finding in findings}


def xml_output(text: str) -> str:
    return escape(text).replace("\n", "&#10;").replace('"', "&quot;")


def nmap_xml(port: int, scripts: list[tuple[str, str]]) -> str:
    script_tags = "\n".join(
        f'<script id="{script_id}" output="{xml_output(output)}"/>'
        for script_id, output in scripts
    )
    return f"""<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -Pn -sU -p {port}" version="7.95">
<host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>
<ports><port protocol="udp" portid="{port}"><state state="open"/><service name="snmp"/>
{script_tags}
</port></ports></host>
</nmaprun>"""


SYS_DESCR = (
    "HP ETHERNET MULTI-ENVIRONMENT,ROM A.25.80,JETDIRECT\n"
    "  System uptime: 28 days, 17:18:59 (248153900 timeticks)"
)
USERS_OUTPUT = "Administrator\nGuest\nalice"
INFO_OUTPUT = "enterprise: ciscoSystems\nengineIDFormat: mac"
INTERFACES_OUTPUT = (
    "eth0\n  IP address: 192.168.221.128\n"
    "  MAC address: 00:0c:29:01:e2:74 (VMware)"
)


def test_snmp_plugin_is_registered():
    assert "snmp" in {plugin.name for plugin in default_plugins()}


def test_parse_snmp_brute():
    output = (
        "public - Valid credentials\n"
        "private - Valid credentials\n"
        "public - Valid credentials\n"
        "not a credential line\n"
    )
    assert parse_snmp_brute(output) == ["public", "private"]
    assert parse_snmp_brute("") == []


def test_snmp_nse_reuse_creates_findings(workdir: Path):
    scripts = [
        ScriptResult(
            "snmp-brute", "public - Valid credentials\nprivate - Valid credentials"
        ),
        ScriptResult("snmp-sysdescr", SYS_DESCR),
        ScriptResult("snmp-interfaces", INTERFACES_OUTPUT),
        ScriptResult("snmp-info", INFO_OUTPUT),
        ScriptResult("snmp-win32-users", USERS_OUTPUT),
    ]
    host = make_host(scripts=scripts)
    ctx = make_ctx(host, workdir)

    def should_not_run(*args, **kwargs):
        raise AssertionError("deep tools must not run without --deep")

    findings = SnmpPlugin(runner=should_not_run).run(
        host, host.services[0], ctx
    )
    found = by_id(findings)
    community = found["snmp-community"]
    assert community.title == "SNMP community strings accepted (2)"
    assert community.severity is Severity.HIGH
    assert community.confidence is Confidence.CONFIRMED
    assert community.category is Category.AUTH
    assert "public" in community.evidence[0].excerpt
    assert "private" in community.evidence[0].excerpt
    assert found["snmp-sysdescr"].title == "SNMP system description"
    assert "HP ETHERNET" in found["snmp-sysdescr"].evidence[0].excerpt
    assert found["snmp-interfaces"].title == "SNMP network interfaces"
    assert found["snmp-info"].title == "SNMP engine information"
    users = found["snmp-win32-users"]
    assert users.title == "SNMP Windows users"
    assert "Administrator" in users.evidence[0].excerpt
    raw = workdir / "raw" / "127.0.0.1" / "udp161"
    for script_id in (
        "snmp-brute",
        "snmp-sysdescr",
        "snmp-interfaces",
        "snmp-info",
        "snmp-win32-users",
    ):
        assert (raw / f"{script_id}-nse.txt").is_file()
    assert ctx.warnings == []


def test_snmp_deep_discovers_community_then_enumerates(monkeypatch, workdir: Path):
    calls = []
    brute_xml = nmap_xml(
        161,
        [("snmp-brute", "public - Valid credentials\nprivate - Valid credentials")],
    )
    enum_xml = nmap_xml(
        161,
        [
            ("snmp-sysdescr", SYS_DESCR),
            ("snmp-win32-users", USERS_OUTPUT),
        ],
    )

    def fake_run(command, **kwargs):
        calls.append(command)
        if "--script" in command and command[command.index("--script") + 1] == "snmp-brute":
            return subprocess.CompletedProcess(
                command, 0, stdout=brute_xml.encode(), stderr=b""
            )
        return subprocess.CompletedProcess(
            command, 0, stdout=enum_xml.encode(), stderr=b""
        )

    monkeypatch.setattr(
        "racon.plugins.snmp.shutil.which",
        lambda name: "/usr/bin/nmap" if name == "nmap" else None,
    )
    host = make_host()
    ctx = make_ctx(host, workdir)
    findings = SnmpPlugin(
        deep=True,
        communities="/tmp/snmp-communities.txt",
        runner=fake_run,
        tool_timeout=5,
    ).run(host, host.services[0], ctx)

    found = by_id(findings)
    assert found["snmp-community"].severity is Severity.HIGH
    assert found["snmp-sysdescr"].severity is Severity.INFO
    assert found["snmp-win32-users"].title == "SNMP Windows users"

    assert calls == [
        [
            "/usr/bin/nmap",
            "-Pn",
            "-sU",
            "-p",
            "161",
            "--script",
            "snmp-brute",
            "--script-args",
            "snmp-brute.communitiesdb=/tmp/snmp-communities.txt",
            "-oX",
            "-",
            "127.0.0.1",
        ],
        [
            "/usr/bin/nmap",
            "-Pn",
            "-sU",
            "-p",
            "161",
            "--script",
            ENUM_SCRIPTS,
            "--script-args",
            "creds.snmp=public,snmp.version=v2c",
            "-oX",
            "-",
            "127.0.0.1",
        ],
    ]
    raw = workdir / "raw" / "127.0.0.1" / "udp161"
    assert (raw / "snmp-brute.xml").is_file()
    assert (raw / "snmp-enum.xml").is_file()
    assert (raw / "snmp-brute-nse.txt").is_file()
    assert (raw / "snmp-sysdescr-nse.txt").is_file()
    assert ctx.warnings == []


def test_snmp_deep_explicit_community_skips_discovery(monkeypatch, workdir: Path):
    calls = []
    enum_xml = nmap_xml(161, [("snmp-sysdescr", SYS_DESCR)])

    def fake_run(command, **kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(
            command, 0, stdout=enum_xml.encode(), stderr=b""
        )

    monkeypatch.setattr(
        "racon.plugins.snmp.shutil.which",
        lambda name: "/usr/bin/nmap" if name == "nmap" else None,
    )
    host = make_host()
    ctx = make_ctx(host, workdir)
    findings = SnmpPlugin(
        deep=True, community="s3cret", runner=fake_run, tool_timeout=5
    ).run(host, host.services[0], ctx)

    assert len(calls) == 1
    command = calls[0]
    assert command[command.index("--script") + 1] == ENUM_SCRIPTS
    assert command[command.index("--script-args") + 1] == (
        "creds.snmp=s3cret,snmp.version=v2c"
    )
    assert "snmp-community" not in by_id(findings)
    assert "snmp-sysdescr" in by_id(findings)
    assert ctx.warnings == []


def test_snmp_deep_no_community_found_stops_after_discovery(monkeypatch, workdir: Path):
    calls = []
    brute_xml = nmap_xml(161, [])

    def fake_run(command, **kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(
            command, 0, stdout=brute_xml.encode(), stderr=b""
        )

    monkeypatch.setattr(
        "racon.plugins.snmp.shutil.which",
        lambda name: "/usr/bin/nmap" if name == "nmap" else None,
    )
    host = make_host()
    ctx = make_ctx(host, workdir)
    findings = SnmpPlugin(deep=True, runner=fake_run).run(
        host, host.services[0], ctx
    )
    assert findings == []
    assert len(calls) == 1
    assert calls[0][calls[0].index("--script") + 1] == "snmp-brute"
    assert "snmp-brute.communitiesdb" not in " ".join(calls[0])
    assert (workdir / "raw" / "127.0.0.1" / "udp161" / "snmp-brute.xml").is_file()
    assert ctx.warnings == []


def test_snmp_deep_missing_nmap_warns(monkeypatch, workdir: Path):
    monkeypatch.setattr("racon.plugins.snmp.shutil.which", lambda name: None)
    host = make_host()
    ctx = make_ctx(host, workdir)
    findings = SnmpPlugin(deep=True).run(host, host.services[0], ctx)
    assert findings == []
    assert len(ctx.warnings) == 1
    assert "nmap" in ctx.warnings[0]
