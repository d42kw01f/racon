import subprocess
from pathlib import Path

from racon.models import (
    Address,
    Category,
    Confidence,
    Host,
    Severity,
    Service,
)
from racon.plugins.base import CheckContext
from racon.plugins.smb import (
    SmbPlugin,
    parse_enum4linux_groups,
    parse_enum4linux_users,
    parse_smbclient_shares,
    parse_smbmap_shares,
)

NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -Pn -p 139 --script smb-enum-users,smb-protocols -oX - 127.0.0.1" version="7.95">
<host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="139"><state state="open"/><service name="netbios-ssn"/></port></ports>
<hostscript>
<script id="smb-enum-users" output="Domain: LAB; Users: Administrator, Guest, alice"/>
<script id="smb-protocols" output="NT LM 0.12 (SMBv1) [dangerous, but default]"/>
</hostscript>
</host>
</nmaprun>
"""

SMBCLIENT_OUTPUT = """\
Sharename       Type      Comment
---------       ----      -------
print$          Disk      Printer Drivers
IPC$            IPC       IPC Service (test server)
Data            Disk      Data share

Reconnecting with SMB1 for workgroup listing.
"""

SMbMAP_OUTPUT = """\
[+] IP Address: 127.0.0.1:139
[+] Enumerated Shares
Share   Permissions   Remark
-----   -----------   ------
Data    READ ONLY     Data share
"""

ENUM4LINUX_OUTPUT = """\
Starting enum4linux-ng enumeration...
[+] Enumerating users
user:[Administrator] rid:[0x1f4]
user:[alice] rid:[0x3e9]
"""


def fake_which(name):
    mapping = {
        "nmap": "/usr/bin/nmap",
        "smbclient": "/usr/bin/smbclient",
        "smbmap": "/usr/bin/smbmap",
        "enum4linux": "/usr/bin/enum4linux",
    }
    return mapping.get(name)


def make_host():
    return Host(
        addresses=[Address("127.0.0.1", "ipv4")],
        services=[Service(port=139, protocol="tcp", name="netbios-ssn")],
    )


def make_ctx(host, workdir: Path):
    service = host.services[0]
    return CheckContext(
        host=host,
        service=service,
        timeout=0.5,
        run_dir=workdir,
        artifact_dir=workdir / "raw" / "127.0.0.1" / "tcp139",
    )


def test_parse_smbclient_shares():
    shares = parse_smbclient_shares(SMBCLIENT_OUTPUT)
    assert [share["name"] for share in shares] == ["print$", "IPC$", "Data"]
    assert shares[0]["type"] == "Disk"
    assert shares[0]["comment"] == "Printer Drivers"
    assert shares[2]["comment"] == "Data share"
    assert parse_smbclient_shares("no table here") == []


def test_parse_smbmap_shares_and_enum4linux_users():
    shares = parse_smbmap_shares(SMbMAP_OUTPUT)
    assert shares == [
        {
            "name": "Data",
            "permissions": "READ ONLY",
            "remark": "Data share",
        }
    ]
    assert parse_smbmap_shares("nothing") == []

    assert parse_enum4linux_users(ENUM4LINUX_OUTPUT) == [
        "Administrator",
        "alice",
    ]
    sid_output = (
        "S-1-5-21-1000-2000-3000-500 LAB\\Administrator (Local User)\n"
        "S-1-5-21-1000-2000-3000-512 LAB\\Domain Admins (Domain Group)\n"
        "group:[Administrators] rid:[0x220]\n"
    )
    assert parse_enum4linux_users(sid_output) == ["LAB\\Administrator"]
    assert parse_enum4linux_groups(sid_output) == [
        "LAB\\Domain Admins",
        "Administrators",
    ]


def test_deep_runs_all_smb_tools_and_parses_nse(monkeypatch, workdir: Path):
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        tool = Path(command[0]).name
        if tool == "nmap":
            return subprocess.CompletedProcess(command, 0, stdout=NMAP_XML.encode(), stderr=b"")
        if tool == "smbclient":
            return subprocess.CompletedProcess(command, 0, stdout=SMBCLIENT_OUTPUT.encode(), stderr=b"")
        if tool == "smbmap":
            return subprocess.CompletedProcess(command, 0, stdout=SMbMAP_OUTPUT.encode(), stderr=b"")
        if tool == "enum4linux":
            return subprocess.CompletedProcess(command, 0, stdout=ENUM4LINUX_OUTPUT.encode(), stderr=b"")
        raise AssertionError(f"unexpected tool {command}")

    monkeypatch.setattr("racon.plugins.smb.shutil.which", fake_which)
    host = make_host()
    ctx = make_ctx(host, workdir)
    findings = SmbPlugin(deep=True, runner=fake_run, tool_timeout=5).run(
        host, host.services[0], ctx
    )
    findings_by_id = {finding.id: finding for finding in findings}

    # Nmap NSE run parsed with the existing NSE parsers.
    assert "smb-users-enumerated" in findings_by_id
    assert "smb-v1-enabled" in findings_by_id
    users = findings_by_id["smb-users-enumerated"]
    assert users.severity is Severity.INFO
    assert "Administrator" in users.evidence[0].excerpt
    assert findings_by_id["smb-v1-enabled"].severity is Severity.MEDIUM

    # Null-session share listing from smbclient.
    null_session = findings_by_id["smb-null-session"]
    assert null_session.severity is Severity.MEDIUM
    assert null_session.confidence is Confidence.CONFIRMED
    assert null_session.category is Category.AUTH
    assert "Data" in null_session.evidence[0].excerpt
    assert null_session.evidence[0].artifact == "raw/127.0.0.1/tcp139/smbclient-list.txt"
    assert "Sharename" in (workdir / null_session.evidence[0].artifact).read_text(encoding="utf-8")

    # smbmap output parsed into an anonymous-share finding.
    anon_share = findings_by_id["smb-anon-share:data"]
    assert anon_share.severity is Severity.MEDIUM
    assert anon_share.evidence[0].source == "smbmap"
    assert "READ ONLY" in anon_share.evidence[0].excerpt
    assert "smbmap-enumeration" not in findings_by_id

    # enum4linux output parsed into the same users finding, but not merged
    # here because this test calls the plugin directly (dedupe is in engine).
    enum_user_findings = [
        finding
        for finding in findings
        if finding.id == "smb-users-enumerated"
        and any(evidence.source == "enum4linux" for evidence in finding.evidence)
    ]
    assert len(enum_user_findings) == 1
    assert "enum4linux-enumeration" not in findings_by_id
    assert (workdir / "raw/127.0.0.1/tcp139/smbmap.txt").is_file()
    assert (workdir / "raw/127.0.0.1/tcp139/enum4linux.txt").is_file()
    assert (workdir / "raw/127.0.0.1/tcp139/smb-nse.xml").is_file()
    assert ctx.warnings == []

    by_tool = {Path(command[0]).name: command for command in calls}
    assert by_tool["nmap"][:4] == ["/usr/bin/nmap", "-Pn", "-p", "139"]
    assert "--script" in by_tool["nmap"] and "smb-enum-users" in by_tool["nmap"][by_tool["nmap"].index("--script") + 1]
    assert by_tool["nmap"][-2:] == ["-", "127.0.0.1"]
    assert by_tool["smbclient"] == ["/usr/bin/smbclient", "-L", "//127.0.0.1", "--port", "139", "-N"]
    assert by_tool["smbmap"] == ["/usr/bin/smbmap", "-H", "127.0.0.1", "-P", "139"]
    assert by_tool["enum4linux"] == ["/usr/bin/enum4linux", "-a", "127.0.0.1"]


def test_deep_with_credentials_passes_them_to_tools(monkeypatch, workdir: Path):
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        tool = Path(command[0]).name
        if tool == "nmap":
            return subprocess.CompletedProcess(command, 0, stdout=NMAP_XML.encode(), stderr=b"")
        if tool == "smbclient":
            return subprocess.CompletedProcess(command, 0, stdout=SMBCLIENT_OUTPUT.encode(), stderr=b"")
        if tool == "smbmap":
            return subprocess.CompletedProcess(command, 0, stdout=SMbMAP_OUTPUT.encode(), stderr=b"")
        if tool == "enum4linux":
            return subprocess.CompletedProcess(command, 0, stdout=ENUM4LINUX_OUTPUT.encode(), stderr=b"")
        raise AssertionError(f"unexpected tool {command}")

    monkeypatch.setattr("racon.plugins.smb.shutil.which", fake_which)
    host = make_host()
    ctx = make_ctx(host, workdir)
    findings = SmbPlugin(
        deep=True,
        username="alice",
        password="wonderland",
        domain="LAB",
        runner=fake_run,
        tool_timeout=5,
    ).run(host, host.services[0], ctx)
    findings_by_id = {finding.id: finding for finding in findings}

    smbclients = [c for c in calls if Path(c[0]).name == "smbclient"]
    assert smbclients == [
        ["/usr/bin/smbclient", "-L", "//127.0.0.1", "--port", "139", "-N"],
        [
            "/usr/bin/smbclient",
            "-L",
            "//127.0.0.1",
            "--port",
            "139",
            "-U",
            "alice%wonderland",
            "-W",
            "LAB",
        ],
    ]
    nmap_cmd = next(c for c in calls if Path(c[0]).name == "nmap")
    script_args = nmap_cmd[nmap_cmd.index("--script-args") + 1]
    assert script_args == "smbusername=alice,smbpassword=wonderland,smbdomain=LAB"
    smbmap_cmd = next(c for c in calls if Path(c[0]).name == "smbmap")
    assert smbmap_cmd == [
        "/usr/bin/smbmap",
        "-H",
        "127.0.0.1",
        "-P",
        "139",
        "-u",
        "alice",
        "-p",
        "wonderland",
        "-d",
        "LAB",
    ]
    enum_cmd = next(c for c in calls if Path(c[0]).name == "enum4linux")
    assert enum_cmd == [
        "/usr/bin/enum4linux",
        "-a",
        "-u",
        "alice",
        "-p",
        "wonderland",
        "-w",
        "LAB",
        "127.0.0.1",
    ]

    assert "smb-authenticated-share-list" in findings_by_id
    auth_list = findings_by_id["smb-authenticated-share-list"]
    assert auth_list.severity is Severity.INFO
    assert auth_list.evidence[0].artifact == "raw/127.0.0.1/tcp139/smbclient-auth.txt"
    assert "Data" in auth_list.evidence[0].excerpt

    assert "smb-share:data" in findings_by_id
    share = findings_by_id["smb-share:data"]
    assert share.title == "SMB share accessible: Data"
    assert share.severity is Severity.INFO
    assert share.evidence[0].source == "smbmap"
    assert "smb-anon-share:data" not in findings_by_id
    assert "smb-null-session" in findings_by_id
    assert ctx.warnings == []


def test_deep_is_off_by_default(monkeypatch, workdir: Path):
    calls = []
    monkeypatch.setattr("racon.plugins.smb.shutil.which", lambda name: "/usr/bin/" + name)
    host = make_host()
    ctx = make_ctx(host, workdir)
    findings = SmbPlugin(
        deep=False,
        runner=lambda command, **kwargs: calls.append(command),
    ).run(host, host.services[0], ctx)
    assert findings == []
    assert calls == []


def test_deep_missing_tools_become_warnings(monkeypatch, workdir: Path):
    monkeypatch.setattr("racon.plugins.smb.shutil.which", lambda name: None)
    host = make_host()
    ctx = make_ctx(host, workdir)
    findings = SmbPlugin(deep=True).run(host, host.services[0], ctx)
    assert findings == []
    joined = "\n".join(ctx.warnings)
    for tool in ("nmap", "smbclient", "smbmap", "enum4linux"):
        assert tool in joined
    assert len(ctx.warnings) == 4
