from pathlib import Path

import pytest

from racon.engine import run_scan
from racon.models import (
    Address,
    Category,
    Confidence,
    Host,
    Scan,
    ScriptResult,
    Service,
    Severity,
)
from racon.plugins import default_plugins
from racon.plugins.base import CheckContext
from racon.plugins.smb import (
    SmbPlugin,
    parse_smb_domains,
    parse_smb_enum_shares,
    parse_smb_groups,
    parse_smb_users,
)
from smb_helpers import build_negotiate_response, smb_server


def by_id(findings) -> dict:
    return {finding.id: finding for finding in findings}


def passive_run(workdir: Path, *scripts: ScriptResult):
    host = Host(
        addresses=[Address("127.0.0.1", "ipv4")],
        services=[Service(port=139, protocol="tcp", name="netbios-ssn")],
        scripts=list(scripts),
    )
    service = host.services[0]
    ctx = CheckContext(
        host=host,
        service=service,
        timeout=0.5,
        run_dir=workdir,
        artifact_dir=workdir / "raw" / "127.0.0.1" / "tcp139",
    )
    return SmbPlugin().run(host, service, ctx), ctx


def test_smb_plugin_is_registered():
    assert {"ftp", "smb"} <= {plugin.name for plugin in default_plugins()}


def test_parse_smb_enum_shares_nse_doc_style_output():
    output = (
        "| smb-enum-shares:\n"
        "|  account_used: WORKGROUP\\Administrator\n"
        "|  ADMIN$\n"
        "|    Type: STYPE_DISKTREE_HIDDEN\n"
        "|    Comment: Remote Admin\n"
        "|    Anonymous access: <none>\n"
        "|    Current user access: READ/WRITE\n"
        "|  Data\n"
        "|    Type: STYPE_DISKTREE\n"
        "|    Anonymous access: READ\n"
        "|    Current user access: READ\n"
        "|  IPC$\n"
        "|    Type: STYPE_IPC_HIDDEN\n"
        "|_   Anonymous access: READ\n"
    )
    shares = parse_smb_enum_shares(output)
    assert [share["name"] for share in shares] == ["ADMIN$", "Data", "IPC$"]
    assert shares[0]["anonymous_access"] == "<none>"
    assert shares[0]["current_user_access"] == "READ/WRITE"
    assert shares[0]["type"] == "STYPE_DISKTREE_HIDDEN"
    assert shares[1]["anonymous_access"] == "READ"
    assert shares[2]["anonymous_access"] == "READ"
    # Also works if the XML output has no NSE tree prefixes.
    plain = "\n".join(line.lstrip("|_ ") for line in output.splitlines())
    assert [share["name"] for share in parse_smb_enum_shares(plain)] == [
        "ADMIN$",
        "Data",
        "IPC$",
    ]


@pytest.mark.parametrize(
    ("text", "expected_id", "expected_title"),
    [
        ("Message signing enabled but not required", "smb-signing-not-required", "SMB signing is not required"),
        ("Message signing disabled", "smb-signing-disabled", "SMB signing is disabled"),
    ],
)
def test_nse_smb2_signing_findings(workdir: Path, text, expected_id, expected_title):
    findings, ctx = passive_run(
        workdir,
        ScriptResult("smb2-security-mode", f"| 3.1.1:\n|_    {text}"),
    )
    assert ctx.warnings == []
    finding = by_id(findings)[expected_id]
    assert finding.title == expected_title
    assert finding.severity is Severity.MEDIUM
    assert finding.confidence is Confidence.CONFIRMED
    assert finding.category is Category.MISCONFIG
    assert finding.evidence[0].source == "nmap-xml:nse:smb2-security-mode"
    assert finding.evidence[0].excerpt == text
    assert finding.evidence[0].artifact == "raw/127.0.0.1/tcp139/smb2-security-mode-nse.txt"
    assert text in (workdir / finding.evidence[0].artifact).read_text(encoding="utf-8")
    assert finding.next_steps


def test_nse_required_signing_produces_no_finding(workdir: Path):
    findings, _ctx = passive_run(
        workdir,
        ScriptResult(
            "smb2-security-mode", "Message signing enabled and required"
        ),
    )
    assert findings == []


def test_nse_legacy_smb_security_mode_signing(workdir: Path):
    disabled = (
        "| smb-security-mode:\n"
        "|   account_used: guest\n"
        "|   authentication_level: user\n"
        "|   challenge_response: supported\n"
        "|_  message_signing: disabled (dangerous, but default)"
    )
    findings, _ctx = passive_run(
        workdir, ScriptResult("smb-security-mode", disabled)
    )
    finding = by_id(findings)["smb-signing-disabled"]
    assert finding.title == "SMB signing is disabled"
    assert finding.severity is Severity.MEDIUM
    assert finding.confidence is Confidence.CONFIRMED
    assert finding.evidence[0].source == "nmap-xml:nse:smb-security-mode"
    assert "message_signing: disabled" in finding.evidence[0].excerpt
    assert finding.evidence[0].artifact == "raw/127.0.0.1/tcp139/smb-security-mode-nse.txt"

    supported, _ = passive_run(
        workdir / "supported",
        ScriptResult("smb-security-mode", "message_signing: supported"),
    )
    assert by_id(supported)["smb-signing-not-required"].title == "SMB signing is not required"

    required, _ = passive_run(
        workdir / "required",
        ScriptResult("smb-security-mode", "message_signing: required"),
    )
    assert required == []


def test_nse_smb_enum_users_parsing_and_finding(workdir: Path):
    detailed = (
        "|  smb-enum-users:\n"
        "|  |  RON-WIN2K-TEST\\Administrator (RID: 500)\n"
        "|  |  |  Description: Built-in account\n"
        "|  |  RON-WIN2K-TEST\\Guest (RID: 501)\n"
        "|  |  |_ Flags: Password not required\n"
        "|  |  RON-WIN2K-TEST\\test1234 (RID: 1005)\n"
        "|_ |_ |_ Flags: Normal user account"
    )
    assert parse_smb_users(detailed) == [
        "RON-WIN2K-TEST\\Administrator",
        "RON-WIN2K-TEST\\Guest",
        "RON-WIN2K-TEST\\test1234",
    ]
    compact = "Domain: LAB; Users: Administrator, Guest, alice"
    assert parse_smb_users(compact) == [
        "LAB\\Administrator",
        "LAB\\Guest",
        "LAB\\alice",
    ]
    findings, _ctx = passive_run(
        workdir, ScriptResult("smb-enum-users", detailed)
    )
    finding = by_id(findings)["smb-users-enumerated"]
    assert finding.title == "SMB users enumerated (3)"
    assert finding.severity is Severity.INFO
    assert finding.confidence is Confidence.CONFIRMED
    assert "RON-WIN2K-TEST\\Administrator" in finding.evidence[0].excerpt
    assert "test1234" in finding.evidence[0].excerpt
    assert finding.evidence[0].artifact == "raw/127.0.0.1/tcp139/smb-enum-users-nse.txt"


def test_nse_smb_enum_groups_parsing_and_finding(workdir: Path):
    output = (
        "| smb-enum-groups:\n"
        "|   Builtin\\Administrators (RID: 544): Administrator, Daniel\n"
        "|   Builtin\\Users (RID: 545): <empty>\n"
        "|   azure\\HomeUsers (RID: 1000): Administrator, Daniel, HomeGroupUser$\n"
        "|_  azure\\HelpLibraryUpdaters (RID: 1003): <empty>"
    )
    groups = parse_smb_groups(output)
    assert groups[0] == ("Builtin\\Administrators", ["Administrator", "Daniel"])
    assert groups[1] == ("Builtin\\Users", [])
    assert len(groups) == 4
    findings, _ctx = passive_run(
        workdir, ScriptResult("smb-enum-groups", output)
    )
    finding = by_id(findings)["smb-groups-enumerated"]
    assert finding.title == "SMB groups enumerated (4)"
    assert finding.severity is Severity.INFO
    assert "Builtin\\Administrators: Administrator, Daniel" in finding.evidence[0].excerpt
    assert finding.evidence[0].artifact == "raw/127.0.0.1/tcp139/smb-enum-groups-nse.txt"


def test_nse_smb_enum_domains_parsing_and_finding(workdir: Path):
    output = (
        "| smb-enum-domains:\n"
        "|   WINDOWS2000\n"
        "|     Groups: n/a\n"
        "|     Users: Administrator, Guest, ron\n"
        "|     Passwords: min length: 8; min age: 5 days\n"
        "|     Account lockout: 5 attempts in 30 minutes\n"
        "|   Builtin\n"
        "|     Groups: Administrators, Guests\n"
        "|     Users: n/a\n"
        "|_    Account lockout disabled"
    )
    domains = parse_smb_domains(output)
    assert [domain["name"] for domain in domains] == ["WINDOWS2000", "Builtin"]
    findings, _ctx = passive_run(
        workdir, ScriptResult("smb-enum-domains", output)
    )
    finding = by_id(findings)["smb-domains-enumerated"]
    assert finding.title == "SMB domains enumerated: WINDOWS2000, Builtin"
    assert finding.severity is Severity.INFO
    assert "Passwords:" in finding.evidence[0].excerpt
    assert "Account lockout" in finding.evidence[0].excerpt
    assert finding.evidence[0].artifact == "raw/127.0.0.1/tcp139/smb-enum-domains-nse.txt"


def test_nse_vulnerability_scripts(workdir: Path):
    ms17 = (
        "| smb-vuln-ms17-010:\n"
        "|   VULNERABLE:\n"
        "|   Remote Code Execution vulnerability in Microsoft SMBv1 servers (ms17-010)\n"
        "|     State: VULNERABLE\n"
        "|     IDs:  CVE:CVE-2017-0143\n"
        "|_    Risk factor: HIGH"
    )
    not_vuln = "State: NOT VULNERABLE\nIDs: CVE:CVE-2017-9999"
    other_vuln = "VULNERABLE: something else\nSee CVE-2020-12345."
    findings, ctx = passive_run(
        workdir,
        ScriptResult("smb-vuln-ms17-010", ms17),
        ScriptResult("smb-vuln-ms08-067", not_vuln),
        ScriptResult("smb-vuln-cve-2020-12345", other_vuln),
    )
    assert ctx.warnings == []
    found = by_id(findings)
    assert set(found) == {"smb-vuln-ms17-010", "smb-vuln-cve-2020-12345"}

    ms17_finding = found["smb-vuln-ms17-010"]
    assert "MS17-010" in ms17_finding.title
    assert ms17_finding.severity is Severity.HIGH
    assert ms17_finding.confidence is Confidence.LIKELY
    assert ms17_finding.category is Category.VULNERABILITY
    assert ms17_finding.cve == ["CVE-2017-0143"]
    assert ms17_finding.evidence[0].source == "nmap-xml:nse:smb-vuln-ms17-010"
    assert "VULNERABLE" in ms17_finding.evidence[0].excerpt
    assert ms17_finding.evidence[0].artifact == "raw/127.0.0.1/tcp139/smb-vuln-ms17-010-nse.txt"
    assert ms17_finding.next_steps

    other = found["smb-vuln-cve-2020-12345"]
    assert other.cve == ["CVE-2020-12345"]
    assert other.confidence is Confidence.LIKELY
    assert other.category is Category.VULNERABILITY


def test_nse_smb1_protocols_finding(workdir: Path):
    output = (
        "| smb-protocols:\n"
        "|   dialects:\n"
        "|     NT LM 0.12 (SMBv1) [dangerous, but default]\n"
        "|     2.02\n"
        "|_    3.02"
    )
    findings, _ctx = passive_run(workdir, ScriptResult("smb-protocols", output))
    finding = by_id(findings)["smb-v1-enabled"]
    assert finding.title == "SMBv1 (NT LM 0.12) is supported"
    assert finding.severity is Severity.MEDIUM
    assert finding.confidence is Confidence.CONFIRMED
    assert finding.category is Category.MISCONFIG
    assert "NT LM 0.12" in finding.evidence[0].excerpt
    assert finding.evidence[0].artifact == "raw/127.0.0.1/tcp139/smb-protocols-nse.txt"

    modern_only, _ = passive_run(
        workdir / "modern", ScriptResult("smb-protocols", "2.02\n2.10\n3.02")
    )
    assert modern_only == []


def test_nse_os_discovery_information(workdir: Path):
    output = (
        "| smb-os-discovery:\n"
        "|   OS: Windows Server (R) 2008 Standard 6001 Service Pack 1\n"
        "|   OS CPE: cpe:/o:microsoft:windows_2008::sp1\n"
        "|   Computer name: Sql2008\n"
        "|   Domain name: lab.test.local\n"
        "|   FQDN: Sql2008.lab.test.local\n"
        "|_  System time: 2011-04-20T13:34:06-05:00"
    )
    findings, _ctx = passive_run(
        workdir, ScriptResult("smb-os-discovery", output)
    )
    finding = by_id(findings)["smb-os-discovery"]
    assert finding.severity is Severity.INFO
    assert finding.confidence is Confidence.CONFIRMED
    assert finding.category is Category.INFO
    assert "Computer name: Sql2008" in finding.evidence[0].excerpt
    assert "FQDN: Sql2008.lab.test.local" in finding.evidence[0].excerpt
    assert finding.evidence[0].artifact == "raw/127.0.0.1/tcp139/smb-os-discovery-nse.txt"


def test_nse_anonymous_share_findings(workdir: Path):
    output = (
        "account_used: anonymous\n"
        "Data\n"
        "  Type: STYPE_DISKTREE\n"
        "  Anonymous access: READ\n"
        "  Current user access: READ\n"
        "Dropbox\n"
        "  Type: STYPE_DISKTREE\n"
        "  Anonymous access: READ/WRITE\n"
        "  Current user access: READ/WRITE\n"
        "Secret\n"
        "  Type: STYPE_DISKTREE\n"
        "  Anonymous access: <none>\n"
        "IPC$\n"
        "  Type: STYPE_IPC_HIDDEN\n"
        "  Anonymous access: READ\n"
    )
    findings, ctx = passive_run(
        workdir, ScriptResult("smb-enum-shares", output)
    )
    found = by_id(findings)
    assert set(found) == {"smb-anon-share:data", "smb-anon-share:dropbox"}
    data = found["smb-anon-share:data"]
    assert data.title == "Anonymous access to SMB share: Data"
    assert data.severity is Severity.MEDIUM
    assert data.confidence is Confidence.CONFIRMED
    assert data.category is Category.EXPOSURE
    assert data.next_steps
    assert data.evidence[0].artifact == "raw/127.0.0.1/tcp139/smb-enum-shares-nse.txt"
    assert "Anonymous access: READ" in data.evidence[0].excerpt
    dropbox = found["smb-anon-share:dropbox"]
    assert dropbox.severity is Severity.HIGH
    assert ctx.warnings == []


def test_active_negotiate_signing_not_required_merges_with_nse(workdir: Path):
    response = build_negotiate_response(dialect=0x0302, security_mode=0x0001)
    nse = ScriptResult("smb2-security-mode", "Message signing enabled but not required")
    with smb_server(response) as (port, received):
        host = Host(
            addresses=[Address("127.0.0.1", "ipv4")],
            services=[Service(port=port, protocol="tcp", name="smb")],
            scripts=[nse],
        )
        result = run_scan(
            Scan(source="synthetic", hosts=[host]),
            workdir,
            timeout=0.5,
            workers=2,
        )
    assert received, "active probe did not send a negotiate request"
    assert result.warnings == []
    matching = [f for f in result.findings if f.id == "smb-signing-not-required"]
    assert len(matching) == 1
    finding = matching[0]
    assert finding.title == "SMB signing is not required"
    assert finding.severity is Severity.MEDIUM
    assert finding.confidence is Confidence.CONFIRMED
    assert {e.source for e in finding.evidence} == {
        "nmap-xml:nse:smb2-security-mode",
        "smb2-negotiate",
    }
    active_evidence = next(e for e in finding.evidence if e.source == "smb2-negotiate")
    assert active_evidence.artifact == f"raw/127.0.0.1/tcp{port}/smb-negotiate.txt"
    text = (workdir / active_evidence.artifact).read_text(encoding="utf-8")
    assert "# dialect: 3.0.2" in text
    assert "signing enabled but not required" in text
    assert len(result.findings) == 1


@pytest.mark.parametrize(
    ("security_mode", "expected_id", "expected_title"),
    [
        (0x0003, "smb-negotiate", "SMB signing is required (SMB 3.0.2)"),
        (0x0000, "smb-signing-disabled", "SMB signing is disabled"),
    ],
)
def test_active_negotiate_other_signing_states(
    workdir: Path, security_mode, expected_id, expected_title
):
    response = build_negotiate_response(dialect=0x0302, security_mode=security_mode)
    with smb_server(response) as (port, _received):
        result = run_scan(
            Scan(
                source="synthetic",
                hosts=[
                    Host(
                        addresses=[Address("127.0.0.1", "ipv4")],
                        services=[Service(port=port, protocol="tcp", name="smb")],
                    )
                ],
            ),
            workdir,
            timeout=0.4,
            workers=2,
        )
    assert result.warnings == []
    finding = by_id(result.findings)[expected_id]
    assert finding.title == expected_title
    assert finding.confidence is Confidence.CONFIRMED
    assert finding.evidence[0].source == "smb2-negotiate"
    assert finding.evidence[0].artifact == f"raw/127.0.0.1/tcp{port}/smb-negotiate.txt"
    if expected_id == "smb-negotiate":
        assert finding.severity is Severity.INFO
        assert finding.category is Category.INFO
    else:
        assert finding.severity is Severity.MEDIUM
        assert finding.category is Category.MISCONFIG


def test_active_negotiate_failure_becomes_warning(workdir: Path):
    import socket

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    host = Host(
        addresses=[Address("127.0.0.1", "ipv4")],
        services=[Service(port=port, protocol="tcp", name="smb")],
    )
    ctx = CheckContext(
        host=host,
        service=host.services[0],
        timeout=0.5,
        run_dir=workdir,
        artifact_dir=workdir / "raw" / "127.0.0.1" / f"tcp{port}",
    )
    findings = SmbPlugin().run(host, host.services[0], ctx)
    assert findings == []
    assert len(ctx.warnings) == 1
    assert ctx.warnings[0].startswith("SMB2 negotiate probe failed:")


def test_host_level_nse_is_processed_once_for_dual_smb_services(workdir: Path):
    import socket

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    scripts = [ScriptResult("smb-os-discovery", "OS: TestOS\nComputer name: TEST")]
    host = Host(
        addresses=[Address("127.0.0.1", "ipv4")],
        services=[
            Service(port=139, protocol="tcp", name="netbios-ssn"),
            Service(port=port, protocol="tcp", name="smb"),
        ],
        scripts=scripts,
    )
    plugin = SmbPlugin()
    primary_ctx = CheckContext(
        host=host,
        service=host.services[0],
        timeout=0.2,
        run_dir=workdir,
        artifact_dir=workdir / "raw" / "127.0.0.1" / "tcp139",
    )
    secondary_ctx = CheckContext(
        host=host,
        service=host.services[1],
        timeout=0.2,
        run_dir=workdir,
        artifact_dir=workdir / "raw" / "127.0.0.1" / f"tcp{port}",
    )
    primary_findings = plugin.run(host, host.services[0], primary_ctx)
    secondary_findings = plugin.run(host, host.services[1], secondary_ctx)
    assert [f.id for f in primary_findings] == ["smb-os-discovery"]
    assert secondary_findings == []
    assert any("SMB2 negotiate probe failed" in w for w in secondary_ctx.warnings)
