import io
from pathlib import Path

from rich.console import Console

from racon.capabilities import capability_by_key
from racon.engine import JobInfo, ProgressEvent
from racon.models import Address, Host, Scan, Service
from racon.options import NfsOptions, ScanRequest
from racon.terminal import (
    OptionalInputs,
    ScanDashboard,
    choose_privilege_action,
    collect_active_capabilities,
    collect_optional_inputs,
    features_in_scan,
    offer_deep_profile,
    print_completion,
)
from test_reports import FIXED_TIME, sample_result


def console_buffer() -> tuple[Console, io.StringIO]:
    buffer = io.StringIO()
    console = Console(
        file=buffer,
        force_terminal=True,
        width=200,
        color_system="truecolor",
        legacy_windows=False,
    )
    return console, buffer


def make_scan(*, with_services: bool = True) -> Scan:
    if not with_services:
        return Scan(hosts=[Host(addresses=[Address("10.0.0.5", "ipv4")])])
    return Scan(
        hosts=[
            Host(
                addresses=[Address("10.0.0.5", "ipv4")],
                services=[
                    Service(port=445, protocol="tcp", name="microsoft-ds"),
                    Service(port=53, protocol="udp", name="domain"),
                    Service(port=22, protocol="tcp", name="ssh"),
                    Service(port=587, protocol="tcp", name="submission"),
                    Service(port=161, protocol="udp", name="snmp"),
                ],
            )
        ]
    )


def test_features_in_scan():
    assert features_in_scan(make_scan()) == {
        "smb",
        "dns",
        "ssh",
        "smtp",
        "snmp",
    }
    assert features_in_scan(make_scan(with_services=False)) == set()


def test_collect_optional_inputs_deep_flow():
    console, _buffer = console_buffer()
    script = iter(
        [
            "alice",
            "wonderland",
            "LAB",
            "lab.test",
            "alice",
            "mail.lab.test",
            "shared-users.txt",
            "public",
        ]
    )
    prompts: list[tuple[str, bool]] = []

    def ask(question: str, *, password: bool = False) -> str:
        prompts.append((question, password))
        return next(script)

    answers = collect_optional_inputs(
        make_scan(),
        console,
        deep=True,
        confirm=lambda _question: True,
        ask=ask,
    )
    assert answers == OptionalInputs(
        smb_user="alice",
        smb_password="wonderland",
        smb_domain="LAB",
        dns_domain="lab.test",
        ssh_user="alice",
        smtp_domain="mail.lab.test",
        usernames="shared-users.txt",
        snmp_community="public",
    )
    assert len(prompts) == 8
    assert [password for _question, password in prompts] == [
        False,
        True,
        False,
        False,
        False,
        False,
        False,
        False,
    ]


def test_collect_optional_inputs_non_deep_skips_credential_prompts():
    console, _buffer = console_buffer()
    prompts: list[str] = []

    def ask(question: str, *, password: bool = False) -> str:
        prompts.append(question)
        return "domain.test" if "DNS" in question else ""

    answers = collect_optional_inputs(
        make_scan(),
        console,
        deep=False,
        confirm=lambda _question: True,
        ask=ask,
    )
    assert [question for question in prompts] == [
        "DNS domain/zone (blank = skip)",
        "SMTP/email domain for EHLO, MX/SPF/DMARC (blank = skip)",
    ]
    assert answers.dns_domain == "domain.test"
    assert answers.smtp_domain is None
    assert answers.smb_user is None
    assert answers.ssh_user is None
    assert answers.snmp_community is None


def test_collect_optional_inputs_skips_when_confirmation_is_no():
    console, _buffer = console_buffer()
    called = []

    def ask(question: str, **kwargs):
        called.append(question)
        return "should-not-be-used"

    current = OptionalInputs(dns_domain="existing.test")
    answers = collect_optional_inputs(
        make_scan(),
        console,
        deep=True,
        current=current,
        confirm=lambda _question: False,
        ask=ask,
    )
    assert answers == current
    assert called == []


def test_scan_dashboard_renders_active_and_finished_checks():
    console, buffer = console_buffer()
    scan = make_scan()
    dashboard = ScanDashboard(
        input_label="scan.xml",
        scan=scan,
        version="0.15.0",
        mode_label="deep · 2 workers · auth anon",
        console=console,
        max_recent=2,
    )
    job_smb = JobInfo("10.0.0.5", 445, "tcp", "microsoft-ds", "smb")
    job_ssh = JobInfo("10.0.0.5", 22, "tcp", "ssh", "ssh")
    dashboard.handle(ProgressEvent("planned", job_smb))
    dashboard.handle(ProgressEvent("planned", job_ssh))
    console.print(dashboard.render())
    text = buffer.getvalue()
    assert "RACON" in text
    assert "0/2 checks" in text
    assert "No checks queued" not in text

    dashboard.handle(ProgressEvent("started", job_smb))
    console.print(dashboard.render())
    assert "ACTIVE" in buffer.getvalue()
    assert "10.0.0.5:445/tcp" in buffer.getvalue()

    dashboard.handle(ProgressEvent("finished", job_smb, findings=2, warnings=0))
    dashboard.handle(ProgressEvent("started", job_ssh))
    console.print(dashboard.render())
    text = buffer.getvalue()
    assert "RECENTLY FINISHED" in text
    assert "2 findings" in text
    assert "1/2 checks" in text

    dashboard.handle(ProgressEvent("finished", job_ssh, findings=0, warnings=1))
    console.print(dashboard.render())
    text = buffer.getvalue()
    assert "2/2 checks" in text
    assert "100%" in text
    assert "1 warning" in text


def test_scan_dashboard_empty_scan_message():
    console, buffer = console_buffer()
    scan = make_scan(with_services=False)
    dashboard = ScanDashboard(
        input_label="empty.xml",
        scan=scan,
        version="0.15.0",
        console=console,
    )
    console.print(dashboard.render())
    assert "No checks queued" in buffer.getvalue()


def test_print_completion_contains_report_links_and_top_findings(workdir: Path):
    console, buffer = console_buffer()
    html_path = workdir / "report.html"
    md_path = workdir / "report.md"
    json_path = workdir / "findings.json"
    print_completion(
        sample_result(),
        input_label="sample.xml",
        json_path=json_path,
        md_path=md_path,
        html_path=html_path,
        elapsed=1.25,
        console=console,
    )
    text = buffer.getvalue()
    assert "SCAN COMPLETE" in text
    assert "TOP FINDINGS" in text
    assert "Anonymous FTP login allowed" in text
    assert "Interactive graph" in text
    assert "report.html" in text
    assert "report.md" in text
    assert "findings.json" in text
    assert "file://" in text
    assert "Ctrl+click" in text


def make_nfs_scan() -> Scan:
    return Scan(
        hosts=[
            Host(
                addresses=[Address("10.0.0.5", "ipv4")],
                services=[
                    Service(port=111, protocol="tcp", name="rpcbind"),
                    Service(port=2049, protocol="tcp", name="nfs"),
                ],
            )
        ]
    )


def test_offer_deep_profile_only_prompts_when_useful():
    console, buffer = console_buffer()
    scan = make_scan()
    called = []
    assert (
        offer_deep_profile(
            scan,
            console,
            deep=False,
            confirm=lambda question: called.append(question) or True,
        )
        is True
    )
    assert len(called) == 1
    assert "Enable deep checks" in called[0]

    assert offer_deep_profile(
        scan, console, deep=True, confirm=lambda _q: False
    ) is True
    assert offer_deep_profile(
        make_scan(with_services=False),
        console,
        deep=False,
        confirm=lambda _q: True,
    ) is False
    assert "Deep checks available for SMB" in buffer.getvalue()


def test_collect_active_capabilities_offers_nfs_mount_then_download():
    console, _buffer = console_buffer()
    request = ScanRequest(deep=True)
    prompts = []
    collect_active_capabilities(
        make_nfs_scan(),
        request,
        console,
        confirm=lambda question: prompts.append(question) or True,
    )
    assert request.nfs.mount is True
    assert request.nfs.download is True
    assert len(prompts) == 2
    assert "Browse NFS" in prompts[0]
    assert "Download readable NFS files" in prompts[1]

    skipped = ScanRequest(deep=True)
    prompts = []
    collect_active_capabilities(
        make_nfs_scan(),
        skipped,
        console,
        confirm=lambda question: prompts.append(question) or False,
    )
    assert skipped.nfs == NfsOptions()
    assert len(prompts) == 1

    mounted = ScanRequest(deep=True, nfs=NfsOptions(mount=True))
    prompts = []
    collect_active_capabilities(
        make_nfs_scan(),
        mounted,
        console,
        confirm=lambda question: prompts.append(question) or False,
    )
    assert len(prompts) == 1
    assert "Download readable NFS files" in prompts[0]


def test_choose_privilege_action_choices():
    console, buffer = console_buffer()
    caps = [capability_by_key("nfs.mount")]
    for choice, expected in (
        ("r", "rerun"),
        ("s", "skip"),
        ("c", "cancel"),
    ):
        assert (
            choose_privilege_action(
                caps, console, ask=lambda _q, answer=choice: answer
            )
            == expected
        )
    assert "Root privileges needed" in buffer.getvalue()
    assert "NFS read-only export browsing" in buffer.getvalue()


def test_collect_optional_inputs_offers_http_host_header():
    console, buffer = console_buffer()
    scan = Scan(
        hosts=[
            Host(
                addresses=[Address("10.0.0.5", "ipv4")],
                services=[Service(port=8080, protocol="tcp", name="http")],
            )
        ]
    )
    answers = collect_optional_inputs(
        scan,
        console,
        deep=False,
        confirm=lambda _q: True,
        ask=lambda question: (
            "vhost.lab.test" if "HTTP Host" in question else ""
        ),
    )
    assert answers.http_host_header == "vhost.lab.test"
    assert "HTTP Host header" in buffer.getvalue()
