import json
import socket
import threading
from pathlib import Path

from typer.testing import CliRunner

from racon import __version__
from racon.cli import app

FIXTURES = Path(__file__).parent / "fixtures"
runner = CliRunner()


def test_version_flag():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0, result.output
    assert f"racon {__version__}" in result.output


def test_help_flag():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0, result.output
    assert "SCAN_XML" in result.output
    assert "--timeout" in result.output
    assert "--workers" in result.output
    assert "--auth" in result.output
    assert "--max-attempts" in result.output
    assert "--attempt-delay" in result.output
    assert "--users" in result.output
    assert "--passwords" in result.output
    assert "--nmap-ftp" in result.output
    assert "--nmap-timeout" in result.output
    assert "--ftp-dir-wordlist" in result.output
    assert "--no-ftp-dir-enum" in result.output
    assert "--deep" in result.output
    assert "--dns-domain" in result.output
    assert "--smb-user" in result.output
    assert "--smb-password" in result.output
    assert "--smb-domain" in result.output
    assert "--ssh-user" in result.output
    assert "--smtp-domain" in result.output
    assert "--smtp-users" in result.output
    assert "--snmp-community" in result.output
    assert "--snmp-communities" in result.output
    assert "--plain" in result.output
    assert "--nfs-mount" in result.output
    assert "--nfs-download" in result.output


def test_loopback_scan_writes_outputs(workdir: Path):
    """End-to-end CLI run against a loopback banner sender only."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(8)
    server.settimeout(0.2)
    port = server.getsockname()[1]
    banner = b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2\r\n"
    stop = threading.Event()

    def serve() -> None:
        while not stop.is_set():
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                try:
                    conn.sendall(banner)
                    conn.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    scan_file = workdir / "local_scan.xml"
    scan_file.write_text(
        f"""<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sV -oX local_scan.xml 127.0.0.1" version="7.95">
  <host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>
    <hostnames><hostname name="localhost" type="PTR"/></hostnames>
    <ports><port protocol="tcp" portid="{port}"><state state="open"/>
      <service name="ssh" product="OpenSSH" version="9.2p1"/></port></ports>
  </host>
</nmaprun>
""",
        encoding="utf-8",
    )
    out = workdir / "out"
    try:
        result = runner.invoke(
            app,
            [
                str(scan_file),
                "--output",
                str(out),
                "--timeout",
                "1.5",
                "--workers",
                "2",
            ],
        )
    finally:
        stop.set()
        server.close()
        thread.join(timeout=2)

    assert result.exit_code == 0, result.output
    assert "Racon" in result.output
    assert "127.0.0.1 [up]" in result.output
    assert "1 open service(s)" in result.output
    assert "Auth tier: anon" in result.output
    assert (out / "report.md").exists()
    assert (out / "report.html").exists()
    assert (out / "findings.json").exists()
    assert (out / "raw" / "127.0.0.1" / f"tcp{port}" / "banner.txt").exists()
    data = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert data["summary"]["hosts"] == 1
    assert data["summary"]["open_services"] == 1
    assert data["summary"]["findings"] == 2
    titles = {finding["title"] for finding in data["findings"]}
    assert titles == {"Service banner disclosed", "SSH server: OpenSSH_9.2p1"}
    service_banner = next(
        finding
        for finding in data["findings"]
        if finding["title"] == "Service banner disclosed"
    )
    assert service_banner["evidence"][0]["excerpt"].startswith("SSH-2.0-OpenSSH")


def test_invalid_scan_exits_with_error(workdir: Path):
    result = runner.invoke(
        app,
        [str(FIXTURES / "not_nmap.xml"), "--output", str(workdir / "out")],
    )
    assert result.exit_code == 1
    assert "Error:" in result.output
    assert "expected <nmaprun>" in result.output
    assert not (workdir / "out").exists()


def test_bad_timeout_is_rejected(workdir: Path):
    result = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--output",
            str(workdir / "out"),
            "--timeout",
            "0",
        ],
    )
    assert result.exit_code == 2
    assert "--timeout" in result.output


def test_bad_workers_is_rejected(workdir: Path):
    result = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--output",
            str(workdir / "out"),
            "--workers",
            "0",
        ],
    )
    assert result.exit_code == 2
    assert "--workers" in result.output


def test_empty_scan_succeeds(workdir: Path):
    out = workdir / "out"
    result = runner.invoke(
        app, [str(FIXTURES / "empty_scan.xml"), "--output", str(out)]
    )
    assert result.exit_code == 0, result.output
    assert "0 host(s)" in result.output
    assert (out / "report.md").exists()
    assert (out / "report.html").exists()


def test_interactive_terminal_dashboard_path(workdir: Path, monkeypatch):
    monkeypatch.setattr("racon.cli._interactive_terminal", lambda: True)
    out = workdir / "out"
    result = runner.invoke(
        app, [str(FIXTURES / "empty_scan.xml"), "--output", str(out)]
    )
    assert result.exit_code == 0, result.output
    assert "SCAN COMPLETE" in result.output
    assert "Interactive graph" in result.output
    assert "report.html" in result.output
    assert (out / "report.html").exists()


def test_plain_disables_interactive_dashboard(workdir: Path, monkeypatch):
    monkeypatch.setattr("racon.cli._interactive_terminal", lambda: True)
    out = workdir / "out"
    result = runner.invoke(
        app,
        [str(FIXTURES / "empty_scan.xml"), "--output", str(out), "--plain"],
    )
    assert result.exit_code == 0, result.output
    assert "SCAN COMPLETE" not in result.output
    assert "Summary" in result.output


def test_interactive_answers_are_wired_into_plugins(workdir: Path, monkeypatch):
    from racon.terminal import OptionalInputs

    captured = {}
    monkeypatch.setattr("racon.cli._interactive_terminal", lambda: True)
    monkeypatch.setattr(
        "racon.cli.collect_optional_inputs",
        lambda scan, console, *, deep, current: OptionalInputs(
            smb_user="bob",
            smb_password="secret",
            smb_domain="LAB",
            dns_domain="Lab.Test.",
            ssh_user="alice",
            smtp_domain="Mail.Lab.Test.",
            snmp_community="public",
        ),
    )

    def fake_default_plugins(**kwargs):
        captured.update(kwargs)
        return []

    monkeypatch.setattr("racon.cli.default_plugins", fake_default_plugins)
    result = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--deep",
            "--output",
            str(workdir / "out"),
        ],
    )
    assert result.exit_code == 0, result.output
    assert captured["smb_username"] == "bob"
    assert captured["smb_password"] == "secret"
    assert captured["smb_domain"] == "LAB"
    assert captured["dns_domain"] == "lab.test"
    assert captured["ssh_user"] == "alice"
    assert captured["smtp_domain"] == "mail.lab.test"
    assert captured["snmp_community"] == "public"


def test_invalid_auth_tier_is_rejected(workdir: Path):
    result = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--output",
            str(workdir / "out"),
            "--auth",
            "bogus",
        ],
    )
    assert result.exit_code == 2
    assert "invalid --auth" in result.output
    assert "wordlist" in result.output


def test_wordlist_auth_requires_both_files(workdir: Path):
    result = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--output",
            str(workdir / "out"),
            "--auth",
            "wordlist",
        ],
    )
    assert result.exit_code == 2
    assert "requires both --users and --passwords" in result.output


def test_wordlist_auth_loads_files(workdir: Path):
    users = workdir / "users.txt"
    passwords = workdir / "passwords.txt"
    users.write_text("# users\nalice\nbob\n", encoding="utf-8")
    passwords.write_text("# passwords\nwonderland\n", encoding="utf-8")
    out = workdir / "out"
    result = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--output",
            str(out),
            "--auth",
            "wordlist",
            "--users",
            str(users),
            "--passwords",
            str(passwords),
            "--max-attempts",
            "3",
            "--attempt-delay",
            "0",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "Auth tier: wordlist" in result.output
    assert "max 3 attempt(s) per service" in result.output
    assert (out / "report.md").exists()


def test_users_file_without_wordlist_tier_is_rejected(workdir: Path):
    users = workdir / "users.txt"
    users.write_text("alice\n", encoding="utf-8")
    result = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--output",
            str(workdir / "out"),
            "--users",
            str(users),
        ],
    )
    assert result.exit_code == 2
    assert "only used with --auth wordlist" in result.output


def test_invalid_attempt_limits_are_rejected(workdir: Path):
    bad_attempts = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--output",
            str(workdir / "out"),
            "--max-attempts",
            "0",
        ],
    )
    assert bad_attempts.exit_code == 2
    assert "--max-attempts" in bad_attempts.output

    bad_delay = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--output",
            str(workdir / "out"),
            "--attempt-delay",
            "-1",
        ],
    )
    assert bad_delay.exit_code == 2
    assert "--attempt-delay" in bad_delay.output


def test_scan_and_nmap_ftp_are_mutually_exclusive(workdir: Path):
    result = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--nmap-ftp",
            "192.0.2.10",
            "--output",
            str(workdir / "out"),
        ],
    )
    assert result.exit_code == 2
    assert "not both" in result.output


def test_no_input_is_rejected(workdir: Path):
    result = runner.invoke(app, ["--output", str(workdir / "out")])
    assert result.exit_code == 2
    assert "provide SCAN_XML or --nmap-ftp TARGET" in result.output


def test_invalid_nmap_ftp_target_is_rejected(workdir: Path):
    result = runner.invoke(
        app,
        ["--nmap-ftp", "not a host", "--output", str(workdir / "out")],
    )
    assert result.exit_code == 2
    assert "invalid target" in result.output


def test_nmap_ftp_missing_nmap_gives_clear_error(workdir: Path, monkeypatch):
    monkeypatch.setattr("racon.nmap_probe.shutil.which", lambda name: None)
    out = workdir / "out"
    result = runner.invoke(app, ["--nmap-ftp", "192.0.2.10", "--output", str(out)])
    assert result.exit_code == 1
    assert "nmap was not found on PATH" in result.output
    assert not (out / "report.md").exists()


def test_bad_nmap_timeout_is_rejected(workdir: Path):
    result = runner.invoke(
        app,
        [
            "--nmap-ftp",
            "192.0.2.10",
            "--nmap-timeout",
            "0",
            "--output",
            str(workdir / "out"),
        ],
    )
    assert result.exit_code == 2
    assert "--nmap-timeout" in result.output


def test_live_nmap_ftp_probe_mode(workdir: Path, monkeypatch):
    from racon.models import Address, Host, Scan, Service
    from racon.nmap_probe import FtpProbeResult

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    calls = {}

    def fake_probe(target, output_dir, *, timeout):
        calls.update(target=target, output_dir=str(output_dir), timeout=timeout)
        scan = Scan(
            source="fake live probe",
            hosts=[
                Host(
                    addresses=[Address("127.0.0.1", "ipv4")],
                    services=[Service(port=port, protocol="tcp", name="ftp")],
                )
            ],
        )
        return FtpProbeResult(
            scan=scan,
            xml_path=Path(output_dir) / "nmap-ftp.xml",
            command=("nmap", "-Pn", "-sV", "-p", "21", "-oX", "-", target),
        )

    monkeypatch.setattr("racon.cli.probe_ftp_target", fake_probe)
    out = workdir / "out"
    result = runner.invoke(
        app,
        [
            "--nmap-ftp",
            "192.0.2.10",
            "--nmap-timeout",
            "33",
            "--output",
            str(out),
            "--auth",
            "none",
            "--no-ftp-dir-enum",
            "--timeout",
            "0.2",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "live nmap FTP probe" in result.output
    assert calls == {"target": "192.0.2.10", "output_dir": str(out), "timeout": 33}
    assert (out / "report.md").exists()
    data = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert data["summary"]["hosts"] == 1
    assert data["summary"]["open_services"] == 1


def test_ftp_dir_option_validation_and_loading(workdir: Path):
    wordlist = workdir / "dirs.txt"
    wordlist.write_text("# dirs\npub\nbackup\n", encoding="utf-8")

    conflict = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--output",
            str(workdir / "out"),
            "--ftp-dir-wordlist",
            str(wordlist),
            "--no-ftp-dir-enum",
        ],
    )
    assert conflict.exit_code == 2
    assert "cannot be combined" in conflict.output

    missing = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--output",
            str(workdir / "out"),
            "--ftp-dir-wordlist",
            str(workdir / "does-not-exist.txt"),
        ],
    )
    assert missing.exit_code == 2
    assert "cannot load FTP directory wordlist" in missing.output

    empty = workdir / "empty-dirs.txt"
    empty.write_text("# no entries\n", encoding="utf-8")
    empty_result = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--output",
            str(workdir / "out"),
            "--ftp-dir-wordlist",
            str(empty),
        ],
    )
    assert empty_result.exit_code == 2
    assert "empty" in empty_result.output

    good = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--output",
            str(workdir / "good"),
            "--ftp-dir-wordlist",
            str(wordlist),
        ],
    )
    assert good.exit_code == 0, good.output
    assert (workdir / "good" / "report.md").exists()


def test_deep_defaults_ftp_auth_to_defaults(workdir: Path):
    out = workdir / "out"
    result = runner.invoke(
        app, [str(FIXTURES / "empty_scan.xml"), "--output", str(out), "--deep"]
    )
    assert result.exit_code == 0, result.output
    assert "Auth tier: defaults" in result.output
    assert (out / "report.md").exists()


def test_explicit_auth_overrides_deep_default(workdir: Path):
    out = workdir / "out"
    result = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--output",
            str(out),
            "--deep",
            "--auth",
            "anon",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "Auth tier: anon" in result.output


def test_without_deep_default_auth_stays_anon(workdir: Path):
    result = runner.invoke(
        app, [str(FIXTURES / "empty_scan.xml"), "--output", str(workdir / "out")]
    )
    assert result.exit_code == 0, result.output
    assert "Auth tier: anon" in result.output


def test_smb_credentials_require_deep(workdir: Path):
    result = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--output",
            str(workdir / "out"),
            "--smb-user",
            "alice",
            "--smb-password",
            "wonderland",
        ],
    )
    assert result.exit_code == 2
    assert "only used with --deep" in result.output


def test_smb_password_or_domain_require_user(workdir: Path):
    for option in ("--smb-password", "--smb-domain"):
        result = runner.invoke(
            app,
            [
                str(FIXTURES / "empty_scan.xml"),
                "--output",
                str(workdir / "out"),
                "--deep",
                option,
                "x",
            ],
        )
        assert result.exit_code == 2
        assert "require --smb-user" in result.output


def test_deep_accepts_smb_credentials(workdir: Path):
    out = workdir / "out"
    result = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--output",
            str(out),
            "--deep",
            "--smb-user",
            "alice",
            "--smb-password",
            "wonderland",
            "--smb-domain",
            "LAB",
        ],
    )
    assert result.exit_code == 0, result.output
    assert (out / "report.md").exists()


def test_ssh_user_requires_deep(workdir: Path):
    result = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--output",
            str(workdir / "out"),
            "--ssh-user",
            "alice",
        ],
    )
    assert result.exit_code == 2
    assert "only used with --deep" in result.output


def test_deep_accepts_ssh_user(workdir: Path):
    out = workdir / "out"
    result = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--output",
            str(out),
            "--deep",
            "--ssh-user",
            "alice",
        ],
    )
    assert result.exit_code == 0, result.output
    assert (out / "report.md").exists()


def test_smtp_users_require_deep(workdir: Path):
    users = workdir / "smtp-users.txt"
    users.write_text("root\nadmin\n", encoding="utf-8")
    result = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--output",
            str(workdir / "out"),
            "--smtp-users",
            str(users),
        ],
    )
    assert result.exit_code == 2
    assert "only used with --deep" in result.output


def test_smtp_users_missing_file(workdir: Path):
    result = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--output",
            str(workdir / "out"),
            "--deep",
            "--smtp-users",
            str(workdir / "missing-users.txt"),
        ],
    )
    assert result.exit_code == 2
    assert "cannot read SMTP username list" in result.output


def test_deep_accepts_smtp_options(workdir: Path):
    users = workdir / "smtp-users.txt"
    users.write_text("root\nadmin\n", encoding="utf-8")
    out = workdir / "out"
    result = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--output",
            str(out),
            "--deep",
            "--smtp-domain",
            "lab.test",
            "--smtp-users",
            str(users),
        ],
    )
    assert result.exit_code == 0, result.output
    assert (out / "report.md").exists()


def test_snmp_options_require_deep(workdir: Path):
    communities = workdir / "communities.txt"
    communities.write_text("public\nprivate\n", encoding="utf-8")
    for args in (
        ["--snmp-community", "public"],
        ["--snmp-communities", str(communities)],
    ):
        result = runner.invoke(
            app,
            [
                str(FIXTURES / "empty_scan.xml"),
                "--output",
                str(workdir / "out"),
                *args,
            ],
        )
        assert result.exit_code == 2
        assert "only used with --deep" in result.output


def test_snmp_community_options_conflict(workdir: Path):
    communities = workdir / "communities.txt"
    communities.write_text("public\n", encoding="utf-8")
    result = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--output",
            str(workdir / "out"),
            "--deep",
            "--snmp-community",
            "public",
            "--snmp-communities",
            str(communities),
        ],
    )
    assert result.exit_code == 2
    assert "cannot be combined" in result.output


def test_snmp_communities_missing_file(workdir: Path):
    result = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--output",
            str(workdir / "out"),
            "--deep",
            "--snmp-communities",
            str(workdir / "missing-communities.txt"),
        ],
    )
    assert result.exit_code == 2
    assert "cannot read SNMP community list" in result.output


def test_deep_accepts_snmp_options(workdir: Path):
    communities = workdir / "communities.txt"
    communities.write_text("public\nprivate\n", encoding="utf-8")
    out = workdir / "out"
    result = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--output",
            str(out),
            "--deep",
            "--snmp-communities",
            str(communities),
        ],
    )
    assert result.exit_code == 0, result.output
    assert (out / "report.md").exists()


def test_nfs_mount_requires_deep(workdir: Path):
    result = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--output",
            str(workdir / "out"),
            "--nfs-mount",
        ],
    )
    assert result.exit_code == 2
    assert "--nfs-mount is only used with --deep" in result.output


def test_nfs_download_requires_nfs_mount(workdir: Path):
    result = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--output",
            str(workdir / "out"),
            "--deep",
            "--nfs-download",
        ],
    )
    assert result.exit_code == 2
    assert "--nfs-download requires --nfs-mount" in result.output


def test_deep_nfs_flags_reach_plugins(workdir: Path, monkeypatch):
    captured = {}

    def fake_default_plugins(**kwargs):
        captured.update(kwargs)
        return []

    monkeypatch.setattr("racon.cli.default_plugins", fake_default_plugins)
    result = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--output",
            str(workdir / "out"),
            "--deep",
            "--nfs-mount",
            "--nfs-download",
        ],
    )
    assert result.exit_code == 0, result.output
    assert captured["rpc_mount"] is True
    assert captured["rpc_download"] is True
