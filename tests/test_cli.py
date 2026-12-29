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
    for visible in (
        "SCAN_XML",
        "--timeout",
        "--workers",
        "--deep",
        "--plain",
        "--config",
        "--usernames",
        "--output",
        "--version",
        "ftp-probe",
    ):
        assert visible in result.output
    for hidden in (
        "--auth",
        "--smb-user",
        "--ssh-user",
        "--smtp-users",
        "--snmp-community",
        "--nfs-mount",
        "--nfs-download",
        "--nmap-ftp",
        "--ftp-dir-wordlist",
    ):
        assert hidden not in result.output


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

    shared_users = workdir / "shared-users.txt"
    shared_users.write_text("alice\nbob\n", encoding="utf-8")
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
            usernames=str(shared_users),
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
    assert captured["usernames"] == ("alice", "bob")
    assert (
        Path(captured["usernames_file"]).resolve() == shared_users.resolve()
    )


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


def test_shared_usernames_merge_into_ftp_wordlist(workdir: Path):
    from racon.auth import AuthTier
    from racon.cli import _build_auth_config

    passwords = workdir / "passwords.txt"
    passwords.write_text("one\n", encoding="utf-8")
    shared = _build_auth_config(
        "wordlist",
        None,
        passwords,
        10,
        0.0,
        shared_users=("alice", "bob"),
    )
    assert shared.tier is AuthTier.WORDLIST
    assert shared.users == ("alice", "bob")

    users = workdir / "users.txt"
    users.write_text("bob\ncarol\n", encoding="utf-8")
    merged = _build_auth_config(
        "wordlist",
        users,
        passwords,
        10,
        0.0,
        shared_users=("alice", "bob"),
    )
    assert merged.users == ("bob", "carol", "alice")


def test_missing_shared_username_file_is_rejected(workdir: Path):
    result = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--output",
            str(workdir / "out"),
            "--usernames",
            str(workdir / "missing-users.txt"),
        ],
    )
    assert result.exit_code == 2
    assert "cannot read username list" in result.output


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


def test_config_profile_wires_plugins_and_cli_overrides(
    workdir: Path, monkeypatch
):
    profile = workdir / "profile.toml"
    profile.write_text(
        """\
deep = true
usernames = "shared-users.txt"

[services.ftp]
dir_enum = false

[services.smb]
username = "bob"
password_env = "RACON_TEST_SMB_PASSWORD"
domain = "LAB"

[services.dns]
domain = "lab.test"

[services.ssh]
username = "alice"

[services.smtp]
domain = "mail.lab.test"

[services.snmp]
community = "public"

[services.nfs]
mount = true
download = true

[services.http]
host_header = "vhost.lab.test"
""",
        encoding="utf-8",
    )
    (workdir / "shared-users.txt").write_text(
        "alice\nbob\n", encoding="utf-8"
    )
    monkeypatch.setenv("RACON_TEST_SMB_PASSWORD", "wonderland")
    captured = {}

    def fake_default_plugins(**kwargs):
        captured.update(kwargs)
        return []

    monkeypatch.setattr("racon.cli.default_plugins", fake_default_plugins)
    out = workdir / "out"
    result = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--config",
            str(profile),
            "--output",
            str(out),
            "--dns-domain",
            "Override.Test",
        ],
    )
    assert result.exit_code == 0, result.output
    assert captured["smb_deep"] is True
    assert captured["dns_deep"] is True
    assert captured["ssh_deep"] is True
    assert captured["smtp_deep"] is True
    assert captured["snmp_deep"] is True
    assert captured["rpc_deep"] is True
    assert captured["http_deep"] is True
    assert captured["http_host_header"] == "vhost.lab.test"
    assert captured["usernames"] == ("alice", "bob")
    assert (
        Path(captured["usernames_file"]).resolve()
        == (workdir / "shared-users.txt").resolve()
    )
    assert captured["smb_username"] == "bob"
    assert captured["smb_password"] == "wonderland"
    assert captured["smb_domain"] == "LAB"
    assert captured["dns_domain"] == "override.test"
    assert captured["ssh_user"] == "alice"
    assert captured["smtp_domain"] == "mail.lab.test"
    assert captured["snmp_community"] == "public"
    assert captured["rpc_mount"] is True
    assert captured["rpc_download"] is True
    assert captured["ftp_dir_enum"] is False
    assert (out / "report.md").exists()


def test_invalid_config_profile_exits_with_error(workdir: Path):
    profile = workdir / "bad.toml"
    profile.write_text("[services.nope]\ndomain = 'x'\n", encoding="utf-8")
    result = runner.invoke(
        app,
        [
            str(FIXTURES / "empty_scan.xml"),
            "--config",
            str(profile),
            "--output",
            str(workdir / "out"),
        ],
    )
    assert result.exit_code == 2
    assert "unknown config section" in result.output


def test_interactive_deep_offer_enables_deep_plugins(
    workdir: Path, monkeypatch
):
    from racon.terminal import OptionalInputs

    monkeypatch.setattr("racon.cli._interactive_terminal", lambda: True)
    called = {}

    def fake_offer(scan, console, *, deep):
        called["deep"] = deep
        return True

    monkeypatch.setattr("racon.cli.offer_deep_profile", fake_offer)
    monkeypatch.setattr(
        "racon.cli.collect_optional_inputs",
        lambda scan, console, *, deep, current: current,
    )
    monkeypatch.setattr(
        "racon.cli.collect_active_capabilities",
        lambda scan, request, console: None,
    )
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
        ],
    )
    assert result.exit_code == 0, result.output
    assert called["deep"] is False
    assert captured["smb_deep"] is True
    assert captured["ssh_deep"] is True
    assert captured["rpc_deep"] is True


def write_nfs_scan(workdir: Path) -> Path:
    path = workdir / "nfs_scan.xml"
    path.write_text(
        """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -p 111,2049 127.0.0.1" version="7.95">
  <host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="111"><state state="open"/><service name="rpcbind"/></port>
      <port protocol="tcp" portid="2049"><state state="open"/><service name="nfs"/></port>
    </ports>
  </host>
</nmaprun>
""",
        encoding="utf-8",
    )
    return path


def test_sudo_prompt_skip_disables_root_capabilities(
    workdir: Path, monkeypatch
):
    monkeypatch.setattr("racon.cli._interactive_terminal", lambda: True)
    monkeypatch.setattr("racon.cli._running_as_root", lambda: False)
    monkeypatch.setattr(
        "racon.cli.collect_optional_inputs",
        lambda scan, console, *, deep, current: current,
    )
    monkeypatch.setattr(
        "racon.cli.collect_active_capabilities",
        lambda scan, request, console: None,
    )
    seen_caps = []

    def fake_choose(caps, console):
        seen_caps.extend(cap.key for cap in caps)
        return "skip"

    monkeypatch.setattr("racon.cli.choose_privilege_action", fake_choose)
    captured = {}

    def fake_default_plugins(**kwargs):
        captured.update(kwargs)
        return []

    monkeypatch.setattr("racon.cli.default_plugins", fake_default_plugins)
    result = runner.invoke(
        app,
        [
            str(write_nfs_scan(workdir)),
            "--deep",
            "--nfs-mount",
            "--output",
            str(workdir / "out"),
        ],
    )
    assert result.exit_code == 0, result.output
    assert seen_caps == ["nfs.mount"]
    assert captured["rpc_deep"] is True
    assert captured["rpc_mount"] is False


def test_sudo_prompt_cancel_exits_without_scanning(workdir: Path, monkeypatch):
    monkeypatch.setattr("racon.cli._interactive_terminal", lambda: True)
    monkeypatch.setattr("racon.cli._running_as_root", lambda: False)
    monkeypatch.setattr(
        "racon.cli.collect_optional_inputs",
        lambda scan, console, *, deep, current: current,
    )
    monkeypatch.setattr(
        "racon.cli.collect_active_capabilities",
        lambda scan, request, console: None,
    )
    monkeypatch.setattr(
        "racon.cli.choose_privilege_action", lambda caps, console: "cancel"
    )
    called = []
    monkeypatch.setattr(
        "racon.cli.default_plugins", lambda **kwargs: called.append(kwargs) or []
    )
    result = runner.invoke(
        app,
        [
            str(write_nfs_scan(workdir)),
            "--deep",
            "--nfs-mount",
            "--output",
            str(workdir / "out"),
        ],
    )
    assert result.exit_code == 130
    assert called == []


def test_sudo_prompt_rerun_hands_off_to_sudo(workdir: Path, monkeypatch):
    monkeypatch.setattr("racon.cli._interactive_terminal", lambda: True)
    monkeypatch.setattr("racon.cli._running_as_root", lambda: False)
    monkeypatch.setattr(
        "racon.cli.collect_optional_inputs",
        lambda scan, console, *, deep, current: current,
    )
    monkeypatch.setattr(
        "racon.cli.collect_active_capabilities",
        lambda scan, request, console: None,
    )
    monkeypatch.setattr(
        "racon.cli.choose_privilege_action", lambda caps, console: "rerun"
    )
    handed_off = {}
    monkeypatch.setattr(
        "racon.cli._reexec_with_sudo",
        lambda request: handed_off.setdefault("request", request) and 0,
    )
    called = []
    monkeypatch.setattr(
        "racon.cli.default_plugins", lambda **kwargs: called.append(kwargs) or []
    )
    result = runner.invoke(
        app,
        [
            str(write_nfs_scan(workdir)),
            "--deep",
            "--nfs-mount",
            "--output",
            str(workdir / "out"),
        ],
    )
    assert result.exit_code == 0, result.output
    assert handed_off["request"].nfs.mount is True
    assert called == []


def test_noninteractive_root_capabilities_are_skipped(
    workdir: Path, monkeypatch
):
    monkeypatch.setattr("racon.cli._running_as_root", lambda: False)
    captured = {}

    def fake_default_plugins(**kwargs):
        captured.update(kwargs)
        return []

    monkeypatch.setattr("racon.cli.default_plugins", fake_default_plugins)
    result = runner.invoke(
        app,
        [
            str(write_nfs_scan(workdir)),
            "--deep",
            "--nfs-mount",
            "--nfs-download",
            "--output",
            str(workdir / "out"),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "root privileges required" in result.output
    assert captured["rpc_deep"] is True
    assert captured["rpc_mount"] is False
    assert captured["rpc_download"] is False


def test_reexec_with_sudo_uses_private_snapshot(workdir: Path, monkeypatch):
    import subprocess

    from racon.cli import _reexec_with_sudo
    from racon.options import NfsOptions, ScanRequest

    scan = write_nfs_scan(workdir)
    request = ScanRequest(
        scan_file=scan,
        deep=True,
        output=workdir / "out",
        nfs=NfsOptions(mount=True),
    )
    monkeypatch.setattr(
        "racon.cli.shutil.which",
        lambda name: "/usr/bin/sudo" if name == "sudo" else None,
    )
    captured = {}

    def fake_run(command, **kwargs):
        captured["command"] = command
        captured["env"] = kwargs["env"]
        snapshot = Path(command[command.index("--config") + 1])
        captured["snapshot"] = snapshot.read_text(encoding="utf-8")
        captured["snapshot_path"] = snapshot
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr("racon.cli.subprocess.run", fake_run)
    assert _reexec_with_sudo(request) == 0
    command = captured["command"]
    assert command[0] == "/usr/bin/sudo"
    assert command[1] == "--preserve-env=RACON_NO_PROMPT"
    assert "-m" in command and "racon" in command
    assert str(scan) in command
    assert captured["env"]["RACON_NO_PROMPT"] == "1"
    assert "deep = true" in captured["snapshot"]
    assert "[services.nfs]" in captured["snapshot"]
    assert "mount = true" in captured["snapshot"]
    assert not captured["snapshot_path"].exists()


def test_ftp_probe_command_runs_shared_pipeline(workdir: Path, monkeypatch):
    from racon.cli import ftp_probe_app
    from racon.models import Scan
    from racon.nmap_probe import FtpProbeResult

    calls = {}

    def fake_probe(target, output_dir, *, timeout):
        calls.update(target=target, output_dir=str(output_dir), timeout=timeout)
        return FtpProbeResult(
            scan=Scan(source="fake live probe"),
            xml_path=Path(output_dir) / "nmap-ftp.xml",
            command=("nmap", "-Pn", "-sV", "-p", "21", "-oX", "-", target),
        )

    monkeypatch.setattr("racon.cli.probe_ftp_target", fake_probe)
    out = workdir / "out"
    result = runner.invoke(
        ftp_probe_app,
        [
            "192.0.2.10",
            "--output",
            str(out),
            "--probe-timeout",
            "2",
            "--plain",
        ],
    )
    assert result.exit_code == 0, result.output
    assert calls["target"] == "192.0.2.10"
    assert calls["timeout"] == 2.0
    assert (out / "report.md").exists()


def test_main_dispatches_ftp_probe_command(monkeypatch):
    import racon.cli as cli

    captured = {}

    def fake_probe_app(*, args, prog_name):
        captured.update(args=args, prog_name=prog_name)

    monkeypatch.setattr(cli, "ftp_probe_app", fake_probe_app)
    monkeypatch.setattr(
        cli.sys, "argv", ["racon", "ftp-probe", "192.0.2.10", "--plain"]
    )
    cli.main()
    assert captured["args"] == ["192.0.2.10", "--plain"]
    assert captured["prog_name"] == "racon ftp-probe"


def test_real_interactive_prompts_default_to_skip(workdir: Path, monkeypatch):
    monkeypatch.setattr("racon.cli._interactive_terminal", lambda: True)
    monkeypatch.setattr("racon.cli.default_plugins", lambda **kwargs: [])
    scan = workdir / "udp-scan.xml"
    scan.write_text(
        """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sU -p 53 127.0.0.1" version="7.95">
<host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>
<ports><port protocol="udp" portid="53"><state state="open"/><service name="domain"/></port></ports>
</host></nmaprun>
""",
        encoding="utf-8",
    )
    result = runner.invoke(
        app,
        [str(scan), "--output", str(workdir / "out")],
        input="n\nn\n",
    )
    assert result.exit_code == 0, result.output
    assert "Enable deep checks" in result.output
    assert "Add these values now?" in result.output
    assert "SCAN COMPLETE" in result.output
