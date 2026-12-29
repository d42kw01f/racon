from pathlib import Path

import pytest

from racon.options import (
    ConfigError,
    FtpOptions,
    HttpOptions,
    NfsOptions,
    ScanRequest,
    SmbOptions,
    SshOptions,
    SmtpOptions,
    SnmpOptions,
    apply_config,
    dump_config,
)


def test_config_applies_all_fields_and_relative_paths(workdir: Path, monkeypatch):
    cfgdir = workdir / "cfg"
    cfgdir.mkdir()
    config = cfgdir / "profile.toml"
    config.write_text(
        """\
deep = true
output = "out"
timeout = 3.5
workers = 7
usernames = "shared-users.txt"

[services.ftp]
auth = "wordlist"
users = "users.txt"
passwords = "passwords.txt"
max_attempts = 6
attempt_delay = 0.1
dir_wordlist = "dirs.txt"
dir_enum = false

[services.smb]
username = "alice"
password_env = "RACON_TEST_SMB_PASSWORD"
domain = "LAB"

[services.dns]
domain = "lab.test"

[services.ssh]
username = "alice"

[services.smtp]
domain = "mail.lab.test"
users = "smtp-users.txt"

[services.snmp]
community = "public"
communities = "communities.txt"

[services.nfs]
mount = true
download = true

[services.http]
host_header = "vhost.lab.test"
""",
        encoding="utf-8",
    )
    monkeypatch.setenv("RACON_TEST_SMB_PASSWORD", "wonderland")
    request = ScanRequest()
    apply_config(request, config)

    assert request.deep is True
    assert request.output == cfgdir / "out"
    assert request.timeout == 3.5
    assert request.workers == 7
    assert request.usernames == cfgdir / "shared-users.txt"
    assert request.ftp == FtpOptions(
        auth="wordlist",
        users=cfgdir / "users.txt",
        passwords=cfgdir / "passwords.txt",
        max_attempts=6,
        attempt_delay=0.1,
        dir_wordlist=cfgdir / "dirs.txt",
        dir_enum=False,
    )
    assert request.smb == SmbOptions(
        username="alice", password="wonderland", domain="LAB"
    )
    assert request.dns.domain == "lab.test"
    assert request.ssh.username == "alice"
    assert request.smtp == SmtpOptions(
        domain="mail.lab.test", users=cfgdir / "smtp-users.txt"
    )
    assert request.snmp == SnmpOptions(
        community="public", communities=cfgdir / "communities.txt"
    )
    assert request.nfs == NfsOptions(mount=True, download=True)
    assert request.http.host_header == "vhost.lab.test"


def test_config_password_env_missing(workdir: Path, monkeypatch):
    monkeypatch.delenv("RACON_TEST_MISSING", raising=False)
    config = workdir / "profile.toml"
    config.write_text(
        '[services.smb]\npassword_env = "RACON_TEST_MISSING"\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="RACON_TEST_MISSING"):
        apply_config(ScanRequest(), config)


def test_config_rejects_unknown_or_mistyped_values(workdir: Path):
    cases = {
        "nope = true\n": "unknown config key",
        "[services.wat]\ndomain = 'x'\n": "unknown config section",
        "[services.dns]\nwrong = 'x'\n": "unknown field",
        "deep = 'yes'\n": "must be true or false",
        "[services.smb]\npassword = 'x'\npassword_env = 'X'\n": "cannot be combined",
    }
    for index, (content, expected) in enumerate(cases.items()):
        config = workdir / f"bad-{index}.toml"
        config.write_text(content, encoding="utf-8")
        with pytest.raises(ConfigError, match=expected):
            apply_config(ScanRequest(), config)
    malformed = workdir / "malformed.toml"
    malformed.write_text("deep = [\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="invalid TOML"):
        apply_config(ScanRequest(), malformed)


def test_dump_config_round_trip(workdir: Path):
    request = ScanRequest(
        deep=True,
        output=workdir / "out",
        timeout=2.5,
        workers=2,
        usernames=workdir / "shared-users.txt",
        ftp=FtpOptions(
            auth="wordlist",
            users=workdir / "users.txt",
            passwords=workdir / "passwords.txt",
            max_attempts=4,
            attempt_delay=0.2,
            dir_wordlist=workdir / "dirs.txt",
            dir_enum=False,
        ),
        smb=SmbOptions(username="bob", password="secret", domain="LAB"),
        ssh=SshOptions(username="alice"),
        nfs=NfsOptions(mount=True, download=True),
        http=HttpOptions(host_header="vhost.lab.test"),
    )
    request.dns.domain = "lab.test"
    request.smtp = SmtpOptions(domain="mail.lab.test", users=workdir / "smtp.txt")
    request.snmp = SnmpOptions(community="public", communities=workdir / "c.txt")
    snapshot = workdir / "snapshot.toml"
    snapshot.write_text(dump_config(request), encoding="utf-8")
    loaded = ScanRequest()
    apply_config(loaded, snapshot)
    assert loaded == request
