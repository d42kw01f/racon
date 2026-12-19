from __future__ import annotations

import logging
import socket
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from racon.auth import DEFAULT_MAX_ATTEMPTS, AuthConfig, AuthTier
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
from racon.plugins.ftp import (
    ANONYMOUS_CANDIDATES,
    COMMON_FTP_DIRECTORIES,
    DEFAULT_CANDIDATES,
    FtpPlugin,
    is_vsftpd_234,
    parse_ftp_anon,
)


@contextmanager
def ftp_server(
    workdir: Path,
    *,
    anonymous: bool = False,
    users: dict[str, str] | None = None,
    banner: str = "racon test FTP",
    files: dict[str, bytes] | None = None,
) -> Iterator[int]:
    """Run a real pyftpdlib FTP server on an ephemeral loopback port."""
    from pyftpdlib.authorizers import DummyAuthorizer
    from pyftpdlib.handlers import FTPHandler
    from pyftpdlib.servers import FTPServer

    home = workdir / "ftp-home"
    home.mkdir(parents=True, exist_ok=True)
    for name, data in (
        files or {"notes.txt": b"hello from the test FTP root\n"}
    ).items():
        path = home / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    ftp_authorizer = DummyAuthorizer()
    if anonymous:
        ftp_authorizer.add_anonymous(str(home), perm="elr")
    for username, password in (users or {}).items():
        ftp_authorizer.add_user(username, password, str(home), perm="elr")

    handler = type(
        "RaconTestFTPHandler",
        (FTPHandler,),
        {
            "authorizer": ftp_authorizer,
            "auth_failed_timeout": 0.0,
            "banner": banner,
        },
    )

    logger = logging.getLogger("pyftpdlib")
    previous_disabled = logger.disabled
    logger.disabled = True
    server = FTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"timeout": 0.05, "blocking": True, "handle_exit": False},
        daemon=True,
    )
    thread.start()
    try:
        yield server.socket.getsockname()[1]
    finally:
        server.close_all()
        thread.join(timeout=3)
        logger.disabled = previous_disabled


def closed_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def make_scan(
    port: int,
    *,
    product: str | None = None,
    version: str | None = None,
    scripts: list[ScriptResult] | None = None,
) -> Scan:
    return Scan(
        source="synthetic",
        hosts=[
            Host(
                addresses=[Address("127.0.0.1", "ipv4")],
                hostnames=["ftp.test"],
                services=[
                    Service(
                        port=port,
                        protocol="tcp",
                        name="ftp",
                        product=product,
                        version=version,
                        scripts=list(scripts or []),
                    )
                ],
            )
        ],
    )


def by_id(result) -> dict:
    return {finding.id: finding for finding in result.findings}


def raw_path(port: int, name: str) -> str:
    return f"raw/127.0.0.1/tcp{port}/{name}"


def test_ftp_plugin_is_registered():
    assert {"ftp", "smb"} <= {plugin.name for plugin in default_plugins()}


def test_parse_ftp_anon_success_and_failure_forms():
    allowed = (
        "Anonymous FTP login allowed (FTP code 230)\n"
        "|_ drwxr-xr-x 2 0 0 4096 Dec 18 09:00 pub"
    )
    assert (
        parse_ftp_anon(allowed) == "Anonymous FTP login allowed (FTP code 230)"
    )
    assert (
        parse_ftp_anon("|_ Anonymous FTP login allowed (FTP code 230)")
        == "Anonymous FTP login allowed (FTP code 230)"
    )
    assert parse_ftp_anon("Anonymous FTP login NOT allowed") is None
    assert parse_ftp_anon("") is None


def test_vsftpd_234_version_matching_is_strict():
    assert is_vsftpd_234("vsftpd 2.3.4")
    assert is_vsftpd_234("220 (vsFTPd 2.3.4)")
    assert not is_vsftpd_234("vsftpd 3.0.3")
    assert not is_vsftpd_234("ProFTPD 1.3.5")
    assert not is_vsftpd_234("2.3.4")  # no product name
    assert not is_vsftpd_234("vsftpd 2.3.40")
    assert not is_vsftpd_234("vsftpd 12.3.4")


def test_curated_credentials_cover_common_names_and_fit_default_cap():
    usernames = {credential.username for credential in ANONYMOUS_CANDIDATES}
    usernames |= {credential.username for credential in DEFAULT_CANDIDATES}
    assert {"admin", "administrator", "root", "ftpuser", "test"} <= usernames
    pairs = [
        (credential.username, credential.password)
        for credential in DEFAULT_CANDIDATES
    ]
    assert ("ftpuser", "ftp") in pairs
    assert ("administrator", "password") in pairs
    assert len(pairs) == len(set(pairs))
    assert (
        len(ANONYMOUS_CANDIDATES) + len(DEFAULT_CANDIDATES)
        <= DEFAULT_MAX_ATTEMPTS
    )


def test_nse_ftp_anon_is_reused_without_active_attempts(workdir: Path):
    port = closed_port()
    script_output = (
        "Anonymous FTP login allowed (FTP code 230)\n"
        "| drwxr-xr-x 2 0 0 4096 Dec 18 09:00 pub"
    )
    scan = make_scan(
        port,
        product="vsftpd",
        version="2.3.4",
        scripts=[ScriptResult("ftp-anon", script_output)],
    )
    result = run_scan(
        scan,
        workdir,
        timeout=0.3,
        workers=2,
        auth=AuthConfig(tier=AuthTier.NONE),
    )
    findings = by_id(result)

    login = findings["ftp-login:anonymous"]
    assert login.title == "Anonymous FTP login allowed"
    assert login.category is Category.AUTH
    assert login.severity is Severity.HIGH
    assert login.confidence is Confidence.CONFIRMED
    assert login.evidence[0].source == "nmap-xml:nse:ftp-anon"
    assert login.evidence[0].artifact == raw_path(port, "ftp-anon-nse.txt")
    assert "Anonymous FTP login allowed" in login.evidence[0].excerpt
    assert login.next_steps
    saved = (workdir / login.evidence[0].artifact).read_text(encoding="utf-8")
    assert "Anonymous FTP login allowed (FTP code 230)" in saved
    assert "pub" in saved

    hint = findings["ftp-version-hint:vsftpd-2.3.4"]
    assert hint.category is Category.VERSION
    assert hint.severity is Severity.HIGH
    assert hint.confidence is Confidence.VERSION_MATCH
    assert hint.cve == ["CVE-2011-2523"]
    assert hint.evidence[0].source == "nmap-service"
    assert "vsftpd 2.3.4" in hint.evidence[0].excerpt.lower()

    # --auth none means the plugin must not create an auth-attempt log or connect.
    assert not (workdir / raw_path(port, "ftp-auth.txt")).exists()
    assert all(warning.check == "generic-banner" for warning in result.warnings)


def test_anonymous_login_listing_and_banner_hint(workdir: Path):
    with ftp_server(
        workdir,
        anonymous=True,
        banner="(vsFTPd 2.3.4)",
        files={"notes.txt": b"hello from the test FTP root\n"},
    ) as port:
        result = run_scan(
            make_scan(port),
            workdir,
            timeout=2.0,
            workers=2,
            auth=AuthConfig(tier=AuthTier.ANON, delay=0.0),
        )

    findings = by_id(result)
    assert result.warnings == []

    login = findings["ftp-login:anonymous"]
    assert login.title == "Anonymous FTP login allowed"
    assert login.severity is Severity.HIGH
    assert login.confidence is Confidence.CONFIRMED
    assert login.evidence[0].source == "ftp-login"
    assert "user=anonymous" in login.evidence[0].excerpt
    assert "230 Login successful" in login.evidence[0].excerpt
    assert login.evidence[0].artifact == raw_path(port, "ftp-auth.txt")

    auth_log = (workdir / raw_path(port, "ftp-auth.txt")).read_text(encoding="utf-8")
    assert "# auth tier: anon" in auth_log
    assert "# attempts made: 1" in auth_log
    assert "# success: yes" in auth_log
    assert "# stop reason: success" in auth_log
    assert "user=anonymous" in auth_log
    assert "password=anonymous@example.com" in auth_log
    assert "result=success" in auth_log
    assert "user=guest" not in auth_log  # stopped on first success

    listing = findings["ftp-root-listing"]
    assert listing.title == "FTP root directory listing captured"
    assert listing.severity is Severity.INFO
    assert listing.confidence is Confidence.CONFIRMED
    assert listing.evidence[0].artifact == raw_path(port, "ftp-listing.txt")
    assert "notes.txt" in listing.evidence[0].excerpt
    listing_text = (workdir / raw_path(port, "ftp-listing.txt")).read_text(
        encoding="utf-8"
    )
    assert "notes.txt" in listing_text
    assert "# command: LIST" in listing_text

    # No Nmap product/version fields: the hint came from the FTP welcome banner.
    hint = findings["ftp-version-hint:vsftpd-2.3.4"]
    assert hint.confidence is Confidence.VERSION_MATCH
    assert "ftp-banner" in {evidence.source for evidence in hint.evidence}
    assert hint.cve == ["CVE-2011-2523"]
    # The generic banner check is still its own info finding.
    assert f"generic-banner:tcp:{port}" in findings


def test_nse_and_active_anonymous_merge_into_one_finding(workdir: Path):
    script = ScriptResult(
        "ftp-anon",
        "Anonymous FTP login allowed (FTP code 230)\n"
        "|_ drwxr-xr-x 2 0 0 4096 Dec 18 09:00 pub",
    )
    with ftp_server(workdir, anonymous=True) as port:
        result = run_scan(
            make_scan(port, scripts=[script]),
            workdir,
            timeout=2.0,
            workers=2,
            auth=AuthConfig(tier=AuthTier.ANON, delay=0.0),
        )
    anonymous_findings = [
        finding
        for finding in result.findings
        if finding.id == "ftp-login:anonymous"
    ]
    assert len(anonymous_findings) == 1
    merged = anonymous_findings[0]
    assert merged.confidence is Confidence.CONFIRMED
    assert {evidence.source for evidence in merged.evidence} == {
        "nmap-xml:nse:ftp-anon",
        "ftp-login",
    }


def test_anonymous_denied_then_opt_in_defaults_succeed(workdir: Path):
    with ftp_server(
        workdir, anonymous=False, users={"admin": "admin"}
    ) as port:
        anon_out = workdir / "anon-run"
        anon_result = run_scan(
            make_scan(port),
            anon_out,
            timeout=2.0,
            workers=2,
            auth=AuthConfig(tier=AuthTier.ANON, delay=0.0),
        )
        assert "ftp-login:anonymous" not in by_id(anon_result)
        assert anon_result.warnings == []
        anon_log = (anon_out / raw_path(port, "ftp-auth.txt")).read_text(
            encoding="utf-8"
        )
        assert "# attempts made: 4" in anon_log
        assert "# success: no" in anon_log
        assert anon_log.count("result=failed") == 4
        assert "user=ftp" not in anon_log
        assert "user=guest" in anon_log
        assert not (anon_out / raw_path(port, "ftp-dirs.txt")).exists()

        defaults_out = workdir / "defaults-run"
        defaults_result = run_scan(
            make_scan(port),
            defaults_out,
            timeout=2.0,
            workers=2,
            auth=AuthConfig(tier=AuthTier.DEFAULTS, delay=0.0),
        )

    finding = by_id(defaults_result)["ftp-login:admin"]
    assert finding.title == "Valid FTP credentials: admin / admin"
    assert finding.severity is Severity.HIGH
    assert finding.confidence is Confidence.CONFIRMED
    assert finding.evidence[0].source == "ftp-login"
    assert finding.evidence[0].artifact == raw_path(port, "ftp-auth.txt")
    assert "ftp-root-listing" in by_id(defaults_result)
    assert defaults_result.warnings == []

    log_text = (defaults_out / raw_path(port, "ftp-auth.txt")).read_text(
        encoding="utf-8"
    )
    assert "# auth tier: defaults" in log_text
    assert "# attempts made: 6" in log_text
    assert "user=ftp password=ftp" in log_text
    assert "user=admin password=admin tier=defaults result=success" in log_text
    assert "user=root" not in log_text  # stops on first success


def test_default_attempts_are_capped(workdir: Path):
    with ftp_server(workdir, anonymous=False, users={"admin": "admin"}) as port:
        result = run_scan(
            make_scan(port),
            workdir,
            timeout=2.0,
            workers=2,
            auth=AuthConfig(tier=AuthTier.DEFAULTS, max_attempts=3, delay=0.0),
        )
    assert "ftp-login:admin" not in by_id(result)
    log_text = (workdir / raw_path(port, "ftp-auth.txt")).read_text(encoding="utf-8")
    assert "# candidates queued (after cap): 3" in log_text
    assert "# attempts made: 3" in log_text
    assert "# max attempts per service: 3" in log_text
    assert log_text.count("result=failed") == 3
    assert "user=ftp" not in log_text
    assert "user=admin" not in log_text
    assert "# stop reason: no more candidates" in log_text


def test_wordlist_tier_tries_custom_pairs_and_stops_on_success(workdir: Path):
    with ftp_server(workdir, anonymous=False, users={"alice": "wonderland"}) as port:
        result = run_scan(
            make_scan(port),
            workdir,
            timeout=2.0,
            workers=2,
            auth=AuthConfig(
                tier=AuthTier.WORDLIST,
                users=("alice", "bob"),
                passwords=("wrong", "wonderland"),
                delay=0.0,
            ),
        )
    finding = by_id(result)["ftp-login:alice"]
    assert finding.title == "Valid FTP credentials: alice / wonderland"
    log_text = (workdir / raw_path(port, "ftp-auth.txt")).read_text(encoding="utf-8")
    assert "# auth tier: wordlist" in log_text
    assert "# attempts made: 6" in log_text
    assert "user=alice password=wrong tier=wordlist result=failed" in log_text
    assert "user=alice password=wonderland tier=wordlist result=success" in log_text
    assert "user=bob" not in log_text
    assert "user=admin" not in log_text


def test_connection_error_stops_ftp_attempts_with_warning(workdir: Path):
    port = closed_port()
    result = run_scan(
        make_scan(port),
        workdir,
        timeout=0.5,
        workers=2,
        auth=AuthConfig(tier=AuthTier.ANON, delay=0.0),
    )
    ftp_warnings = [warning for warning in result.warnings if warning.check == "ftp"]
    assert len(ftp_warnings) == 1
    assert "FTP login attempt 1" in ftp_warnings[0].message
    log_text = (workdir / raw_path(port, "ftp-auth.txt")).read_text(encoding="utf-8")
    assert "# attempts made: 1" in log_text
    assert "# success: no" in log_text
    assert "result=error" in log_text
    assert "# stop reason: connection or protocol error" in log_text
    assert "result=failed" not in log_text


def test_common_directory_enumeration_finds_dirs(workdir: Path):
    with ftp_server(
        workdir,
        anonymous=True,
        files={
            "pub/readme.txt": b"public readme\n",
            "backup/db.bak": b"backup data\n",
        },
    ) as port:
        result = run_scan(
            make_scan(port),
            workdir,
            timeout=2.0,
            workers=2,
            auth=AuthConfig(tier=AuthTier.ANON, delay=0.0),
        )
    findings = by_id(result)
    assert result.warnings == []
    assert "ftp-dir:pub" in findings
    assert "ftp-dir:backup" in findings
    assert "ftp-dir:admin" not in findings
    assert len(COMMON_FTP_DIRECTORIES) >= 20

    pub = findings["ftp-dir:pub"]
    assert pub.title == "FTP directory found: pub"
    assert pub.category is Category.EXPOSURE
    assert pub.severity is Severity.INFO
    assert pub.confidence is Confidence.CONFIRMED
    assert pub.evidence[0].source == "ftp-dir-enum"
    assert pub.evidence[0].artifact == raw_path(port, "ftp-dirs.txt")
    assert "readme.txt" in pub.evidence[0].excerpt
    assert pub.next_steps

    log_text = (workdir / raw_path(port, "ftp-dirs.txt")).read_text(
        encoding="utf-8"
    )
    assert "# wordlist entries: %d" % len(COMMON_FTP_DIRECTORIES) in log_text
    assert "# directories found: 2" in log_text
    assert "[+] pub" in log_text
    assert "readme.txt" in log_text
    assert "[+] backup" in log_text
    assert "db.bak" in log_text
    assert "[-] admin" in log_text


def test_custom_directory_wordlist_and_disabling(workdir: Path):
    with ftp_server(
        workdir,
        anonymous=True,
        files={
            "pub/readme.txt": b"public readme\n",
            "secret/flag.txt": b"flag\n",
        },
    ) as port:
        custom_out = workdir / "custom"
        custom_result = run_scan(
            make_scan(port),
            custom_out,
            timeout=2.0,
            workers=2,
            auth=AuthConfig(tier=AuthTier.ANON, delay=0.0),
            plugins=[FtpPlugin(dir_wordlist=("secret", "missing"))],
        )
        ids = {finding.id for finding in custom_result.findings}
        assert "ftp-dir:secret" in ids
        assert "ftp-dir:pub" not in ids
        assert "ftp-dir:missing" not in ids
        log_text = (custom_out / raw_path(port, "ftp-dirs.txt")).read_text(
            encoding="utf-8"
        )
        assert "# wordlist entries: 2" in log_text
        assert "[+] secret" in log_text
        assert "flag.txt" in log_text
        assert "[-] missing" in log_text

        off_out = workdir / "off"
        off_result = run_scan(
            make_scan(port),
            off_out,
            timeout=2.0,
            workers=2,
            auth=AuthConfig(tier=AuthTier.ANON, delay=0.0),
            plugins=[FtpPlugin(enumerate_dirs=False)],
        )
        assert not any(
            finding.id.startswith("ftp-dir:") for finding in off_result.findings
        )
        assert not (off_out / raw_path(port, "ftp-dirs.txt")).exists()
