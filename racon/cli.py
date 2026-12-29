"""Command line interface for Racon."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Optional

import typer

from . import __version__
from .auth import (
    DEFAULT_ATTEMPT_DELAY,
    DEFAULT_MAX_ATTEMPTS,
    AuthConfig,
    AuthTier,
    load_wordlist,
)
from .capabilities import (
    capability_by_key,
    capability_enabled,
    capabilities_requiring_root,
    features_in_scan,
    selected_capabilities,
    set_capability_enabled,
)
from .engine import DEFAULT_TIMEOUT, DEFAULT_WORKERS, run_scan
from .models import RunResult, Scan, Severity
from .nmap import NmapParseError, parse_nmap_xml
from .nmap_probe import (
    DEFAULT_NMAP_TIMEOUT,
    NmapProbeError,
    probe_ftp_target,
    validate_target,
)
from .options import ConfigError, ScanRequest, apply_config, dump_config
from .plugins import default_plugins
from .report import write_reports
from .terminal import (
    OptionalInputs,
    ScanDashboard,
    choose_privilege_action,
    collect_active_capabilities,
    collect_optional_inputs,
    offer_deep_profile,
    print_completion,
)

app = typer.Typer(
    name="racon",
    help="Turn an Nmap XML scan into an evidence-backed reconnaissance report.",
    add_completion=False,
    no_args_is_help=True,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"racon {__version__}")
        raise typer.Exit()


def _interactive_terminal() -> bool:
    """Whether it is safe to use a live display and read interactive answers."""
    return bool(sys.stdin.isatty() and sys.stdout.isatty())


def _default_output_dir(scan_path: Path) -> Path:
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", scan_path.stem).strip("._") or "scan"
    return Path("results") / stem


def _default_target_output_dir(target: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", target).strip("._") or "target"
    return Path("results") / f"ftp-{safe}"


def _build_auth_config(
    tier_value: str,
    users_file: Path | None,
    passwords_file: Path | None,
    max_attempts: int,
    attempt_delay: float,
    shared_users: tuple[str, ...] = (),
) -> AuthConfig:
    try:
        tier = AuthTier(tier_value.strip().lower())
    except ValueError as exc:
        choices = ", ".join(item.value for item in AuthTier)
        raise ValueError(
            f"invalid --auth value {tier_value!r}; choose one of: {choices}"
        ) from exc
    if max_attempts < 1:
        raise ValueError("--max-attempts must be at least 1")
    if attempt_delay < 0:
        raise ValueError("--attempt-delay must not be negative")

    users: tuple[str, ...] = ()
    passwords: tuple[str, ...] = ()
    if tier is AuthTier.WORDLIST:
        if passwords_file is None or (users_file is None and not shared_users):
            raise ValueError(
                "--auth wordlist requires both --users and --passwords files"
            )
        try:
            users = (
                load_wordlist(users_file) if users_file is not None else ()
            )
            passwords = load_wordlist(passwords_file)
        except OSError as exc:
            raise ValueError(f"cannot read wordlist: {exc}") from exc
        if shared_users:
            users = tuple(dict.fromkeys((*users, *shared_users)))
    elif users_file is not None or passwords_file is not None:
        raise ValueError("--users and --passwords are only used with --auth wordlist")

    return AuthConfig(
        tier=tier,
        max_attempts=max_attempts,
        delay=attempt_delay,
        users=users,
        passwords=passwords,
    )


def _print_warning_line(warning: object) -> None:
    host = getattr(warning, "host")
    port = getattr(warning, "port")
    protocol = getattr(warning, "protocol")
    check = getattr(warning, "check")
    message = getattr(warning, "message")
    target = host
    if port is not None:
        target += f":{port}"
        if protocol:
            target += f"/{protocol}"
    typer.echo(f"  - {target} [{check}] {message}")


def _print_summary(
    result: RunResult,
    input_label: str,
    json_path: Path,
    md_path: Path,
    html_path: Path,
    auth_config: AuthConfig,
) -> None:
    scan: Scan = result.scan
    typer.echo(f"Racon {__version__} - {input_label}")
    typer.echo("")
    if not scan.hosts:
        typer.echo("No hosts found in the scan.")
    for host in scan.hosts:
        label = f"{host.address} [{host.status}]"
        if host.hostnames:
            label += f" ({', '.join(host.hostnames)})"
        typer.echo(label)
        for service in host.services:
            version = service.version_text()
            line = f"  {service.port:>5}/{service.protocol:<4} {service.display_name:<14}"
            if version:
                line += f" {version}"
            typer.echo(line.rstrip())
    typer.echo("")
    open_services = sum(len(host.services) for host in scan.hosts)
    counts = {severity.value: 0 for severity in Severity}
    for finding in result.findings:
        counts[finding.severity.value] += 1
    severity_text = ", ".join(f"{name}={count}" for name, count in counts.items())
    typer.echo(
        f"Summary: {len(scan.hosts)} host(s), {open_services} open service(s), "
        f"{len(result.findings)} finding(s), {len(result.warnings)} warning(s)"
    )
    typer.echo(f"Severity: {severity_text}")
    typer.echo(
        f"Auth tier: {auth_config.tier.value} "
        f"(max {auth_config.max_attempts} attempt(s) per service, "
        f"delay {auth_config.delay:g}s)"
    )
    if scan.parse_warnings:
        typer.echo(f"Parse warnings: {len(scan.parse_warnings)}")
        for warning in scan.parse_warnings:
            typer.echo(f"  - {warning}")
    if result.warnings:
        typer.echo("")
        typer.echo(f"Warnings ({len(result.warnings)}):")
        for warning in result.warnings[:10]:
            _print_warning_line(warning)
        if len(result.warnings) > 10:
            typer.echo(f"  ... and {len(result.warnings) - 10} more (see report.md)")
    typer.echo("")
    typer.echo("Reports:")
    typer.echo(f"  {html_path}  (interactive graph - open in a browser)")
    typer.echo(f"  {md_path}")
    typer.echo(f"  {json_path}")
    typer.echo(f"Raw artifacts: {Path(md_path).parent / 'raw'}")


def _from_cli(ctx: typer.Context, name: str) -> bool:
    """Whether a parameter was supplied explicitly on the command line."""
    try:
        source = ctx.get_parameter_source(name)
    except Exception:
        return False
    return getattr(source, "name", None) == "COMMANDLINE"


def _new_request(ctx: typer.Context, config: Path | None) -> ScanRequest:
    request = ScanRequest()
    if config is not None:
        try:
            apply_config(request, config)
        except ConfigError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=2)
    return request


def _validate_request(request: ScanRequest) -> AuthConfig:
    """Validate and normalize a request; return its FTP auth configuration."""
    if request.timeout <= 0:
        typer.echo("Error: --timeout must be greater than 0.", err=True)
        raise typer.Exit(code=2)
    if request.workers < 1:
        typer.echo("Error: --workers must be at least 1.", err=True)
        raise typer.Exit(code=2)
    if request.nmap_timeout <= 0:
        typer.echo("Error: --nmap-timeout must be greater than 0.", err=True)
        raise typer.Exit(code=2)
    if request.scan_file is None and request.nmap_ftp is None:
        typer.echo("Error: provide SCAN_XML or --nmap-ftp TARGET.", err=True)
        raise typer.Exit(code=2)
    if request.scan_file is not None and request.nmap_ftp is not None:
        typer.echo(
            "Error: pass either SCAN_XML or --nmap-ftp TARGET, not both.",
            err=True,
        )
        raise typer.Exit(code=2)
    if not request.ftp.dir_enum and request.ftp.dir_wordlist is not None:
        typer.echo(
            "Error: --ftp-dir-wordlist cannot be combined with --no-ftp-dir-enum.",
            err=True,
        )
        raise typer.Exit(code=2)
    if request.dns.domain is not None:
        domain = request.dns.domain.strip().rstrip(".").lower()
        if not domain or re.fullmatch(r"[a-z0-9_.-]+", domain) is None:
            typer.echo(
                "Error: DNS domain must be a domain name such as example.local.",
                err=True,
            )
            raise typer.Exit(code=2)
        request.dns.domain = domain
    if request.smtp.domain is not None:
        domain = request.smtp.domain.strip().rstrip(".").lower()
        if not domain or re.fullmatch(r"[a-z0-9_.-]+", domain) is None:
            typer.echo(
                "Error: SMTP domain must be a domain name such as example.local.",
                err=True,
            )
            raise typer.Exit(code=2)
        request.smtp.domain = domain
    if request.smtp.users is not None:
        if not request.deep:
            typer.echo("Error: --smtp-users is only used with --deep.", err=True)
            raise typer.Exit(code=2)
        if not request.smtp.users.is_file():
            typer.echo(
                f"Error: cannot read SMTP username list: {request.smtp.users}",
                err=True,
            )
            raise typer.Exit(code=2)
    request.snmp.community = (request.snmp.community or "").strip() or None
    if request.snmp.community is not None and not request.deep:
        typer.echo(
            "Error: --snmp-community is only used with --deep.", err=True
        )
        raise typer.Exit(code=2)
    if request.snmp.communities is not None:
        if request.snmp.community is not None:
            typer.echo(
                "Error: --snmp-community and --snmp-communities cannot be combined.",
                err=True,
            )
            raise typer.Exit(code=2)
        if not request.deep:
            typer.echo(
                "Error: --snmp-communities is only used with --deep.", err=True
            )
            raise typer.Exit(code=2)
        if not request.snmp.communities.is_file():
            typer.echo(
                "Error: cannot read SNMP community list: "
                f"{request.snmp.communities}",
                err=True,
            )
            raise typer.Exit(code=2)
    if request.nfs.mount and not request.deep:
        typer.echo("Error: --nfs-mount is only used with --deep.", err=True)
        raise typer.Exit(code=2)
    if request.nfs.download and not request.nfs.mount:
        typer.echo("Error: --nfs-download requires --nfs-mount.", err=True)
        raise typer.Exit(code=2)

    request.smb.username = (request.smb.username or "").strip() or None
    request.smb.domain = (request.smb.domain or "").strip() or None
    if request.smb.username is None and (
        request.smb.password is not None or request.smb.domain is not None
    ):
        typer.echo(
            "Error: --smb-password and --smb-domain require --smb-user.",
            err=True,
        )
        raise typer.Exit(code=2)
    if request.smb.username is not None and not request.deep:
        typer.echo(
            "Error: --smb-user/--smb-password/--smb-domain are only used with --deep.",
            err=True,
        )
        raise typer.Exit(code=2)
    request.ssh.username = (request.ssh.username or "").strip() or None
    if request.ssh.username is not None and not request.deep:
        typer.echo("Error: --ssh-user is only used with --deep.", err=True)
        raise typer.Exit(code=2)
    request.http.host_header = (
        (request.http.host_header or "").strip() or None
    )
    if request.http.host_header is not None and (
        "\r" in request.http.host_header or "\n" in request.http.host_header
    ):
        typer.echo(
            "Error: HTTP Host header must not contain CR or LF characters.",
            err=True,
        )
        raise typer.Exit(code=2)

    shared_users: tuple[str, ...] = ()
    if request.usernames is not None:
        if not request.usernames.is_file():
            typer.echo(
                f"Error: cannot read username list: {request.usernames}",
                err=True,
            )
            raise typer.Exit(code=2)
        try:
            shared_users = load_wordlist(request.usernames)
        except (OSError, ValueError) as exc:
            typer.echo(
                f"Error: cannot load username list: {exc}", err=True
            )
            raise typer.Exit(code=2)

    auth_value = request.ftp.auth
    if auth_value is None:
        ftp_deep = request.deep and "deep.ftp" not in request.disabled_capabilities
        auth_value = "defaults" if ftp_deep else "anon"
    try:
        return _build_auth_config(
            auth_value,
            request.ftp.users,
            request.ftp.passwords,
            request.ftp.max_attempts,
            request.ftp.attempt_delay,
            shared_users=shared_users,
        )
    except ValueError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=2)


def _apply_optional_answers(
    request: ScanRequest, answers: OptionalInputs
) -> None:
    request.smb.username = answers.smb_user
    request.smb.password = answers.smb_password
    request.smb.domain = answers.smb_domain
    request.dns.domain = answers.dns_domain
    request.ssh.username = answers.ssh_user
    request.smtp.domain = answers.smtp_domain
    request.usernames = Path(answers.usernames) if answers.usernames else None
    request.http.host_header = answers.http_host_header
    request.snmp.community = answers.snmp_community
    request.snmp.communities = (
        Path(answers.snmp_communities) if answers.snmp_communities else None
    )


def _running_as_root() -> bool:
    geteuid = getattr(os, "geteuid", None)
    return bool(geteuid is not None and geteuid() == 0)


def _reexec_with_sudo(request: ScanRequest) -> int:
    """Re-run the resolved scan through sudo using a private config snapshot."""
    sudo = shutil.which("sudo")
    if sudo is None:
        typer.echo("Error: sudo not found; cannot re-run with root privileges.", err=True)
        return 1
    if request.scan_file is None:
        typer.echo(
            "Error: re-running with sudo is only supported for XML scans.",
            err=True,
        )
        return 1
    fd, snapshot = tempfile.mkstemp(prefix="racon-sudo-", suffix=".toml")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(dump_config(request))
        try:
            os.chmod(snapshot, 0o600)
        except OSError:
            pass
        typer.echo("Re-running Racon with sudo...")
        env = os.environ.copy()
        env["RACON_NO_PROMPT"] = "1"
        command = [
            sudo,
            "--preserve-env=RACON_NO_PROMPT",
            "--",
            sys.executable,
            "-m",
            "racon",
            str(request.scan_file),
            "--config",
            snapshot,
        ]
        try:
            completed = subprocess.run(command, env=env, check=False)
        except OSError as exc:
            typer.echo(f"Error: could not run sudo: {exc}", err=True)
            return 1
        return int(completed.returncode)
    finally:
        try:
            os.unlink(snapshot)
        except OSError:
            pass


def _run_request(request: ScanRequest, *, plain: bool) -> None:
    _validate_request(request)

    input_label: str
    if request.nmap_ftp is not None:
        try:
            target = validate_target(request.nmap_ftp)
        except ValueError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=2)
        output_dir = (
            request.output
            if request.output is not None
            else _default_target_output_dir(target)
        )
        request.output = output_dir
        try:
            probe = probe_ftp_target(
                target, output_dir, timeout=request.nmap_timeout
            )
        except (NmapProbeError, OSError) as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=1)
        parsed = probe.scan
        input_label = f"{target} (live nmap FTP probe)"
    else:
        assert request.scan_file is not None
        try:
            parsed = parse_nmap_xml(request.scan_file)
        except NmapParseError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=1)
        except OSError as exc:
            typer.echo(
                f"Error: cannot read {request.scan_file}: {exc}", err=True
            )
            raise typer.Exit(code=1)
        output_dir = (
            request.output
            if request.output is not None
            else _default_output_dir(request.scan_file)
        )
        request.output = output_dir
        input_label = str(request.scan_file)

    terminal_ui = not plain and _interactive_terminal()
    ask_enabled = terminal_ui and not os.environ.get("RACON_NO_PROMPT")
    console = None
    if terminal_ui:
        from rich.console import Console

        console = Console()
    if ask_enabled and console is not None:
        if not request.deep and offer_deep_profile(
            parsed, console, deep=request.deep
        ):
            request.deep = True
        answers = collect_optional_inputs(
            parsed,
            console,
            deep=request.deep,
            current=OptionalInputs(
                smb_user=request.smb.username,
                smb_password=request.smb.password,
                smb_domain=request.smb.domain,
                dns_domain=request.dns.domain,
                ssh_user=request.ssh.username,
                smtp_domain=request.smtp.domain,
                http_host_header=request.http.host_header,
                usernames=(
                    str(request.usernames)
                    if request.usernames is not None
                    else None
                ),
                snmp_community=request.snmp.community,
                snmp_communities=(
                    str(request.snmp.communities)
                    if request.snmp.communities is not None
                    else None
                ),
            ),
        )
        _apply_optional_answers(request, answers)
        if request.deep:
            collect_active_capabilities(parsed, request, console)

    auth_config = _validate_request(request)

    root_caps = capabilities_requiring_root(request, parsed)
    if root_caps and not _running_as_root():
        if ask_enabled and console is not None:
            action = choose_privilege_action(root_caps, console)
            if action == "rerun":
                raise typer.Exit(code=_reexec_with_sudo(request))
            if action == "cancel":
                console.print("[yellow]Cancelled.[/]")
                raise typer.Exit(code=130)
            for capability in root_caps:
                set_capability_enabled(request, capability.key, False)
            console.print("[dim]Skipped root-required checks.[/]")
        else:
            names = ", ".join(capability.title for capability in root_caps)
            typer.echo(
                f"Warning: root privileges required for {names}; skipping.",
                err=True,
            )
            for capability in root_caps:
                set_capability_enabled(request, capability.key, False)

    dir_wordlist: tuple[str, ...] | None = None
    if request.ftp.dir_wordlist is not None:
        try:
            dir_wordlist = load_wordlist(request.ftp.dir_wordlist)
        except (OSError, ValueError) as exc:
            typer.echo(
                f"Error: cannot load FTP directory wordlist: {exc}", err=True
            )
            raise typer.Exit(code=2)

    def cap_enabled(key: str) -> bool:
        return capability_enabled(request, capability_by_key(key))

    shared_usernames: tuple[str, ...] | None = None
    if request.usernames is not None:
        try:
            shared_usernames = load_wordlist(request.usernames)
        except (OSError, ValueError) as exc:
            typer.echo(
                f"Error: cannot load username list: {exc}", err=True
            )
            raise typer.Exit(code=2)

    plugin_list = default_plugins(
        ftp_dir_wordlist=dir_wordlist,
        ftp_dir_enum=request.ftp.dir_enum,
        smb_deep=cap_enabled("deep.smb"),
        dns_domain=request.dns.domain,
        dns_deep=cap_enabled("deep.dns"),
        http_deep=cap_enabled("deep.http"),
        http_host_header=request.http.host_header,
        ssh_deep=cap_enabled("deep.ssh"),
        ssh_user=request.ssh.username,
        usernames=shared_usernames,
        usernames_file=(
            str(request.usernames) if request.usernames is not None else None
        ),
        smtp_deep=cap_enabled("deep.smtp"),
        smtp_domain=request.smtp.domain,
        smtp_users=(
            str(request.smtp.users) if request.smtp.users is not None else None
        ),
        snmp_deep=cap_enabled("deep.snmp"),
        snmp_community=request.snmp.community,
        snmp_communities=(
            str(request.snmp.communities)
            if request.snmp.communities is not None
            else None
        ),
        rpc_deep=cap_enabled("deep.nfs"),
        rpc_mount=cap_enabled("nfs.mount"),
        rpc_download=cap_enabled("nfs.download"),
        smb_username=request.smb.username,
        smb_password=request.smb.password,
        smb_domain=request.smb.domain,
    )

    mode_label = (
        f"{'deep' if request.deep else 'standard'} · "
        f"{request.workers} worker{'s' if request.workers != 1 else ''} · "
        f"auth {auth_config.tier.value}"
    )
    scan_started = time.monotonic()
    try:
        if terminal_ui and console is not None:
            dashboard = ScanDashboard(
                input_label=input_label,
                scan=parsed,
                version=__version__,
                mode_label=mode_label,
                console=console,
            )
            try:
                with dashboard:
                    result = run_scan(
                        parsed,
                        output_dir,
                        timeout=request.timeout,
                        workers=request.workers,
                        plugins=plugin_list,
                        auth=auth_config,
                        on_event=dashboard.handle,
                    )
            except KeyboardInterrupt:
                console.print("\n[yellow]Scan cancelled.[/]")
                raise typer.Exit(code=130)
        else:
            result = run_scan(
                parsed,
                output_dir,
                timeout=request.timeout,
                workers=request.workers,
                plugins=plugin_list,
                auth=auth_config,
            )
        scan_elapsed = time.monotonic() - scan_started
        json_path, md_path, html_path = write_reports(
            result, output_dir, generated_at=datetime.now(timezone.utc)
        )
    except OSError as exc:
        typer.echo(f"Error: cannot write results to {output_dir}: {exc}", err=True)
        raise typer.Exit(code=1)

    if terminal_ui and console is not None:
        print_completion(
            result,
            input_label=input_label,
            json_path=json_path,
            md_path=md_path,
            html_path=html_path,
            elapsed=scan_elapsed,
            console=console,
        )
    else:
        _print_summary(
            result, input_label, json_path, md_path, html_path, auth_config
        )


@app.command()
def scan(
    ctx: typer.Context,
    scan_file: Annotated[
        Optional[Path],
        typer.Argument(
            help="Nmap XML scan file (created with nmap -oX).",
            exists=True,
            dir_okay=False,
            readable=True,
            metavar="SCAN_XML",
        ),
    ] = None,
    output: Annotated[
        Optional[Path],
        typer.Option(
            "--output",
            "-o",
            help="Output directory (default: results/<scan-name>).",
        ),
    ] = None,
    timeout: Annotated[
        float,
        typer.Option("--timeout", help="Per-check timeout in seconds."),
    ] = DEFAULT_TIMEOUT,
    workers: Annotated[
        int,
        typer.Option("--workers", help="Number of checks to run in parallel."),
    ] = DEFAULT_WORKERS,
    deep: Annotated[
        bool,
        typer.Option(
            "--deep",
            help=(
                "Deep non-destructive enumeration: FTP curated credentials plus "
                "SMB, SSH, SMTP, SNMP and NFS/RPC tool runs including Nmap NSE scripts."
            ),
        ),
    ] = False,
    plain: Annotated[
        bool,
        typer.Option(
            "--plain",
            help=(
                "Disable the live terminal dashboard and optional interactive "
                "input prompts (classic log output for scripts/CI)."
            ),
        ),
    ] = False,
    config: Annotated[
        Optional[Path],
        typer.Option(
            "--config",
            help=(
                "Load a TOML scan profile. CLI options override profile "
                "values; interactive prompts fill remaining choices."
            ),
            exists=True,
            dir_okay=False,
            readable=True,
        ),
    ] = None,
    usernames_file: Annotated[
        Optional[Path],
        typer.Option(
            "--usernames",
            help=(
                "Username list (one per line) for shared username checks: SMTP "
                "enumeration, SSH auth-method checks, and FTP wordlist tier."
            ),
        ),
    ] = None,
    smb_user: Annotated[
        Optional[str],
        typer.Option(
            "--smb-user",
            hidden=True,
            help="SMB username for --deep SMB tool runs (with --deep).",
        ),
    ] = None,
    smb_password: Annotated[
        Optional[str],
        typer.Option(
            "--smb-password",
            hidden=True,
            help="SMB password for --deep SMB tool runs (requires --smb-user).",
        ),
    ] = None,
    smb_domain: Annotated[
        Optional[str],
        typer.Option(
            "--smb-domain",
            hidden=True,
            help="SMB domain/workgroup for --deep SMB tool runs (requires --smb-user).",
        ),
    ] = None,
    ssh_user: Annotated[
        Optional[str],
        typer.Option(
            "--ssh-user",
            hidden=True,
            help="Username for the --deep ssh-auth-methods NSE run (with --deep).",
        ),
    ] = None,
    auth: Annotated[
        Optional[str],
        typer.Option(
            "--auth",
            hidden=True,
            help=(
                "Active login tier: none, anon, defaults, wordlist. "
                "Default: anon, or defaults when --deep is used."
            ),
        ),
    ] = None,
    users: Annotated[
        Optional[Path],
        typer.Option(
            "--users",
            hidden=True,
            help="Username file, one per line (used only with --auth wordlist).",
        ),
    ] = None,
    passwords: Annotated[
        Optional[Path],
        typer.Option(
            "--passwords",
            hidden=True,
            help="Password file, one per line (used only with --auth wordlist).",
        ),
    ] = None,
    max_attempts: Annotated[
        int,
        typer.Option(
            "--max-attempts", help="Hard cap on login attempts per service.",
            hidden=True,
        ),
    ] = DEFAULT_MAX_ATTEMPTS,
    attempt_delay: Annotated[
        float,
        typer.Option(
            "--attempt-delay", help="Seconds to wait between login attempts.",
            hidden=True,
        ),
    ] = DEFAULT_ATTEMPT_DELAY,
    nmap_ftp: Annotated[
        Optional[str],
        typer.Option(
            "--nmap-ftp",
            hidden=True,
            metavar="TARGET",
            help="Run 'nmap -Pn -sV -p 21' against one target first, then analyze the result.",
        ),
    ] = None,
    nmap_timeout: Annotated[
        float,
        typer.Option(
            "--nmap-timeout",
            hidden=True,
            help="Timeout in seconds for the optional --nmap-ftp probe.",
        ),
    ] = DEFAULT_NMAP_TIMEOUT,
    ftp_dir_wordlist: Annotated[
        Optional[Path],
        typer.Option(
            "--ftp-dir-wordlist",
            hidden=True,
            help="Custom common-directory list for FTP (one entry per line).",
        ),
    ] = None,
    no_ftp_dir_enum: Annotated[
        bool,
        typer.Option(
            "--no-ftp-dir-enum",
            hidden=True,
            help="Disable the built-in FTP common-directory check after login.",
        ),
    ] = False,
    dns_domain: Annotated[
        Optional[str],
        typer.Option(
            "--dns-domain",
            hidden=True,
            help=(
                "Domain/zone for DNS record enumeration and AXFR. "
                "Default: derive from the scan's hostnames."
            ),
        ),
    ] = None,
    smtp_domain: Annotated[
        Optional[str],
        typer.Option(
            "--smtp-domain",
            hidden=True,
            help=(
                "Domain used in SMTP EHLO/script arguments and for deep "
                "MX/SPF/DMARC lookups."
            ),
        ),
    ] = None,
    smtp_users: Annotated[
        Optional[Path],
        typer.Option(
            "--smtp-users",
            hidden=True,
            help=(
                "Username list for the --deep Nmap smtp-enum-users script "
                "(one per line, only with --deep)."
            ),
        ),
    ] = None,
    snmp_community: Annotated[
        Optional[str],
        typer.Option(
            "--snmp-community",
            hidden=True,
            help=(
                "SNMP community string to use directly for --deep enumeration "
                "(skips community discovery)."
            ),
        ),
    ] = None,
    snmp_communities: Annotated[
        Optional[Path],
        typer.Option(
            "--snmp-communities",
            hidden=True,
            help=(
                "Community-string wordlist for the --deep Nmap snmp-brute "
                "discovery (one per line, only with --deep)."
            ),
        ),
    ] = None,
    nfs_mount: Annotated[
        bool,
        typer.Option(
            "--nfs-mount",
            hidden=True,
            help=(
                "With --deep, mount discovered NFS exports read-only and list "
                "their files (requires root; safety limits apply)."
            ),
        ),
    ] = False,
    nfs_download: Annotated[
        bool,
        typer.Option(
            "--nfs-download",
            hidden=True,
            help=(
                "With --nfs-mount, also download readable regular files from "
                "the read-only NFS mounts (size/count limits apply)."
            ),
        ),
    ] = False,
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show the Racon version and exit.",
        ),
    ] = False,
) -> None:
    """Parse SCAN_XML, run the available checks, write report.html, report.md and findings.json.

    For the optional live single-target FTP probe, run: racon ftp-probe TARGET.
    """
    request = _new_request(ctx, config)
    request.scan_file = scan_file
    if nmap_ftp is not None:
        request.nmap_ftp = nmap_ftp
    if _from_cli(ctx, "output"):
        request.output = output
    if _from_cli(ctx, "usernames_file"):
        request.usernames = usernames_file
    if _from_cli(ctx, "timeout"):
        request.timeout = timeout
    if _from_cli(ctx, "workers"):
        request.workers = workers
    if _from_cli(ctx, "deep"):
        request.deep = deep
    if _from_cli(ctx, "nmap_timeout"):
        request.nmap_timeout = nmap_timeout
    if _from_cli(ctx, "auth"):
        request.ftp.auth = auth
    if _from_cli(ctx, "users"):
        request.ftp.users = users
    if _from_cli(ctx, "passwords"):
        request.ftp.passwords = passwords
    if _from_cli(ctx, "max_attempts"):
        request.ftp.max_attempts = max_attempts
    if _from_cli(ctx, "attempt_delay"):
        request.ftp.attempt_delay = attempt_delay
    if _from_cli(ctx, "ftp_dir_wordlist"):
        request.ftp.dir_wordlist = ftp_dir_wordlist
    if _from_cli(ctx, "no_ftp_dir_enum") and no_ftp_dir_enum:
        request.ftp.dir_enum = False
    if _from_cli(ctx, "smb_user"):
        request.smb.username = smb_user
    if _from_cli(ctx, "smb_password"):
        request.smb.password = smb_password
    if _from_cli(ctx, "smb_domain"):
        request.smb.domain = smb_domain
    if _from_cli(ctx, "ssh_user"):
        request.ssh.username = ssh_user
    if _from_cli(ctx, "dns_domain"):
        request.dns.domain = dns_domain
    if _from_cli(ctx, "smtp_domain"):
        request.smtp.domain = smtp_domain
    if _from_cli(ctx, "smtp_users"):
        request.smtp.users = smtp_users
    if _from_cli(ctx, "snmp_community"):
        request.snmp.community = snmp_community
    if _from_cli(ctx, "snmp_communities"):
        request.snmp.communities = snmp_communities
    if _from_cli(ctx, "nfs_mount") and nfs_mount:
        request.nfs.mount = True
    if _from_cli(ctx, "nfs_download") and nfs_download:
        request.nfs.download = True

    legacy_names = (
        "smb_user",
        "smb_password",
        "smb_domain",
        "ssh_user",
        "auth",
        "users",
        "passwords",
        "max_attempts",
        "attempt_delay",
        "nmap_ftp",
        "nmap_timeout",
        "ftp_dir_wordlist",
        "no_ftp_dir_enum",
        "dns_domain",
        "smtp_domain",
        "smtp_users",
        "snmp_community",
        "snmp_communities",
        "nfs_mount",
        "nfs_download",
    )
    used_legacy = [
        "--" + name.replace("_", "-")
        for name in legacy_names
        if _from_cli(ctx, name)
    ]
    if used_legacy:
        typer.echo(
            "Note: legacy option(s) "
            + ", ".join(used_legacy)
            + " are deprecated; use --config or the interactive prompts instead.",
            err=True,
        )
    _run_request(request, plain=plain)

ftp_probe_app = typer.Typer(
    name="racon ftp-probe",
    help="Run a live single-target Nmap FTP probe, then write the usual reports.",
    add_completion=False,
    no_args_is_help=True,
)


@ftp_probe_app.command()
def ftp_probe(
    ctx: typer.Context,
    target: Annotated[
        str,
        typer.Argument(
            help="Single IP address or hostname to probe on TCP/21 (authorized targets only).",
            metavar="TARGET",
        ),
    ],
    output: Annotated[
        Optional[Path],
        typer.Option(
            "--output",
            "-o",
            help="Output directory (default: results/ftp-<target>).",
        ),
    ] = None,
    timeout: Annotated[
        float,
        typer.Option("--timeout", help="Per-check socket timeout in seconds."),
    ] = DEFAULT_TIMEOUT,
    probe_timeout: Annotated[
        float,
        typer.Option(
            "--probe-timeout",
            help="Timeout in seconds for the live Nmap FTP probe (default: 120).",
        ),
    ] = DEFAULT_NMAP_TIMEOUT,
    workers: Annotated[
        int,
        typer.Option("--workers", help="Number of checks to run in parallel."),
    ] = DEFAULT_WORKERS,
    deep: Annotated[
        bool,
        typer.Option(
            "--deep",
            help="Enable deep non-destructive checks for the probed FTP service.",
        ),
    ] = False,
    plain: Annotated[
        bool,
        typer.Option(
            "--plain",
            help="Disable the live terminal dashboard and prompts (classic output).",
        ),
    ] = False,
    config: Annotated[
        Optional[Path],
        typer.Option(
            "--config",
            help="Load a TOML scan profile (for example optional FTP settings).",
            exists=True,
            dir_okay=False,
            readable=True,
        ),
    ] = None,
    usernames_file: Annotated[
        Optional[Path],
        typer.Option(
            "--usernames",
            help="Username list (one per line) shared by supported checks.",
        ),
    ] = None,
) -> None:
    """Run the optional live FTP probe and analyze the resulting XML."""
    request = _new_request(ctx, config)
    request.nmap_ftp = target
    if _from_cli(ctx, "output"):
        request.output = output
    if _from_cli(ctx, "usernames_file"):
        request.usernames = usernames_file
    if _from_cli(ctx, "timeout"):
        request.timeout = timeout
    if _from_cli(ctx, "probe_timeout"):
        request.nmap_timeout = probe_timeout
    if _from_cli(ctx, "workers"):
        request.workers = workers
    if _from_cli(ctx, "deep"):
        request.deep = deep
    _run_request(request, plain=plain)


def main() -> None:
    args = sys.argv[1:]
    if args and args[0] == "ftp-probe":
        ftp_probe_app(args=args[1:], prog_name="racon ftp-probe")
        return
    app()


if __name__ == "__main__":
    main()
