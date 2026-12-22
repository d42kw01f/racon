"""Command line interface for Racon."""

from __future__ import annotations

import re
import sys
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
from .engine import DEFAULT_TIMEOUT, DEFAULT_WORKERS, run_scan
from .models import RunResult, Scan, Severity
from .nmap import NmapParseError, parse_nmap_xml
from .nmap_probe import (
    DEFAULT_NMAP_TIMEOUT,
    NmapProbeError,
    probe_ftp_target,
    validate_target,
)
from .plugins import default_plugins
from .report import write_reports
from .terminal import (
    OptionalInputs,
    ScanDashboard,
    collect_optional_inputs,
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
        if users_file is None or passwords_file is None:
            raise ValueError(
                "--auth wordlist requires both --users and --passwords files"
            )
        try:
            users = load_wordlist(users_file)
            passwords = load_wordlist(passwords_file)
        except OSError as exc:
            raise ValueError(f"cannot read wordlist: {exc}") from exc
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


@app.command()
def scan(
    scan_file: Annotated[
        Optional[Path],
        typer.Argument(
            help="Nmap XML scan file (created with nmap -oX). Omit when using --nmap-ftp.",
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
    smb_user: Annotated[
        Optional[str],
        typer.Option(
            "--smb-user",
            help="SMB username for --deep SMB tool runs (with --deep).",
        ),
    ] = None,
    smb_password: Annotated[
        Optional[str],
        typer.Option(
            "--smb-password",
            help="SMB password for --deep SMB tool runs (requires --smb-user).",
        ),
    ] = None,
    smb_domain: Annotated[
        Optional[str],
        typer.Option(
            "--smb-domain",
            help="SMB domain/workgroup for --deep SMB tool runs (requires --smb-user).",
        ),
    ] = None,
    ssh_user: Annotated[
        Optional[str],
        typer.Option(
            "--ssh-user",
            help="Username for the --deep ssh-auth-methods NSE run (with --deep).",
        ),
    ] = None,
    auth: Annotated[
        Optional[str],
        typer.Option(
            "--auth",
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
            help="Username file, one per line (used only with --auth wordlist).",
        ),
    ] = None,
    passwords: Annotated[
        Optional[Path],
        typer.Option(
            "--passwords",
            help="Password file, one per line (used only with --auth wordlist).",
        ),
    ] = None,
    max_attempts: Annotated[
        int,
        typer.Option(
            "--max-attempts", help="Hard cap on login attempts per service."
        ),
    ] = DEFAULT_MAX_ATTEMPTS,
    attempt_delay: Annotated[
        float,
        typer.Option(
            "--attempt-delay", help="Seconds to wait between login attempts."
        ),
    ] = DEFAULT_ATTEMPT_DELAY,
    nmap_ftp: Annotated[
        Optional[str],
        typer.Option(
            "--nmap-ftp",
            metavar="TARGET",
            help="Run 'nmap -Pn -sV -p 21' against one target first, then analyze the result.",
        ),
    ] = None,
    nmap_timeout: Annotated[
        float,
        typer.Option(
            "--nmap-timeout",
            help="Timeout in seconds for the optional --nmap-ftp probe.",
        ),
    ] = DEFAULT_NMAP_TIMEOUT,
    ftp_dir_wordlist: Annotated[
        Optional[Path],
        typer.Option(
            "--ftp-dir-wordlist",
            help="Custom common-directory list for FTP (one entry per line).",
        ),
    ] = None,
    no_ftp_dir_enum: Annotated[
        bool,
        typer.Option(
            "--no-ftp-dir-enum",
            help="Disable the built-in FTP common-directory check after login.",
        ),
    ] = False,
    dns_domain: Annotated[
        Optional[str],
        typer.Option(
            "--dns-domain",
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
    """Parse SCAN_XML, run the available checks, write report.html, report.md and findings.json."""
    if timeout <= 0:
        typer.echo("Error: --timeout must be greater than 0.", err=True)
        raise typer.Exit(code=2)
    if workers < 1:
        typer.echo("Error: --workers must be at least 1.", err=True)
        raise typer.Exit(code=2)
    if nmap_timeout <= 0:
        typer.echo("Error: --nmap-timeout must be greater than 0.", err=True)
        raise typer.Exit(code=2)
    if scan_file is None and nmap_ftp is None:
        typer.echo("Error: provide SCAN_XML or --nmap-ftp TARGET.", err=True)
        raise typer.Exit(code=2)
    if scan_file is not None and nmap_ftp is not None:
        typer.echo(
            "Error: pass either SCAN_XML or --nmap-ftp TARGET, not both.",
            err=True,
        )
        raise typer.Exit(code=2)
    if no_ftp_dir_enum and ftp_dir_wordlist is not None:
        typer.echo(
            "Error: --ftp-dir-wordlist cannot be combined with --no-ftp-dir-enum.",
            err=True,
        )
        raise typer.Exit(code=2)
    if dns_domain is not None:
        dns_domain = dns_domain.strip().rstrip(".").lower()
        if not dns_domain or re.fullmatch(r"[a-z0-9_.-]+", dns_domain) is None:
            typer.echo(
                "Error: --dns-domain must be a domain name such as example.local.",
                err=True,
            )
            raise typer.Exit(code=2)
    if smtp_domain is not None:
        smtp_domain = smtp_domain.strip().rstrip(".").lower()
        if not smtp_domain or re.fullmatch(r"[a-z0-9_.-]+", smtp_domain) is None:
            typer.echo(
                "Error: --smtp-domain must be a domain name such as example.local.",
                err=True,
            )
            raise typer.Exit(code=2)
    if smtp_users is not None:
        if not deep:
            typer.echo(
                "Error: --smtp-users is only used with --deep.",
                err=True,
            )
            raise typer.Exit(code=2)
        if not smtp_users.is_file():
            typer.echo(
                f"Error: cannot read SMTP username list: {smtp_users}",
                err=True,
            )
            raise typer.Exit(code=2)
    snmp_community = (snmp_community or "").strip() or None
    if snmp_community is not None and not deep:
        typer.echo(
            "Error: --snmp-community is only used with --deep.",
            err=True,
        )
        raise typer.Exit(code=2)
    if snmp_communities is not None:
        if snmp_community is not None:
            typer.echo(
                "Error: --snmp-community and --snmp-communities cannot be combined.",
                err=True,
            )
            raise typer.Exit(code=2)
        if not deep:
            typer.echo(
                "Error: --snmp-communities is only used with --deep.",
                err=True,
            )
            raise typer.Exit(code=2)
        if not snmp_communities.is_file():
            typer.echo(
                f"Error: cannot read SNMP community list: {snmp_communities}",
                err=True,
            )
            raise typer.Exit(code=2)
    if nfs_mount and not deep:
        typer.echo("Error: --nfs-mount is only used with --deep.", err=True)
        raise typer.Exit(code=2)
    if nfs_download and not nfs_mount:
        typer.echo("Error: --nfs-download requires --nfs-mount.", err=True)
        raise typer.Exit(code=2)
    smb_user = (smb_user or "").strip() or None
    smb_domain = (smb_domain or "").strip() or None
    if smb_user is None and (smb_password is not None or smb_domain is not None):
        typer.echo(
            "Error: --smb-password and --smb-domain require --smb-user.",
            err=True,
        )
        raise typer.Exit(code=2)
    if smb_user is not None and not deep:
        typer.echo(
            "Error: --smb-user/--smb-password/--smb-domain are only used with --deep.",
            err=True,
        )
        raise typer.Exit(code=2)
    ssh_user = (ssh_user or "").strip() or None
    if ssh_user is not None and not deep:
        typer.echo(
            "Error: --ssh-user is only used with --deep.",
            err=True,
        )
        raise typer.Exit(code=2)
    if auth is None:
        auth = "defaults" if deep else "anon"
    try:
        auth_config = _build_auth_config(
            auth, users, passwords, max_attempts, attempt_delay
        )
    except ValueError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=2)

    dir_wordlist: tuple[str, ...] | None = None
    if ftp_dir_wordlist is not None:
        try:
            dir_wordlist = load_wordlist(ftp_dir_wordlist)
        except (OSError, ValueError) as exc:
            typer.echo(f"Error: cannot load FTP directory wordlist: {exc}", err=True)
            raise typer.Exit(code=2)
    input_label: str
    if nmap_ftp is not None:
        try:
            target = validate_target(nmap_ftp)
        except ValueError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=2)
        output_dir = (
            output if output is not None else _default_target_output_dir(target)
        )
        try:
            probe = probe_ftp_target(target, output_dir, timeout=nmap_timeout)
        except (NmapProbeError, OSError) as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=1)
        parsed = probe.scan
        input_label = f"{target} (live nmap FTP probe)"
    else:
        assert scan_file is not None
        try:
            parsed = parse_nmap_xml(scan_file)
        except NmapParseError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=1)
        except OSError as exc:
            typer.echo(f"Error: cannot read {scan_file}: {exc}", err=True)
            raise typer.Exit(code=1)
        output_dir = (
            output if output is not None else _default_output_dir(scan_file)
        )
        input_label = str(scan_file)

    interactive = not plain and _interactive_terminal()
    console = None
    if interactive:
        from rich.console import Console

        console = Console()
        answers = collect_optional_inputs(
            parsed,
            console,
            deep=deep,
            current=OptionalInputs(
                smb_user=smb_user,
                smb_password=smb_password,
                smb_domain=smb_domain,
                dns_domain=dns_domain,
                ssh_user=ssh_user,
                smtp_domain=smtp_domain,
                snmp_community=snmp_community,
                snmp_communities=(
                    str(snmp_communities)
                    if snmp_communities is not None
                    else None
                ),
            ),
        )
        if smb_user is None and answers.smb_user:
            smb_user = answers.smb_user.strip() or None
            if smb_user and answers.smb_password:
                smb_password = answers.smb_password
            if smb_user and answers.smb_domain:
                smb_domain = answers.smb_domain.strip() or None
        if ssh_user is None and answers.ssh_user:
            ssh_user = answers.ssh_user.strip() or None
        if snmp_community is None and answers.snmp_community:
            snmp_community = answers.snmp_community.strip() or None
        if dns_domain is None and answers.dns_domain:
            candidate = answers.dns_domain.strip().rstrip(".").lower()
            if not candidate or re.fullmatch(r"[a-z0-9_.-]+", candidate) is None:
                typer.echo(
                    "Error: DNS domain must be a domain name such as example.local.",
                    err=True,
                )
                raise typer.Exit(code=2)
            dns_domain = candidate
        if smtp_domain is None and answers.smtp_domain:
            candidate = answers.smtp_domain.strip().rstrip(".").lower()
            if not candidate or re.fullmatch(r"[a-z0-9_.-]+", candidate) is None:
                typer.echo(
                    "Error: SMTP domain must be a domain name such as example.local.",
                    err=True,
                )
                raise typer.Exit(code=2)
            smtp_domain = candidate

    plugin_list = default_plugins(
        ftp_dir_wordlist=dir_wordlist,
        ftp_dir_enum=not no_ftp_dir_enum,
        smb_deep=deep,
        dns_domain=dns_domain,
        dns_deep=deep,
        ssh_deep=deep,
        ssh_user=ssh_user,
        smtp_deep=deep,
        smtp_domain=smtp_domain,
        smtp_users=str(smtp_users) if smtp_users is not None else None,
        snmp_deep=deep,
        snmp_community=snmp_community,
        snmp_communities=(
            str(snmp_communities) if snmp_communities is not None else None
        ),
        rpc_deep=deep,
        rpc_mount=nfs_mount,
        rpc_download=nfs_download,
        smb_username=smb_user,
        smb_password=smb_password,
        smb_domain=smb_domain,
    )

    mode_label = (
        f"{'deep' if deep else 'standard'} · "
        f"{workers} worker{'s' if workers != 1 else ''} · "
        f"auth {auth_config.tier.value}"
    )
    scan_started = time.monotonic()
    try:
        if interactive and console is not None:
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
                        timeout=timeout,
                        workers=workers,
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
                timeout=timeout,
                workers=workers,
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

    if interactive and console is not None:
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


def main() -> None:
    app()


if __name__ == "__main__":
    main()
