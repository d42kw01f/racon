"""Terminal presentation helpers: live scan dashboard and optional prompts."""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, replace
from pathlib import Path
from threading import Lock
from typing import Callable

from rich import box
from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.spinner import Spinner
from rich.table import Table
from rich.text import Text

from .capabilities import (
    available_capabilities,
    capability_by_key,
    capability_enabled,
    features_in_scan,
    set_capability_enabled,
)
from .engine import JobInfo, ProgressEvent
from .models import RunResult, Scan, Severity
from .options import ScanRequest


# ------------------------------------------------------------------------------
# Optional interactive context
# ------------------------------------------------------------------------------


@dataclass
class OptionalInputs:
    """Values that may be supplied interactively before a scan starts."""

    smb_user: str | None = None
    smb_password: str | None = None
    smb_domain: str | None = None
    dns_domain: str | None = None
    ssh_user: str | None = None
    smtp_domain: str | None = None
    http_host_header: str | None = None
    usernames: str | None = None
    snmp_community: str | None = None
    snmp_communities: str | None = None


def collect_optional_inputs(
    scan: Scan,
    console: Console,
    *,
    deep: bool,
    current: OptionalInputs | None = None,
    confirm: Callable[[str], bool] | None = None,
    ask: Callable[..., str] | None = None,
) -> OptionalInputs:
    """Optionally prompt for context (domains, credentials) relevant to the scan.

    Prompts are only issued when the scan contains a matching service and the
    field is not already known. Blank answers are skipped.
    """
    answers = replace(current) if current is not None else OptionalInputs()
    features = features_in_scan(scan)

    labels: list[str] = []
    if "smb" in features and deep and not answers.smb_user:
        labels.append("SMB credentials")
    if "dns" in features and not answers.dns_domain:
        labels.append("DNS domain")
    if "ssh" in features and deep and not answers.ssh_user:
        labels.append("SSH username")
    if "smtp" in features and not answers.smtp_domain:
        labels.append("SMTP domain")
    if "http" in features and not answers.http_host_header:
        labels.append("HTTP Host header")
    if (
        deep
        and not answers.usernames
        and features & {"smtp", "ssh", "ftp"}
    ):
        labels.append("Username list")
    if (
        "snmp" in features
        and deep
        and not answers.snmp_community
        and not answers.snmp_communities
    ):
        labels.append("SNMP community")
    if not labels:
        return answers

    def _confirm(question: str) -> bool:
        return bool(Confirm.ask(question, default=False, console=console))

    def _ask(question: str, *, password: bool = False) -> str:
        value = Prompt.ask(
            question,
            default="",
            show_default=False,
            password=password,
            console=console,
        )
        return value if password else value.strip()

    ask_fn = ask or _ask
    confirm_fn = confirm or _confirm

    console.print()
    console.print(
        Text.assemble(
            ("◆ Optional context", "bold cyan"),
            ("   " + " · ".join(labels), "dim"),
        )
    )
    if not confirm_fn("Add these values now?"):
        return answers

    if "smb" in features and deep and not answers.smb_user:
        user = ask_fn("SMB username (blank = anonymous)").strip()
        if user:
            answers.smb_user = user
            password = ask_fn("SMB password (hidden, blank = empty)", password=True)
            if password:
                answers.smb_password = password
            domain = ask_fn("SMB domain/workgroup (blank = none)").strip()
            if domain:
                answers.smb_domain = domain
    if "dns" in features and not answers.dns_domain:
        domain = ask_fn("DNS domain/zone (blank = skip)").strip()
        if domain:
            answers.dns_domain = domain
    if "ssh" in features and deep and not answers.ssh_user:
        user = ask_fn("SSH username for ssh-auth-methods (blank = skip)").strip()
        if user:
            answers.ssh_user = user
    if "smtp" in features and not answers.smtp_domain:
        domain = ask_fn("SMTP/email domain for EHLO, MX/SPF/DMARC (blank = skip)").strip()
        if domain:
            answers.smtp_domain = domain
    if "http" in features and not answers.http_host_header:
        host_header = ask_fn(
            "HTTP Host header override (blank = target address)"
        ).strip()
        if host_header:
            answers.http_host_header = host_header
    if (
        deep
        and not answers.usernames
        and features & {"smtp", "ssh", "ftp"}
    ):
        usernames_path = ask_fn(
            "Username list file for shared checks (blank = skip)"
        ).strip()
        if usernames_path:
            answers.usernames = usernames_path
    if (
        "snmp" in features
        and deep
        and not answers.snmp_community
        and not answers.snmp_communities
    ):
        community = ask_fn(
            "SNMP community (blank = use Nmap's default community list)"
        ).strip()
        if community:
            answers.snmp_community = community
    return answers


_SERVICE_LABELS = {
    "ftp": "FTP",
    "smb": "SMB",
    "dns": "DNS",
    "ssh": "SSH",
    "smtp": "SMTP",
    "http": "HTTP/HTTPS",
    "snmp": "SNMP",
    "nfs": "NFS/RPC",
}


def offer_deep_profile(
    scan: Scan,
    console: Console,
    *,
    deep: bool,
    confirm: Callable[[str], bool] | None = None,
) -> bool:
    """Offer the deep profile on a TTY when --deep/config did not enable it."""
    if deep:
        return True
    available = available_capabilities(scan)
    labels: list[str] = []
    for capability in available:
        if capability.level != "deep":
            continue
        for service in capability.services:
            label = _SERVICE_LABELS.get(service, service.upper())
            if label not in labels:
                labels.append(label)
    if not labels:
        return False

    console.print()
    console.print(
        Text.assemble(
            ("◆ Scan level", "bold cyan"),
            ("   Deep checks available for " + ", ".join(labels), "dim"),
        )
    )
    if confirm is not None:
        return bool(confirm("Enable deep checks for these services?"))
    return bool(
        Confirm.ask(
            "Enable deep checks for these services?",
            default=False,
            console=console,
        )
    )


def collect_active_capabilities(
    scan: Scan,
    request: ScanRequest,
    console: Console,
    *,
    confirm: Callable[[str], bool] | None = None,
) -> None:
    """Offer relevant active capabilities; blank/default answers leave them off."""
    available = [
        capability
        for capability in available_capabilities(scan)
        if capability.level == "active"
    ]
    heading_printed = False
    for capability in available:
        if capability_enabled(request, capability):
            continue
        if capability.requires and not all(
            capability_enabled(request, capability_by_key(key))
            for key in capability.requires
        ):
            continue
        if not heading_printed:
            console.print()
            console.print(
                Text.assemble(
                    ("◆ Active options", "bold cyan"),
                    ("   optional; skipped by default", "dim"),
                )
            )
            heading_printed = True
        if confirm is not None:
            accepted = bool(confirm(capability.prompt or capability.title))
        else:
            accepted = bool(
                Confirm.ask(
                    capability.prompt or capability.title,
                    default=False,
                    console=console,
                )
            )
        if accepted:
            set_capability_enabled(request, capability.key, True)


def choose_privilege_action(
    capabilities,
    console: Console,
    *,
    ask: Callable[..., str] | None = None,
) -> str:
    """Ask how to handle selected checks that require root.

    Returns one of ``"rerun"``, ``"skip"`` or ``"cancel"``.
    """
    names = ", ".join(capability.title for capability in capabilities)
    console.print()
    console.print(
        Text.assemble(
            ("◆ Root privileges needed", "bold yellow"),
            ("   " + names, "dim"),
        )
    )
    console.print(
        "  [r] re-run with sudo     [s] skip these checks     [c] cancel"
    )
    if ask is not None:
        choice = ask("Choose r, s or c (default s)")
    else:
        choice = Prompt.ask(
            "Choose",
            choices=["r", "s", "c"],
            default="s",
            console=console,
        )
    return {"r": "rerun", "s": "skip", "c": "cancel"}.get(
        str(choice).strip().lower(), "skip"
    )


# ------------------------------------------------------------------------------
# Live scan dashboard
# ------------------------------------------------------------------------------


@dataclass
class _JobState:
    info: JobInfo
    status: str = "queued"  # queued | running | done
    findings: int = 0
    warnings: int = 0
    started_at: float | None = None
    finished_at: float | None = None


def _job_key(info: JobInfo) -> tuple[str, int, str, str]:
    return (info.host, info.port, info.protocol, info.check)


def _fmt_elapsed(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes, remainder = divmod(seconds, 60)
    return f"{int(minutes)}m {remainder:04.1f}s"


def _plural(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def _noun(count: int, word: str) -> str:
    return word if count == 1 else word + "s"


class ScanDashboard:
    """Thread-safe state for the Rich live terminal dashboard.

    Use as a context manager around ``run_scan(..., on_event=dashboard.handle)``.
    The Live object refreshes from ``render()`` on the main thread; workers only
    update lightweight state.
    """

    def __init__(
        self,
        *,
        input_label: str,
        scan: Scan,
        version: str,
        mode_label: str = "",
        console: Console | None = None,
        max_recent: int = 5,
    ) -> None:
        self.input_label = input_label
        self.version = version
        self.mode_label = mode_label
        self.console = console or Console()
        self.host_count = len(scan.hosts)
        self.service_count = sum(len(host.services) for host in scan.hosts)
        self._max_recent = max_recent
        self._lock = Lock()
        self._states: dict[tuple[str, int, str, str], _JobState] = {}
        self._recent_keys: deque[tuple[str, int, str, str]] = deque(
            maxlen=max_recent
        )
        self._total = 0
        self._completed = 0
        self._findings = 0
        self._warnings = 0
        self._started_at = time.monotonic()
        self._live: Live | None = None

    def __enter__(self) -> "ScanDashboard":
        self._started_at = time.monotonic()
        self._live = Live(
            get_renderable=self.render,
            console=self.console,
            refresh_per_second=12,
            transient=False,
            redirect_stdout=False,
            redirect_stderr=False,
            vertical_overflow="ellipsis",
        )
        self._live.__enter__()
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        if self._live is not None:
            self._live.__exit__(exc_type, exc, tb)
            self._live = None
        return False

    def handle(self, event: ProgressEvent) -> None:
        key = _job_key(event.job)
        with self._lock:
            state = self._states.get(key)
            if event.phase == "planned":
                if state is None:
                    self._states[key] = _JobState(info=event.job)
                    self._total += 1
                return
            if state is None:  # defensive: event without a planned event
                state = _JobState(info=event.job)
                self._states[key] = state
                self._total += 1
            if event.phase == "started":
                state.status = "running"
                state.started_at = time.monotonic()
            elif event.phase == "finished":
                state.status = "done"
                state.findings = event.findings
                state.warnings = event.warnings
                state.finished_at = time.monotonic()
                self._completed += 1
                self._findings += event.findings
                self._warnings += event.warnings
                self._recent_keys.appendleft(key)

    def render(self):
        now = time.monotonic()
        with self._lock:
            states = list(self._states.values())
            active = [
                (
                    state.info,
                    max(0.0, now - state.started_at)
                    if state.started_at is not None
                    else 0.0,
                )
                for state in states
                if state.status == "running"
            ]
            recent = []
            for key in list(self._recent_keys)[: self._max_recent]:
                state = self._states[key]
                duration = None
                if state.started_at is not None and state.finished_at is not None:
                    duration = max(0.0, state.finished_at - state.started_at)
                recent.append(
                    (state.info, state.findings, state.warnings, duration)
                )
            queued = sum(1 for state in states if state.status == "queued")
            total = self._total
            completed = self._completed
            findings = self._findings
            warnings = self._warnings
            elapsed = max(0.0, now - self._started_at)

        header = Table.grid(expand=True, padding=(0, 0))
        header.add_column(ratio=1, no_wrap=True, overflow="ellipsis")
        header.add_column(justify="right", no_wrap=True, overflow="ellipsis")
        header.add_row(
            Text.assemble(
                ("◆ ", "bold cyan"),
                ("RACON", "bold bright_white"),
                (f"  v{self.version}", "cyan"),
                ("  /  ATTACK SURFACE", "bold cyan"),
            ),
            Text(self.input_label, style="dim"),
        )

        detail = Text.assemble(
            (str(self.host_count), "bold white"),
            (" " + _noun(self.host_count, "host"), "dim"),
            ("   ", "dim"),
            (str(self.service_count), "bold white"),
            (" " + _noun(self.service_count, "service"), "dim"),
            ("   ", "dim"),
            (str(total), "bold white"),
            (" " + _noun(total, "check"), "dim"),
        )
        if self.mode_label:
            detail.append("   " + self.mode_label, style="cyan")

        bar_width = max(12, min(42, self.console.width - 72))
        if total:
            ratio = min(1.0, completed / total)
            filled = int(round(bar_width * ratio))
            progress = Text()
            progress.append("━" * filled, style="bold cyan")
            progress.append("─" * (bar_width - filled), style="dim")
            progress.append(f"  {completed}/{total} checks", style="bold white")
            progress.append(f"  {int(round(ratio * 100))}%", style="cyan")
        else:
            progress = Text("No checks queued", style="dim")

        parts = [header, detail, progress]

        if active:
            parts.append(Text(""))
            parts.append(Text("ACTIVE", style="bold cyan"))
            active_table = Table.grid(expand=True, padding=(0, 1))
            active_table.add_column(width=2, no_wrap=True)
            active_table.add_column(ratio=1, no_wrap=True, overflow="ellipsis")
            active_table.add_column(justify="right", no_wrap=True)
            for info, duration in active[:6]:
                description = Text.assemble(
                    (info.target, "bold bright_white"),
                    ("  ", ""),
                    (info.check, "cyan"),
                    ("  ", ""),
                    (info.service, "dim"),
                )
                active_table.add_row(
                    Spinner("dots", style="cyan"),
                    description,
                    Text(f"{duration:.1f}s", style="dim"),
                )
            if len(active) > 6:
                active_table.add_row(
                    "",
                    Text(f"… and {len(active) - 6} more running", style="dim"),
                    "",
                )
            parts.append(active_table)

        if recent:
            parts.append(Text(""))
            parts.append(Text("RECENTLY FINISHED", style="bold green"))
            recent_table = Table.grid(expand=True, padding=(0, 1))
            recent_table.add_column(width=2, no_wrap=True)
            recent_table.add_column(ratio=1, no_wrap=True, overflow="ellipsis")
            recent_table.add_column(justify="right", no_wrap=True)
            for info, found, warned, duration in recent:
                mark = Text(
                    "!" if warned else "✓",
                    style="bold yellow" if warned else "green",
                )
                description = Text.assemble(
                    (info.target, "bold bright_white"),
                    ("  ", ""),
                    (info.check, "cyan"),
                    ("  ", ""),
                    (info.service, "dim"),
                )
                if found:
                    result = _plural(found, "finding")
                else:
                    result = "clean"
                if warned:
                    result += ", " + _plural(warned, "warning")
                right = Text(
                    result,
                    style="yellow" if warned else ("white" if found else "dim"),
                )
                if duration is not None:
                    right.append(f"   {duration:.2f}s", style="dim")
                recent_table.add_row(mark, description, right)
            parts.append(recent_table)

        if queued and (completed + len(active) < total):
            parts.append(Text(""))
            parts.append(Text(f"Queued: {_plural(queued, 'check')}", style="dim"))

        footer = Text.assemble(
            ("findings ", "dim"),
            (str(findings), "bold white"),
            ("   warnings ", "dim"),
            (str(warnings), "bold yellow" if warnings else "dim"),
            ("   elapsed ", "dim"),
            (_fmt_elapsed(elapsed), "white"),
        )
        parts.extend([Text(""), footer])
        border = "green" if total and completed >= total else "bright_blue"
        return Panel(
            Group(*parts),
            box=box.ROUNDED,
            border_style=border,
            padding=(1, 2),
        )


# ------------------------------------------------------------------------------
# Completion panel
# ------------------------------------------------------------------------------


def _findings_target(finding) -> str:
    target = finding.host
    if finding.port is not None:
        target += f":{finding.port}"
        if finding.protocol:
            target += f"/{finding.protocol}"
    return target


def _path_link(path: Path, style: str = "bold cyan") -> Text:
    resolved = path.resolve()
    display = path if not path.is_absolute() else resolved
    return Text(str(display), style=f"{style} link {resolved.as_uri()}")


def print_completion(
    result: RunResult,
    *,
    input_label: str,
    json_path: Path,
    md_path: Path,
    html_path: Path,
    elapsed: float,
    console: Console | None = None,
) -> None:
    """Print the final Rich completion panel with clickable report links."""
    console = console or Console()
    findings = result.findings
    warnings = result.warnings
    counts = {severity.value: 0 for severity in Severity}
    for finding in findings:
        counts[finding.severity.value] += 1
    hosts = len(result.scan.hosts)
    services = sum(len(host.services) for host in result.scan.hosts)

    header = Table.grid(expand=True)
    header.add_column(ratio=1, no_wrap=True, overflow="ellipsis")
    header.add_column(justify="right", no_wrap=True)
    header.add_row(
        Text.assemble(
            ("◆ ", "bold green"),
            ("SCAN COMPLETE", "bold bright_white"),
            ("   " + input_label, "dim"),
        ),
        Text(_fmt_elapsed(elapsed), style="dim"),
    )

    summary = Text.assemble(
        (str(hosts), "bold white"),
        (" " + _noun(hosts, "host") + "   ", "dim"),
        (str(services), "bold white"),
        (" " + _noun(services, "service") + "   ", "dim"),
        (str(len(findings)), "bold white"),
        (" " + _noun(len(findings), "finding") + "   ", "dim"),
        (str(len(warnings)), "bold yellow" if warnings else "dim"),
        (" " + _noun(len(warnings), "warning"), "dim"),
    )
    severity_colors = {
        "high": "bold red",
        "medium": "bold yellow",
        "low": "cyan",
        "info": "dim",
    }
    severity_line = Text()
    first = True
    for severity in ("high", "medium", "low", "info"):
        if not counts[severity]:
            continue
        if not first:
            severity_line.append("   ")
        first = False
        severity_line.append(severity.upper() + " ", style=severity_colors[severity])
        severity_line.append(str(counts[severity]), style="bold white")

    parts = [header, summary]
    if severity_line:
        parts.append(severity_line)

    if findings:
        parts.append(Text(""))
        parts.append(Text("TOP FINDINGS", style="bold cyan"))
        table = Table.grid(expand=True, padding=(0, 1))
        table.add_column(width=7, no_wrap=True)
        table.add_column(ratio=1, no_wrap=True, overflow="ellipsis")
        table.add_column(justify="right", no_wrap=True)
        for finding in findings[:5]:
            table.add_row(
                Text(
                    finding.severity.value.upper(),
                    style=severity_colors.get(finding.severity.value, "white"),
                ),
                Text(finding.title, style="white"),
                Text(_findings_target(finding), style="dim"),
            )
        parts.append(table)
        if len(findings) > 5:
            parts.append(
                Text(
                    f"… and {len(findings) - 5} more — see report.html",
                    style="dim",
                )
            )

    parts.append(Text(""))
    parts.append(Text("REPORTS", style="bold cyan"))
    links = Table.grid(expand=True, padding=(0, 1))
    links.add_column(width=17, no_wrap=True)
    links.add_column(ratio=1, overflow="fold")
    links.add_row(Text("Interactive graph", style="bold cyan"), _path_link(html_path, "bold cyan"))
    links.add_row(Text("Markdown report", style="dim"), _path_link(md_path, "cyan"))
    links.add_row(Text("JSON findings", style="dim"), _path_link(json_path, "cyan"))
    raw_path = html_path.parent / "raw"
    links.add_row(Text("Raw artifacts", style="dim"), Text(str(raw_path), style="dim"))
    parts.append(links)
    parts.append(
        Text(
            "Ctrl+click a path to open it (terminal hyperlink support required).",
            style="dim",
        )
    )

    console.print()
    console.print(
        Panel(
            Group(*parts),
            box=box.ROUNDED,
            border_style="green",
            padding=(1, 2),
        )
    )
