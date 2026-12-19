"""Check scheduling for Racon.

The engine takes a parsed Scan, runs the generic TCP banner check and any
matched service plugins, and returns normalized, deduplicated findings.
"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Callable, Iterable, Sequence

from .auth import AuthConfig
from .banner import banner_excerpt, clean_banner, grab_banner
from .models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Host,
    RunResult,
    RunWarning,
    Scan,
    Service,
    Severity,
)
from .plugins import default_plugins
from .plugins.base import CheckContext, ServicePlugin, select_plugins

DEFAULT_TIMEOUT = 5.0
DEFAULT_WORKERS = 4

JobRunner = Callable[[CheckContext], Sequence[Finding] | None]

_UNSAFE_COMPONENT_CHARS = re.compile(r"[^A-Za-z0-9._-]+")


def _safe_component(value: str) -> str:
    """Make a host address safe to use as a directory name."""
    cleaned = _UNSAFE_COMPONENT_CHARS.sub("_", value).strip("._")
    return cleaned or "host"


@dataclass
class _Job:
    host: Host
    service: Service
    check: str
    runner: JobRunner


@dataclass(frozen=True)
class JobInfo:
    """Public, UI-friendly description of a scheduled check."""

    host: str
    port: int
    protocol: str
    service: str
    check: str

    @property
    def target(self) -> str:
        return f"{self.host}:{self.port}/{self.protocol}"


@dataclass(frozen=True)
class ProgressEvent:
    """A scheduling event emitted by :func:`run_scan`."""

    phase: str  # "planned", "started" or "finished"
    job: JobInfo
    findings: int = 0
    warnings: int = 0


ProgressCallback = Callable[[ProgressEvent], None]


@dataclass
class _Outcome:
    findings: list[Finding] = field(default_factory=list)
    warnings: list[RunWarning] = field(default_factory=list)


def _job_info(job: _Job) -> JobInfo:
    return JobInfo(
        host=job.host.address,
        port=job.service.port,
        protocol=job.service.protocol,
        service=job.service.display_name,
        check=job.check,
    )


def _notify_progress(
    callback: ProgressCallback | None, event: ProgressEvent
) -> None:
    if callback is None:
        return
    try:
        callback(event)
    except Exception:
        # Presentation must never break a scan.
        pass


def _banner_check(ctx: CheckContext) -> list[Finding]:
    """Generic TCP banner grab: build the raw artifact and an info finding."""
    host = ctx.host
    service = ctx.service
    probe = grab_banner(host.address, service.port, ctx.timeout)
    text = clean_banner(probe.data) if probe.data else ""

    header = [
        "# Racon generic banner check",
        f"# target: {host.address}:{service.port}/{service.protocol}",
        f"# timeout: {ctx.timeout:g}s",
        f"# elapsed: {probe.elapsed:.3f}s",
    ]
    if probe.error:
        header.append("# status: error")
        header.append(f"# error: {probe.error}")
        body = f"(banner check failed: {probe.error})"
        ctx.warn(probe.error)
    elif text:
        header.append("# status: ok")
        header.append(f"# bytes: {len(probe.data)}")
        body = text
    else:
        header.append("# status: no data")
        body = f"(no banner received within {ctx.timeout:g}s)"

    artifact = ctx.save_artifact(
        "banner.txt", "\n".join(header) + "\n---\n" + body.rstrip("\n") + "\n"
    )

    if probe.error or not text:
        return []

    return [
        Finding(
            id=f"generic-banner:{service.protocol}:{service.port}",
            host=host.address,
            port=service.port,
            protocol=service.protocol,
            service=service.name,
            title="Service banner disclosed",
            category=Category.INFO,
            severity=Severity.INFO,
            confidence=Confidence.CONFIRMED,
            evidence=[
                Evidence(
                    source="generic-banner",
                    excerpt=banner_excerpt(text),
                    artifact=artifact,
                )
            ],
        )
    ]


def _plugin_runner(plugin: ServicePlugin) -> JobRunner:
    def run(ctx: CheckContext) -> Sequence[Finding] | None:
        return plugin.run(ctx.host, ctx.service, ctx)

    return run


def _execute_job(
    job: _Job, run_dir: Path, timeout: float, auth: AuthConfig
) -> _Outcome:
    """Run one check. A failing check becomes a warning, never a crash."""
    try:
        artifact_dir = (
            run_dir
            / "raw"
            / _safe_component(job.host.address)
            / f"{job.service.protocol.lower()}{job.service.port}"
        )
        ctx = CheckContext(
            host=job.host,
            service=job.service,
            timeout=timeout,
            run_dir=run_dir,
            artifact_dir=artifact_dir,
            auth=auth,
        )
    except Exception as exc:  # pragma: no cover - defensive
        return _Outcome(
            warnings=[
                RunWarning(
                    host=job.host.address,
                    port=job.service.port,
                    protocol=job.service.protocol,
                    check=job.check,
                    message=f"check failed before start: {type(exc).__name__}: {exc}",
                )
            ]
        )

    findings: list[Finding] = []
    try:
        produced = job.runner(ctx)
        if produced is not None:
            for item in produced:
                if not isinstance(item, Finding):
                    raise TypeError(
                        f"{job.check} returned {type(item).__name__}, expected Finding"
                    )
                findings.append(item)
    except Exception as exc:
        ctx.warn(f"check failed: {type(exc).__name__}: {exc}")
        findings = []

    warnings = [
        RunWarning(
            host=job.host.address,
            port=job.service.port,
            protocol=job.service.protocol,
            check=job.check,
            message=message,
        )
        for message in ctx.warnings
    ]
    return _Outcome(findings=findings, warnings=warnings)


def _dedupe_findings(findings: Iterable[Finding]) -> list[Finding]:
    """Merge findings with the same host/protocol/port/id, keeping evidence."""
    merged: dict[tuple[str, str | None, int | None, str], Finding] = {}
    for finding in findings:
        key = (finding.host, finding.protocol, finding.port, finding.id)
        existing = merged.get(key)
        if existing is None:
            merged[key] = replace(
                finding,
                evidence=list(finding.evidence),
                cve=list(finding.cve),
                next_steps=list(finding.next_steps),
            )
            continue
        for evidence in finding.evidence:
            if evidence not in existing.evidence:
                existing.evidence.append(evidence)
        for cve in finding.cve:
            if cve not in existing.cve:
                existing.cve.append(cve)
        for step in finding.next_steps:
            if step not in existing.next_steps:
                existing.next_steps.append(step)
        if finding.severity.rank < existing.severity.rank:
            existing.severity = finding.severity
        if finding.confidence.rank < existing.confidence.rank:
            existing.confidence = finding.confidence
    return list(merged.values())


def _sort_findings(findings: Iterable[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda finding: (
            finding.severity.rank,
            finding.host,
            finding.port if finding.port is not None else -1,
            finding.protocol or "",
            finding.title.casefold(),
            finding.id,
        ),
    )


def run_scan(
    scan: Scan,
    output_dir: str | Path,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    workers: int = DEFAULT_WORKERS,
    plugins: Iterable[ServicePlugin] | None = None,
    auth: AuthConfig | None = None,
    on_event: ProgressCallback | None = None,
) -> RunResult:
    """Run all checks for ``scan`` and write raw artifacts under ``output_dir``.

    ``plugins=None`` uses the plugins shipped with Racon; pass a list to run
    custom plugins instead. ``auth=None`` uses the default ``anon`` tier.
    ``on_event`` can observe planned/started/finished scheduling events
    without changing the result.
    """
    if timeout <= 0:
        raise ValueError("timeout must be greater than 0")
    if workers < 1:
        raise ValueError("workers must be at least 1")

    run_dir = Path(output_dir)
    run_dir.mkdir(parents=True, exist_ok=True)

    plugin_list = list(default_plugins() if plugins is None else plugins)
    auth_config = auth if auth is not None else AuthConfig()
    jobs: list[_Job] = []
    for host in scan.hosts:
        for service in host.services:
            # The generic probe only makes sense for TCP; UDP open ports are
            # still listed in the inventory but are not probed in Stage 0.
            if service.protocol == "tcp":
                jobs.append(_Job(host, service, "generic-banner", _banner_check))
            for plugin in select_plugins(service, plugin_list):
                jobs.append(
                    _Job(
                        host,
                        service,
                        plugin.name or type(plugin).__name__,
                        _plugin_runner(plugin),
                    )
                )

    for job in jobs:
        _notify_progress(
            on_event, ProgressEvent("planned", _job_info(job))
        )

    def run_with_progress(job: _Job) -> _Outcome:
        info = _job_info(job)
        _notify_progress(on_event, ProgressEvent("started", info))
        outcome = _execute_job(job, run_dir, timeout, auth_config)
        _notify_progress(
            on_event,
            ProgressEvent(
                "finished",
                info,
                findings=len(outcome.findings),
                warnings=len(outcome.warnings),
            ),
        )
        return outcome

    outcomes: list[_Outcome] = []
    if jobs:
        with ThreadPoolExecutor(
            max_workers=min(workers, len(jobs)), thread_name_prefix="racon"
        ) as pool:
            futures = [
                pool.submit(run_with_progress, job)
                for job in jobs
            ]
            for future in as_completed(futures):
                outcomes.append(future.result())

    raw_findings: list[Finding] = []
    warnings: list[RunWarning] = []
    for outcome in outcomes:
        raw_findings.extend(outcome.findings)
        warnings.extend(outcome.warnings)

    warnings.sort(
        key=lambda warning: (
            warning.host,
            warning.port if warning.port is not None else -1,
            warning.protocol or "",
            warning.check,
            warning.message,
        )
    )
    findings = _sort_findings(_dedupe_findings(raw_findings))
    return RunResult(scan=scan, findings=findings, warnings=warnings)
