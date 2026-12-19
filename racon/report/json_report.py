"""Build the machine-readable findings document."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from .. import __version__
from ..models import Confidence, RunResult, Severity

SCHEMA_VERSION = 1


def _iso_utc(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return (
        value.astimezone(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def build_payload(
    result: RunResult, generated_at: datetime | None = None
) -> dict[str, Any]:
    """Return the JSON-serializable report for a finished run."""
    if generated_at is None:
        generated_at = datetime.now(timezone.utc)
    scan = result.scan

    by_severity = {severity.value: 0 for severity in Severity}
    by_confidence = {confidence.value: 0 for confidence in Confidence}
    for finding in result.findings:
        by_severity[finding.severity.value] += 1
        by_confidence[finding.confidence.value] += 1

    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "racon", "version": __version__},
        "generated_at": _iso_utc(generated_at),
        "scan": {
            "source": scan.source,
            "args": scan.args,
            "scanner_version": scan.scanner_version,
            "started": scan.started,
            "finished": scan.finished,
            "parse_warnings": list(scan.parse_warnings),
        },
        "summary": {
            "hosts": len(scan.hosts),
            "open_services": sum(len(host.services) for host in scan.hosts),
            "findings": len(result.findings),
            "warnings": len(result.warnings),
            "parse_warnings": len(scan.parse_warnings),
            "by_severity": by_severity,
            "by_confidence": by_confidence,
        },
        "hosts": [host.to_dict() for host in scan.hosts],
        "findings": [finding.to_dict() for finding in result.findings],
        "warnings": [warning.to_dict() for warning in result.warnings],
    }

