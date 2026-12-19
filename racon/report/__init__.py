"""Report generation: findings.json, report.md and the interactive report.html."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from ..models import RunResult
from .html_report import render_html
from .json_report import build_payload
from .markdown import render_markdown

__all__ = ["build_payload", "render_html", "render_markdown", "write_reports"]


def write_reports(
    result: RunResult,
    output_dir: str | Path,
    generated_at: datetime | None = None,
) -> tuple[Path, Path, Path]:
    """Write ``findings.json``, ``report.md`` and ``report.html``; return their paths."""
    if generated_at is None:
        generated_at = datetime.now(timezone.utc)
    payload = build_payload(result, generated_at)
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)

    json_path = output / "findings.json"
    markdown_path = output / "report.md"
    html_path = output / "report.html"
    json_text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    markdown_text = render_markdown(payload)
    html_text = render_html(payload)
    json_path.write_bytes(json_text.encode("utf-8"))
    markdown_path.write_bytes(markdown_text.encode("utf-8"))
    html_path.write_bytes(html_text.encode("utf-8"))
    return json_path, markdown_path, html_path
