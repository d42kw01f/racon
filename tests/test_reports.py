import json
from datetime import datetime, timezone
from pathlib import Path

from racon import __version__
from racon.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    RunResult,
    RunWarning,
    Severity,
)
from racon.nmap import parse_nmap_xml
from racon.report import build_payload, render_html, render_markdown, write_reports

FIXTURES = Path(__file__).parent / "fixtures"
FIXED_TIME = datetime(2026, 12, 18, 10, 30, 0, tzinfo=timezone.utc)


def sample_result() -> RunResult:
    scan = parse_nmap_xml(FIXTURES / "sample_scan.xml")
    findings = [
        Finding(
            id="ftp-anon:ftp:21",
            host="10.10.10.5",
            port=21,
            protocol="tcp",
            service="ftp",
            title="Anonymous FTP login allowed",
            category=Category.AUTH,
            severity=Severity.HIGH,
            confidence=Confidence.CONFIRMED,
            evidence=[
                Evidence(
                    source="nmap-xml:nse:ftp-anon",
                    excerpt="Anonymous FTP login allowed (FTP code 230)",
                    artifact="raw/10.10.10.5/tcp21/ftp-anon.txt",
                )
            ],
            next_steps=["List the FTP root and look for readable files."],
        ),
        Finding(
            id="generic-banner:tcp:21",
            host="10.10.10.5",
            port=21,
            protocol="tcp",
            service="ftp",
            title="Service banner disclosed",
            category=Category.INFO,
            severity=Severity.INFO,
            confidence=Confidence.CONFIRMED,
            evidence=[
                Evidence(
                    source="generic-banner",
                    excerpt="220 (vsFTPd 3.0.3)",
                    artifact="raw/10.10.10.5/tcp21/banner.txt",
                )
            ],
        ),
    ]
    warnings = [
        RunWarning(
            host="10.10.10.5",
            port=8083,
            protocol="tcp",
            check="generic-banner",
            message="TimeoutError: timed out",
        )
    ]
    return RunResult(scan=scan, findings=findings, warnings=warnings)


def test_payload_contains_inventory_findings_summary_and_warnings():
    payload = build_payload(sample_result(), FIXED_TIME)

    assert payload["schema_version"] == 1
    assert payload["tool"] == {"name": "racon", "version": __version__}
    assert payload["generated_at"] == "2026-12-18T10:30:00Z"

    assert payload["summary"]["hosts"] == 3
    assert payload["summary"]["open_services"] == 7
    assert payload["summary"]["findings"] == 2
    assert payload["summary"]["warnings"] == 1
    assert payload["summary"]["by_severity"] == {
        "high": 1,
        "medium": 0,
        "low": 0,
        "info": 1,
    }
    assert payload["summary"]["by_confidence"] == {
        "confirmed": 2,
        "likely": 0,
        "version_match": 0,
    }

    assert [host["address"] for host in payload["hosts"]] == [
        "10.10.10.5",
        "10.10.10.6",
        "10.10.10.7",
    ]
    ftp = payload["hosts"][0]["services"][0]
    assert ftp["name"] == "ftp"
    assert ftp["scripts"][0]["id"] == "ftp-anon"
    assert "Anonymous FTP login allowed" in ftp["scripts"][0]["output"]
    assert payload["hosts"][1]["services"][2]["protocol"] == "udp"
    assert payload["hosts"][1]["scripts"][0]["id"] == "smb2-time"

    assert payload["findings"][0]["severity"] == "high"
    assert payload["findings"][0]["confidence"] == "confirmed"
    assert payload["findings"][0]["category"] == "auth"
    assert payload["findings"][0]["evidence"][0]["artifact"] == (
        "raw/10.10.10.5/tcp21/ftp-anon.txt"
    )
    assert payload["warnings"][0]["check"] == "generic-banner"

    # The whole payload must be JSON serializable.
    json.dumps(payload)


def test_write_reports_writes_json_markdown_and_html(workdir: Path):
    json_path, md_path, html_path = write_reports(
        sample_result(), workdir, FIXED_TIME
    )
    assert json_path == workdir / "findings.json"
    assert md_path == workdir / "report.md"
    assert html_path == workdir / "report.html"
    assert json_path.exists() and md_path.exists() and html_path.exists()

    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["generated_at"] == "2026-12-18T10:30:00Z"
    assert data["summary"]["findings"] == 2
    assert "\r\n" not in md_path.read_text(encoding="utf-8", newline="")

    markdown = md_path.read_text(encoding="utf-8")
    assert markdown.startswith("# Racon scan report\n")
    assert "**Generated:** 2026-12-18T10:30:00Z" in markdown
    assert "**Totals:** 3 host(s) - 7 open service(s) - 2 finding(s) - 1 warning(s)" in markdown
    assert "high: 1, medium: 0, low: 0, info: 1" in markdown
    assert "### 10.10.10.5 (up)" in markdown
    assert "| 21 | tcp | ftp | vsftpd 2.3.4 |" in markdown
    assert "| 8083 | tcp | unknown | (not detected) |" in markdown
    assert "#### 21/tcp - ftp" in markdown
    assert "**Product:** vsftpd" in markdown
    assert "ftp-anon" in markdown
    assert "Anonymous FTP login allowed" in markdown
    assert "### 1. [high - confirmed] Anonymous FTP login allowed" in markdown
    assert "### 2. [info - confirmed] Service banner disclosed" in markdown
    assert "**Next steps**" in markdown
    assert "**Target:** `10.10.10.5:21`" in markdown
    assert "TimeoutError: timed out" in markdown
    assert "No hosts were found" not in markdown

    html = html_path.read_text(encoding="utf-8")
    assert html.startswith("<!DOCTYPE html>")
    assert "%%PAYLOAD%%" not in html
    assert '<script id="racon-data" type="application/json">' in html
    assert "Anonymous FTP login allowed" in html
    assert "10.10.10.5" in html
    assert 'id="inspector"' in html
    assert 'id="graph"' in html


def test_html_report_embeds_parseable_payload():
    import re

    payload = build_payload(sample_result(), FIXED_TIME)
    html = render_html(payload)
    match = re.search(
        r'<script id="racon-data" type="application/json">(.*?)</script>',
        html,
        re.S,
    )
    assert match is not None
    assert json.loads(match.group(1)) == payload
    assert not re.search(r'(?:src|href)=["\']https?://', html)


def test_html_report_escapes_payload_script_breakout():
    result = sample_result()
    result.findings[0].title = '</script><script>alert("x")</script>'
    html = render_html(build_payload(result, FIXED_TIME))
    assert "</script><script>alert" not in html
    assert "\\u003c/script\\u003e\\u003cscript\\u003e" in html


def test_html_report_handles_empty_scan():
    payload = build_payload(
        RunResult(scan=parse_nmap_xml(FIXTURES / "empty_scan.xml")),
        FIXED_TIME,
    )
    html = render_html(payload)
    assert '<script id="racon-data" type="application/json">' in html
    assert '"hosts":[]' in html.replace(" ", "")
    assert 'id="graph-empty"' in html


def test_html_report_has_theme_toggle_and_light_theme():
    html = render_html(build_payload(sample_result(), FIXED_TIME))
    assert '<html lang="en" data-theme="dark">' in html
    assert 'id="theme-toggle"' in html
    assert 'id="theme-label"' in html
    assert "racon-theme" in html
    assert 'html[data-theme="light"] { filter: invert(0.92) hue-rotate(180deg)' in html


def test_markdown_handles_empty_scan():
    payload = build_payload(RunResult(scan=parse_nmap_xml(FIXTURES / "empty_scan.xml")), FIXED_TIME)
    markdown = render_markdown(payload)
    assert "_No hosts were found in the scan._" in markdown
    assert "_No findings." in markdown
    assert "_No warnings._" in markdown
    assert "**Totals:** 0 host(s) - 0 open service(s) - 0 finding(s) - 0 warning(s)" in markdown


def test_markdown_escapes_table_cells():
    result = sample_result()
    result.scan.hosts[0].services[0].product = "weird|product\nname"
    result.scan.hosts[0].services[0].version = None
    payload = build_payload(result, FIXED_TIME)
    markdown = render_markdown(payload)
    assert "| 21 | tcp | ftp | weird\\|product name |" in markdown
    # The JSON keeps the raw value.
    assert payload["hosts"][0]["services"][0]["product"] == "weird|product\nname"


def test_markdown_code_fence_escapes_backticks():
    result = sample_result()
    result.findings[1].evidence[0] = Evidence(
        source="generic-banner", excerpt="```evil```", artifact=None
    )
    markdown = render_markdown(build_payload(result, FIXED_TIME))
    assert "````text\n```evil```\n````" in markdown
