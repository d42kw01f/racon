"""Render the human-readable Markdown report from the JSON payload."""

from __future__ import annotations

from typing import Any, Mapping


def md_cell(value: Any) -> str:
    """One-line, pipe-escaped text for a Markdown table cell."""
    text = " ".join(str(value if value is not None else "").split())
    if not text:
        return "-"
    return text.replace("\\", "\\\\").replace("|", "\\|")


def inline_code(value: Any) -> str:
    """Wrap text in a code span with a safe backtick delimiter."""
    text = " ".join(str(value if value is not None else "").split())
    if not text:
        return "`(empty)`"
    ticks = "`"
    while ticks in text:
        ticks += "`"
    padding = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{ticks}{padding}{text}{padding}{ticks}"


def code_block(value: Any, language: str = "text") -> str:
    """Fenced code block with a fence longer than any run in the content."""
    text = str(value if value is not None else "").rstrip("\n")
    if not text.strip():
        text = "(empty)"
    fence = "```"
    while fence in text:
        fence += "`"
    return f"{fence}{language}\n{text}\n{fence}"


def service_version(service: Mapping[str, Any]) -> str:
    """Product and version for the host inventory table."""
    parts = [
        str(part) for part in (service.get("product"), service.get("version")) if part
    ]
    return " ".join(parts) if parts else "(not detected)"


def _warning_target(warning: Mapping[str, Any]) -> str:
    target = str(warning.get("host") or "")
    if warning.get("port") is not None:
        target += f":{warning['port']}"
        if warning.get("protocol"):
            target += f"/{warning['protocol']}"
    return target


def _render_scripts(lines: list[str], title: str, scripts: list[dict[str, Any]]) -> None:
    if not scripts:
        return
    lines.append(f"**{title}**")
    lines.append("")
    for script in scripts:
        lines.append(inline_code(script.get("id") or "(unnamed)"))
        lines.append("")
        lines.append(code_block(script.get("output") or ""))
        lines.append("")


def _render_host(lines: list[str], host: Mapping[str, Any]) -> None:
    lines.append(f"### {host['address']} ({host['status']})")
    lines.append("")
    if host.get("hostnames"):
        lines.append("- **Hostnames:** " + ", ".join(str(name) for name in host["hostnames"]))
    if host.get("addresses"):
        parts: list[str] = []
        for address in host["addresses"]:
            part = f"{address['addrtype']} {address['addr']}"
            if address.get("vendor"):
                part += f" ({address['vendor']})"
            parts.append(part)
        lines.append("- **Addresses:** " + "; ".join(parts))
    if host.get("os_matches"):
        lines.append("- **OS matches:** " + "; ".join(str(match) for match in host["os_matches"]))

    services = host.get("services") or []
    if services:
        lines.append("")
        lines.append("| Port | Proto | Service | Product / version |")
        lines.append("| ---: | --- | --- | --- |")
        for service in services:
            lines.append(
                "| {port} | {proto} | {name} | {version} |".format(
                    port=service["port"],
                    proto=md_cell(service.get("protocol")),
                    name=md_cell(service.get("name") or "unknown"),
                    version=md_cell(service_version(service)),
                )
            )
        lines.append("")
    else:
        lines.append("")
        lines.append("_No open ports in this scan._")
        lines.append("")

    _render_scripts(lines, "Host scripts (NSE)", host.get("scripts") or [])

    for service in services:
        lines.append(
            f"#### {service['port']}/{service['protocol']} - "
            f"{service.get('name') or 'unknown'}"
        )
        lines.append("")
        detail_lines: list[str] = []
        if service.get("product"):
            detail_lines.append(f"- **Product:** {service['product']}")
        if service.get("version"):
            detail_lines.append(f"- **Version:** {service['version']}")
        if service.get("extrainfo"):
            detail_lines.append(f"- **Extra info:** {service['extrainfo']}")
        if service.get("tunnel"):
            detail_lines.append(f"- **Tunnel:** {service['tunnel']}")
        if service.get("cpes"):
            detail_lines.append(
                "- **CPE:** " + ", ".join(inline_code(cpe) for cpe in service["cpes"])
            )
        if detail_lines:
            lines.extend(detail_lines)
            lines.append("")
        else:
            lines.append("_No service details were detected._")
            lines.append("")
        _render_scripts(lines, "NSE scripts", service.get("scripts") or [])


def _render_finding(lines: list[str], index: int, finding: Mapping[str, Any]) -> None:
    lines.append(
        f"### {index}. [{finding['severity']} - {finding['confidence']}] "
        f"{finding['title']}"
    )
    lines.append("")
    target = str(finding["host"])
    if finding.get("port") is not None:
        target += f":{finding['port']}"
    lines.append(f"- **Target:** {inline_code(target)}")
    lines.append(f"- **Service:** {inline_code(finding.get('service') or 'unknown')}")
    lines.append(f"- **Category:** {finding['category']}")
    lines.append(
        f"- **Severity:** {finding['severity']} - "
        f"**Confidence:** {finding['confidence']}"
    )
    lines.append(f"- **Finding ID:** {inline_code(finding['id'])}")
    if finding.get("cve"):
        lines.append("- **CVE:** " + ", ".join(str(cve) for cve in finding["cve"]))
    lines.append("")

    evidence_items = finding.get("evidence") or []
    if evidence_items:
        lines.append("**Evidence**")
        lines.append("")
        for evidence_index, evidence in enumerate(evidence_items, start=1):
            line = (
                f"**Evidence {evidence_index}** - source "
                f"{inline_code(evidence.get('source') or 'unknown')}"
            )
            if evidence.get("artifact"):
                line += f" - artifact {inline_code(evidence['artifact'])}"
            lines.append(line)
            lines.append("")
            lines.append(code_block(evidence.get("excerpt") or ""))
            lines.append("")
    else:
        lines.append("_No evidence recorded._")
        lines.append("")

    if finding.get("next_steps"):
        lines.append("**Next steps**")
        lines.append("")
        for step in finding["next_steps"]:
            lines.append(f"- {step}")
        lines.append("")


def render_markdown(payload: Mapping[str, Any]) -> str:
    """Render the Markdown report from the same payload as findings.json."""
    lines: list[str] = []
    scan = payload["scan"]
    summary = payload["summary"]

    lines.append("# Racon scan report")
    lines.append("")
    lines.append(f"- **Generated:** {payload['generated_at']}")
    lines.append(f"- **Source:** {inline_code(scan.get('source') or '')}")
    if scan.get("args"):
        lines.append(f"- **Scan args:** {inline_code(scan['args'])}")
    if scan.get("scanner_version"):
        lines.append(f"- **Scanner:** {scan['scanner_version']}")
    if scan.get("started"):
        lines.append(f"- **Scan started:** {scan['started']}")
    if scan.get("finished"):
        lines.append(f"- **Scan finished:** {scan['finished']}")
    lines.append(
        f"- **Totals:** {summary['hosts']} host(s) - "
        f"{summary['open_services']} open service(s) - "
        f"{summary['findings']} finding(s) - "
        f"{summary['warnings']} warning(s)"
    )
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append(
        "- **Severity:** "
        + ", ".join(f"{name}: {count}" for name, count in summary["by_severity"].items())
    )
    lines.append(
        "- **Confidence:** "
        + ", ".join(
            f"{name}: {count}" for name, count in summary["by_confidence"].items()
        )
    )
    lines.append("")

    parse_warnings = scan.get("parse_warnings") or []
    if parse_warnings:
        lines.append("**Parse warnings**")
        lines.append("")
        for warning in parse_warnings:
            lines.append(f"- {warning}")
        lines.append("")

    lines.append("## Hosts")
    lines.append("")
    hosts = payload.get("hosts") or []
    if not hosts:
        lines.append("_No hosts were found in the scan._")
        lines.append("")
    for host in hosts:
        _render_host(lines, host)

    lines.append("## Findings")
    lines.append("")
    findings = payload.get("findings") or []
    if not findings:
        lines.append(
            "_No findings. Stage 0 only reports banners observed from open TCP "
            "services as info-level findings._"
        )
        lines.append("")
    for index, finding in enumerate(findings, start=1):
        _render_finding(lines, index, finding)

    lines.append("## Warnings")
    lines.append("")
    warnings = payload.get("warnings") or []
    if warnings:
        for warning in warnings:
            lines.append(
                f"- {_warning_target(warning)} - "
                f"**{warning.get('check') or 'unknown'}**: "
                f"{md_cell(warning.get('message') or '')}"
            )
        lines.append("")
    else:
        lines.append("_No warnings._")
        lines.append("")

    lines.append("---")
    lines.append("")
    lines.append(
        f"_Generated by {payload['tool']['name']} {payload['tool']['version']}. "
        "Artifact paths are relative to the directory containing this report._"
    )
    return "\n".join(lines).rstrip("\n") + "\n"
