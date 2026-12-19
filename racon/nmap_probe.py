"""Optional live FTP identification with Nmap.

This is the only place Racon runs Nmap itself: a single-target, single-port
service-detection probe for TCP/21, for when the user has a target but not
an existing scan file.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .models import Scan
from .nmap import NmapParseError, parse_nmap_xml_bytes

DEFAULT_NMAP_TIMEOUT = 120.0
_TARGET_RE = re.compile(r"[A-Za-z0-9:][A-Za-z0-9._:-]*")


class NmapProbeError(RuntimeError):
    """The optional live Nmap FTP probe could not be completed."""


@dataclass(frozen=True)
class FtpProbeResult:
    scan: Scan
    xml_path: Path
    command: tuple[str, ...]


def validate_target(target: str) -> str:
    """Accept one IP address or hostname; reject options, ranges and spaces."""
    candidate = (target or "").strip()
    if not candidate or _TARGET_RE.fullmatch(candidate) is None:
        raise ValueError(
            f"invalid target {target!r}: pass a single IP address or hostname"
        )
    return candidate


def build_ftp_probe_command(nmap_path: str, target: str) -> list[str]:
    return [nmap_path, "-Pn", "-sV", "-p", "21", "-oX", "-", target]


def probe_ftp_target(
    target: str,
    output_dir: str | Path,
    *,
    timeout: float = DEFAULT_NMAP_TIMEOUT,
    nmap_path: str | None = None,
    runner: Callable[..., subprocess.CompletedProcess] | None = None,
) -> FtpProbeResult:
    """Run Nmap against one target's TCP/21 and return the parsed scan.

    The raw Nmap XML is saved as ``output_dir/nmap-ftp.xml``.
    """
    target = validate_target(target)
    if timeout <= 0:
        raise ValueError("timeout must be greater than 0")
    executable = nmap_path or shutil.which("nmap")
    if not executable:
        raise NmapProbeError(
            "nmap was not found on PATH; install nmap or provide an Nmap XML scan"
        )
    command = build_ftp_probe_command(executable, target)
    run = runner or subprocess.run
    try:
        completed = run(
            command, capture_output=True, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired as exc:
        raise NmapProbeError(
            f"nmap FTP probe timed out after {timeout:g}s"
        ) from exc
    except OSError as exc:
        raise NmapProbeError(f"could not run nmap: {exc}") from exc

    stdout = completed.stdout or b""
    stderr = completed.stderr or b""
    if isinstance(stdout, str):
        stdout = stdout.encode("utf-8")
    if isinstance(stderr, str):
        stderr = stderr.encode("utf-8", errors="replace")

    if completed.returncode != 0:
        detail = " ".join(
            stderr.decode("utf-8", errors="replace").split()
        )
        if len(detail) > 500:
            detail = detail[-500:]
        raise NmapProbeError(
            f"nmap exited with code {completed.returncode}"
            + (f": {detail}" if detail else "")
        )
    if not stdout.strip():
        raise NmapProbeError("nmap returned no XML output")

    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    xml_path = out_dir / "nmap-ftp.xml"
    xml_path.write_bytes(stdout)
    try:
        scan = parse_nmap_xml_bytes(
            stdout, source=f"nmap -Pn -sV -p 21 -oX - {target}"
        )
    except NmapParseError as exc:
        raise NmapProbeError(f"could not parse nmap output: {exc}") from exc
    return FtpProbeResult(scan=scan, xml_path=xml_path, command=tuple(command))
