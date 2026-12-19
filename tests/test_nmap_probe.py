import subprocess
from pathlib import Path

import pytest

from racon.nmap_probe import (
    NmapProbeError,
    build_ftp_probe_command,
    probe_ftp_target,
    validate_target,
)

SAMPLE_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -Pn -sV -p 21 -oX - 192.0.2.10" start="1766044800" startstr="Thu Dec 18 18:00:00 2026" version="7.95" xmloutputversion="1.05">
<host starttime="1766044800" endtime="1766044801">
<status state="up" reason="user-set"/>
<address addr="192.0.2.10" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="21"><state state="open" reason="syn-ack"/><service name="ftp" product="vsftpd" version="3.0.3" method="probed" conf="10"/></port>
</ports>
</host>
<runstats><finished time="1766044801" timestr="Thu Dec 18 18:00:01 2026" elapsed="1.00" summary="Nmap done" exit="success"/><hosts up="1" down="0" total="1"/></runstats>
</nmaprun>
"""


def fake_runner(calls: list, returncode: int = 0, stdout: bytes = SAMPLE_XML, stderr: bytes = b""):
    def run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(
            command, returncode, stdout=stdout, stderr=stderr
        )

    return run


@pytest.mark.parametrize(
    "target", ["192.0.2.10", "10.10.10.5", "demo.local", "host-name_1", "::1"]
)
def test_validate_target_accepts_single_hosts(target):
    assert validate_target(target) == target


@pytest.mark.parametrize(
    "target", ["", "   ", "-oX", "10.0.0.0/24", "10.0.0.5;id", "two words"]
)
def test_validate_target_rejects_non_hosts(target):
    with pytest.raises(ValueError, match="invalid target"):
        validate_target(target)


def test_probe_command_is_fixed_ftp_port_service_detection():
    assert build_ftp_probe_command("/usr/bin/nmap", "192.0.2.10") == [
        "/usr/bin/nmap",
        "-Pn",
        "-sV",
        "-p",
        "21",
        "-oX",
        "-",
        "192.0.2.10",
    ]


def test_probe_runs_nmap_saves_raw_xml_and_parses_it(workdir: Path):
    calls: list = []
    probe = probe_ftp_target(
        "192.0.2.10",
        workdir,
        timeout=30,
        nmap_path="/usr/bin/nmap",
        runner=fake_runner(calls),
    )

    assert len(calls) == 1
    command, kwargs = calls[0]
    assert command == [
        "/usr/bin/nmap",
        "-Pn",
        "-sV",
        "-p",
        "21",
        "-oX",
        "-",
        "192.0.2.10",
    ]
    assert kwargs == {"capture_output": True, "timeout": 30, "check": False}

    assert probe.xml_path == workdir / "nmap-ftp.xml"
    assert probe.xml_path.read_bytes() == SAMPLE_XML
    assert probe.command == tuple(command)
    assert probe.scan.source == "nmap -Pn -sV -p 21 -oX - 192.0.2.10"
    service = probe.scan.hosts[0].services[0]
    assert service.port == 21
    assert service.name == "ftp"
    assert service.product == "vsftpd"
    assert service.version == "3.0.3"


def test_probe_finds_nmap_on_path(workdir: Path, monkeypatch):
    monkeypatch.setattr(
        "racon.nmap_probe.shutil.which", lambda name: "/opt/tools/nmap"
    )
    calls: list = []
    probe_ftp_target(
        "192.0.2.10",
        workdir,
        timeout=10,
        runner=fake_runner(calls),
    )
    assert calls[0][0][0] == "/opt/tools/nmap"


def test_probe_reports_missing_nmap(workdir: Path, monkeypatch):
    monkeypatch.setattr("racon.nmap_probe.shutil.which", lambda name: None)
    with pytest.raises(NmapProbeError, match="not found on PATH"):
        probe_ftp_target("192.0.2.10", workdir)
    assert not (workdir / "nmap-ftp.xml").exists()


def test_probe_reports_nmap_failure(workdir: Path):
    calls: list = []
    with pytest.raises(NmapProbeError, match="exited with code 1") as excinfo:
        probe_ftp_target(
            "192.0.2.10",
            workdir,
            nmap_path="nmap",
            runner=fake_runner(
                calls, returncode=1, stdout=b"", stderr=b"Failed to open device eth0\n"
            ),
        )
    assert "Failed to open device eth0" in str(excinfo.value)
    assert not (workdir / "nmap-ftp.xml").exists()


def test_probe_reports_timeout(workdir: Path):
    def run(command, **kwargs):
        raise subprocess.TimeoutExpired(command, kwargs["timeout"])

    with pytest.raises(NmapProbeError, match="timed out"):
        probe_ftp_target(
            "192.0.2.10", workdir, timeout=3, nmap_path="nmap", runner=run
        )


def test_probe_reports_empty_output(workdir: Path):
    calls: list = []
    with pytest.raises(NmapProbeError, match="no XML output"):
        probe_ftp_target(
            "192.0.2.10",
            workdir,
            nmap_path="nmap",
            runner=fake_runner(calls, stdout=b"", stderr=b"some warning"),
        )


def test_probe_wraps_invalid_xml(workdir: Path):
    calls: list = []
    with pytest.raises(NmapProbeError, match="could not parse nmap output"):
        probe_ftp_target(
            "192.0.2.10",
            workdir,
            nmap_path="nmap",
            runner=fake_runner(calls, stdout=b"<not-nmap/>", stderr=b""),
        )
    # The raw output is kept for debugging even when parsing fails.
    assert (workdir / "nmap-ftp.xml").read_bytes() == b"<not-nmap/>"
