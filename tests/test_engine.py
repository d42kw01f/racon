import socket
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

import pytest

from racon.engine import run_scan
from racon.models import (
    Address,
    Category,
    Confidence,
    Evidence,
    Finding,
    Host,
    Scan,
    Service,
    Severity,
)
from racon.plugins.base import ServicePlugin


@contextmanager
def tcp_server(payload: bytes | None) -> Iterator[int]:
    """Local loopback server that sends an optional banner then holds the socket."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    server.settimeout(5)
    port = server.getsockname()[1]
    stop = threading.Event()

    def serve() -> None:
        try:
            conn, _ = server.accept()
        except OSError:
            return
        with conn:
            try:
                if payload is not None:
                    conn.sendall(payload)
                    conn.shutdown(socket.SHUT_WR)
                stop.wait(5)
            except OSError:
                pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        stop.set()
        try:
            server.close()
        except OSError:
            pass
        thread.join(timeout=2)


def closed_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def make_scan(port: int, *, name: str = "demo", protocol: str = "tcp") -> Scan:
    return Scan(
        source="synthetic",
        hosts=[
            Host(
                addresses=[Address("127.0.0.1", "ipv4")],
                hostnames=["local"],
                services=[Service(port=port, protocol=protocol, name=name)],
            )
        ],
    )


def test_banner_check_creates_info_finding_and_raw_artifact(
    workdir: Path,
) -> None:
    payload = b"220 demo FTP server ready\r\n"
    with tcp_server(payload) as port:
        result = run_scan(make_scan(port), workdir, timeout=1.0, workers=1)

    assert result.warnings == []
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.id == f"generic-banner:tcp:{port}"
    assert finding.host == "127.0.0.1"
    assert finding.port == port
    assert finding.protocol == "tcp"
    assert finding.service == "demo"
    assert finding.title == "Service banner disclosed"
    assert finding.severity is Severity.INFO
    assert finding.confidence is Confidence.CONFIRMED
    assert finding.category is Category.INFO
    assert finding.cve == []
    assert finding.next_steps == []

    assert len(finding.evidence) == 1
    evidence = finding.evidence[0]
    assert evidence.source == "generic-banner"
    assert evidence.excerpt == "220 demo FTP server ready"
    assert evidence.artifact == f"raw/127.0.0.1/tcp{port}/banner.txt"

    artifact = workdir / evidence.artifact
    text = artifact.read_text(encoding="utf-8")
    assert "# status: ok" in text
    assert "# target: 127.0.0.1:%d/tcp" % port in text
    assert "220 demo FTP server ready" in text


def test_no_banner_is_not_a_warning(workdir: Path) -> None:
    with tcp_server(None) as port:
        result = run_scan(make_scan(port), workdir, timeout=0.2, workers=1)

    assert result.findings == []
    assert result.warnings == []
    artifact = workdir / "raw" / "127.0.0.1" / f"tcp{port}" / "banner.txt"
    text = artifact.read_text(encoding="utf-8")
    assert "# status: no data" in text
    assert "no banner received" in text


def test_connection_error_becomes_warning_and_is_saved(workdir: Path) -> None:
    port = closed_port()
    result = run_scan(make_scan(port), workdir, timeout=0.5, workers=1)

    assert result.findings == []
    assert len(result.warnings) == 1
    warning = result.warnings[0]
    assert warning.host == "127.0.0.1"
    assert warning.port == port
    assert warning.protocol == "tcp"
    assert warning.check == "generic-banner"
    assert warning.message

    artifact = workdir / "raw" / "127.0.0.1" / f"tcp{port}" / "banner.txt"
    text = artifact.read_text(encoding="utf-8")
    assert "# status: error" in text
    assert "# error:" in text


def test_udp_services_are_listed_but_not_probed(workdir: Path) -> None:
    result = run_scan(
        make_scan(5353, name="syslog", protocol="udp"),
        workdir,
        timeout=0.1,
        workers=1,
    )
    assert result.scan.hosts[0].services[0].protocol == "udp"
    assert result.findings == []
    assert result.warnings == []
    assert not (workdir / "raw").exists()


class DemoPlugin(ServicePlugin):
    name = "demo-check"
    service_names = frozenset({"demo"})

    def run(self, host, service, ctx):
        artifact = ctx.save_artifact("demo.txt", "raw demo output\n")
        ctx.warn("partial failure")
        return [
            Finding(
                id="demo:test",
                host=host.address,
                port=service.port,
                protocol=service.protocol,
                service=service.name,
                title="Demo finding",
                category=Category.MISCONFIG,
                severity=Severity.HIGH,
                confidence=Confidence.LIKELY,
                evidence=[
                    Evidence("demo-check", "raw demo output", artifact=artifact)
                ],
                next_steps=["Verify manually"],
            )
        ]


def test_plugin_findings_and_warnings_are_collected(workdir: Path) -> None:
    result = run_scan(
        make_scan(9999, protocol="udp"),
        workdir,
        timeout=1.0,
        workers=1,
        plugins=[DemoPlugin()],
    )
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.title == "Demo finding"
    assert finding.severity is Severity.HIGH
    assert finding.confidence is Confidence.LIKELY
    assert finding.next_steps == ["Verify manually"]
    assert finding.evidence[0].artifact == "raw/127.0.0.1/udp9999/demo.txt"
    assert (workdir / finding.evidence[0].artifact).read_text(
        encoding="utf-8"
    ) == "raw demo output\n"

    assert len(result.warnings) == 1
    warning = result.warnings[0]
    assert warning.check == "demo-check"
    assert warning.message == "partial failure"
    assert warning.port == 9999


class BrokenPlugin(ServicePlugin):
    name = "broken-check"
    service_names = frozenset({"demo"})

    def run(self, host, service, ctx):
        raise RuntimeError("boom")


class BadReturnPlugin(ServicePlugin):
    name = "bad-return"
    service_names = frozenset({"demo"})

    def run(self, host, service, ctx):
        return ["this is not a Finding"]  # type: ignore[list-item]


def test_plugin_exception_becomes_warning_not_crash(workdir: Path) -> None:
    result = run_scan(
        make_scan(9999, protocol="udp"),
        workdir,
        timeout=1.0,
        workers=1,
        plugins=[BrokenPlugin()],
    )
    assert result.findings == []
    assert len(result.warnings) == 1
    warning = result.warnings[0]
    assert warning.check == "broken-check"
    assert "RuntimeError: boom" in warning.message
    assert "check failed" in warning.message


def test_plugin_bad_return_type_becomes_warning(workdir: Path) -> None:
    result = run_scan(
        make_scan(9999, protocol="udp"),
        workdir,
        timeout=1.0,
        workers=1,
        plugins=[BadReturnPlugin()],
    )
    assert result.findings == []
    assert len(result.warnings) == 1
    assert "expected Finding" in result.warnings[0].message


class LowDuplicate(ServicePlugin):
    name = "low-dup"
    service_names = frozenset({"demo"})

    def run(self, host, service, ctx):
        return [
            Finding(
                id="same-issue",
                host=host.address,
                port=service.port,
                protocol=service.protocol,
                title="Same issue",
                severity=Severity.LOW,
                confidence=Confidence.LIKELY,
                evidence=[Evidence("source-a", "one")],
                cve=["CVE-2026-0001"],
            )
        ]


class HighDuplicate(ServicePlugin):
    name = "high-dup"
    service_names = frozenset({"demo"})

    def run(self, host, service, ctx):
        return [
            Finding(
                id="same-issue",
                host=host.address,
                port=service.port,
                protocol=service.protocol,
                title="Same issue",
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                evidence=[Evidence("source-b", "two"), Evidence("source-a", "one")],
                next_steps=["Try the thing"],
            )
        ]


class OtherFinding(ServicePlugin):
    name = "other"
    service_names = frozenset({"demo"})

    def run(self, host, service, ctx):
        return [
            Finding(
                id="other-issue",
                host=host.address,
                port=service.port,
                protocol=service.protocol,
                title="Other finding",
                severity=Severity.INFO,
            )
        ]


def test_findings_are_deduped_merged_and_sorted(workdir: Path) -> None:
    result = run_scan(
        make_scan(9999, protocol="udp"),
        workdir,
        timeout=1.0,
        workers=3,
        plugins=[LowDuplicate(), OtherFinding(), HighDuplicate()],
    )

    assert [finding.title for finding in result.findings] == [
        "Same issue",
        "Other finding",
    ]
    merged = result.findings[0]
    assert merged.severity is Severity.HIGH
    assert merged.confidence is Confidence.CONFIRMED
    assert {evidence.source for evidence in merged.evidence} == {
        "source-a",
        "source-b",
    }
    assert len(merged.evidence) == 2
    assert merged.cve == ["CVE-2026-0001"]
    assert merged.next_steps == ["Try the thing"]
    assert merged.service is None  # not supplied by these test plugins


def test_run_scan_validates_options(workdir: Path) -> None:
    with pytest.raises(ValueError, match="timeout"):
        run_scan(Scan(), workdir, timeout=0, workers=1)
    with pytest.raises(ValueError, match="workers"):
        run_scan(Scan(), workdir, timeout=1, workers=0)


def test_empty_scan_creates_no_findings_or_warnings(workdir: Path) -> None:
    result = run_scan(Scan(), workdir, timeout=1, workers=1)
    assert result.findings == []
    assert result.warnings == []
    assert (workdir).is_dir()


def test_run_scan_emits_progress_events(workdir: Path) -> None:
    events = []

    class ProgressPlugin(ServicePlugin):
        name = "progress-demo"
        service_names = frozenset({"progress-demo"})

        def run(self, host, service, ctx):
            return []

    result = run_scan(
        make_scan(9999, name="progress-demo", protocol="udp"),
        workdir,
        timeout=0.2,
        workers=1,
        plugins=[ProgressPlugin()],
        on_event=events.append,
    )
    assert result.findings == []
    assert [event.phase for event in events] == [
        "planned",
        "started",
        "finished",
    ]
    assert events[0].job.host == "127.0.0.1"
    assert events[0].job.port == 9999
    assert events[0].job.protocol == "udp"
    assert events[0].job.service == "progress-demo"
    assert events[0].job.check == "progress-demo"
    assert events[-1].findings == 0
    assert events[-1].warnings == 0


def test_progress_callback_errors_are_ignored(workdir: Path) -> None:
    def broken(event):
        raise RuntimeError("ui bug")

    class ProgressPlugin(ServicePlugin):
        name = "progress-demo"
        service_names = frozenset({"progress-demo"})

        def run(self, host, service, ctx):
            return []

    result = run_scan(
        make_scan(9999, name="progress-demo", protocol="udp"),
        workdir,
        timeout=0.2,
        workers=1,
        plugins=[ProgressPlugin()],
        on_event=broken,
    )
    assert result.findings == []
