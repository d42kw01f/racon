import socket
from pathlib import Path

from racon.models import (
    Address,
    Category,
    Confidence,
    Host,
    Service,
    Severity,
)
from racon.plugins import default_plugins
from racon.plugins.base import CheckContext
from racon.plugins.dns import DnsPlugin
from dns_helpers import dns_server


def run_dns(
    host: Host,
    workdir: Path,
    *,
    plugin: DnsPlugin | None = None,
    service_index: int = 0,
    timeout: float = 1.0,
):
    plugin = plugin or DnsPlugin(domain="lab.test")
    service = host.services[service_index]
    ctx = CheckContext(
        host=host,
        service=service,
        timeout=timeout,
        run_dir=workdir,
        artifact_dir=workdir
        / "raw"
        / (host.address or "unknown")
        / f"{service.protocol}{service.port}",
    )
    return plugin.run(host, service, ctx), ctx


def make_host(port: int, *, protocol: str = "udp", hostnames=(), both: bool = False) -> Host:
    services = [Service(port=port, protocol=protocol, name="domain")]
    if both:
        other = "tcp" if protocol == "udp" else "udp"
        services.append(Service(port=port, protocol=other, name="domain"))
    return Host(
        addresses=[Address("127.0.0.1", "ipv4")],
        hostnames=list(hostnames),
        services=services,
    )


def by_id(findings) -> dict:
    return {finding.id: finding for finding in findings}


def test_dns_plugin_is_registered():
    assert {"ftp", "smb", "dns"} <= {plugin.name for plugin in default_plugins()}


def test_dns_version_records_recursion_and_zone_transfer(workdir: Path):
    with dns_server(version="9.9.9-test", recursion=True, allow_axfr=True) as port:
        host = make_host(port)
        findings, ctx = run_dns(host, workdir, plugin=DnsPlugin(domain="lab.test"))
    found = by_id(findings)

    version = found["dns-version-disclosed"]
    assert version.severity is Severity.INFO
    assert version.confidence is Confidence.CONFIRMED
    assert "9.9.9-test" in version.evidence[0].excerpt
    assert version.evidence[0].artifact == f"raw/127.0.0.1/udp{port}/dns-version.txt"

    recursion = found["dns-recursion-enabled"]
    assert recursion.severity is Severity.MEDIUM
    assert recursion.category is Category.MISCONFIG
    assert recursion.confidence is Confidence.CONFIRMED
    assert "example.com" in recursion.evidence[0].excerpt
    assert recursion.evidence[0].artifact == f"raw/127.0.0.1/udp{port}/dns-recursion.txt"

    records = found["dns-records:lab.test"]
    assert records.severity is Severity.INFO
    assert "10.0.0.10" in records.evidence[0].excerpt
    assert "mail.lab.test" in records.evidence[0].excerpt
    assert records.evidence[0].artifact == f"raw/127.0.0.1/udp{port}/dns-records.txt"
    records_text = (workdir / records.evidence[0].artifact).read_text(encoding="utf-8")
    for needle in ("lab.test. 300 IN NS", "lab.test. 300 IN SOA", "lab.test. 300 IN A ", "lab.test. 300 IN AAAA", "lab.test. 300 IN MX", "lab.test. 300 IN TXT"):
        assert needle in records_text

    axfr = found["dns-zone-transfer:lab.test"]
    assert axfr.title == "DNS zone transfer allowed for lab.test"
    assert axfr.severity is Severity.HIGH
    assert axfr.confidence is Confidence.CONFIRMED
    assert axfr.category is Category.EXPOSURE
    assert "www.lab.test." in axfr.evidence[0].excerpt
    artifact = axfr.evidence[0].artifact
    assert artifact == f"raw/127.0.0.1/udp{port}/dns-axfr-lab.test.txt"
    axfr_text = (workdir / artifact).read_text(encoding="utf-8")
    assert "www.lab.test. 300 IN A 10.0.0.11" in axfr_text
    assert "mail.lab.test." in axfr_text
    assert ctx.warnings == []


def test_dns_recursion_disabled_and_no_version(workdir: Path):
    with dns_server(version=None, recursion=False, allow_axfr=False) as port:
        host = make_host(port)
        findings, ctx = run_dns(host, workdir, plugin=DnsPlugin())
    assert findings == []
    assert ctx.warnings == []
    raw = workdir / "raw" / "127.0.0.1" / f"udp{port}"
    assert (raw / "dns-version.txt").is_file()
    assert (raw / "dns-recursion.txt").is_file()


def test_dns_deep_without_domain_warns_but_still_runs_safe_checks(workdir: Path):
    with dns_server(version="9.9.9-test", recursion=True, allow_axfr=True) as port:
        host = make_host(port)
        findings, ctx = run_dns(
            host, workdir, plugin=DnsPlugin(deep=True)
        )
    found = by_id(findings)
    assert "dns-version-disclosed" in found
    assert "dns-recursion-enabled" in found
    assert "dns-zone-transfer:lab.test" not in found
    assert len(ctx.warnings) == 1
    assert "--dns-domain" in ctx.warnings[0]


def test_dns_domains_can_be_derived_from_hostnames(workdir: Path):
    with dns_server(version="9.9.9-test", recursion=False, allow_axfr=False) as port:
        host = make_host(port, hostnames=["dc01.lab.test"])
        findings, ctx = run_dns(
            host, workdir, plugin=DnsPlugin(deep=True)
        )
    found = by_id(findings)
    assert "dns-records:lab.test" in found
    assert "dns-records:dc01.lab.test" not in found
    assert "dns-zone-transfer:lab.test" not in found
    log = (workdir / "raw" / "127.0.0.1" / f"udp{port}" / "dns-axfr-log.txt").read_text(
        encoding="utf-8"
    )
    assert "AXFR failed" in log
    assert ctx.warnings == []


def test_dns_tcp_service_is_processed_once_per_host(workdir: Path):
    with dns_server(version=None, recursion=False, allow_axfr=False) as port:
        host = make_host(port, protocol="udp", both=True)
        assert [s.protocol for s in host.services] == ["udp", "tcp"]
        udp_findings, _ = run_dns(
            host, workdir / "udp", plugin=DnsPlugin(domain="lab.test"), service_index=0
        )
        tcp_findings, _ = run_dns(
            host, workdir / "tcp", plugin=DnsPlugin(domain="lab.test"), service_index=1
        )
    assert udp_findings == []
    assert "dns-records:lab.test" in by_id(tcp_findings)


def test_dns_queries_against_closed_port_do_not_crash(workdir: Path):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    host = make_host(port)
    findings, ctx = run_dns(
        host, workdir, plugin=DnsPlugin(), timeout=0.2
    )
    assert findings == []
    assert ctx.warnings == []
    raw = workdir / "raw" / "127.0.0.1" / f"udp{port}"
    assert (raw / "dns-version.txt").is_file()
    assert (raw / "dns-recursion.txt").is_file()
