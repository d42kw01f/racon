from pathlib import Path

import pytest

from racon.models import Address, Host
from racon.nmap import NmapParseError, parse_nmap_xml, parse_nmap_xml_bytes

FIXTURES = Path(__file__).parent / "fixtures"


def test_parse_sample_scan_metadata_and_hosts():
    scan = parse_nmap_xml(FIXTURES / "sample_scan.xml")

    assert scan.source == str(FIXTURES / "sample_scan.xml")
    assert scan.args is not None and "nmap -sV -sC" in scan.args
    assert scan.scanner_version == "7.95"
    assert scan.started == "Thu Dec 18 09:00:00 2026"
    assert scan.finished == "Thu Dec 18 09:00:30 2026"
    assert scan.parse_warnings == []

    assert [host.address for host in scan.hosts] == [
        "10.10.10.5",
        "10.10.10.6",
        "10.10.10.7",
    ]
    assert [host.status for host in scan.hosts] == ["up", "up", "down"]
    assert [host.hostnames for host in scan.hosts] == [
        ["ftp-lab.local"],
        ["web-lab.local", "web-lab"],
        [],
    ]


def test_host_addresses_and_os_matches():
    scan = parse_nmap_xml(FIXTURES / "sample_scan.xml")
    first = scan.hosts[0]

    assert len(first.addresses) == 2
    assert first.addresses[0] == Address("10.10.10.5", "ipv4", None)
    assert first.addresses[1].addrtype == "mac"
    assert first.addresses[1].vendor == "VMware"
    assert first.os_matches == ["Linux 4.15 - 5.8"]
    assert scan.hosts[1].os_matches == ["Linux 5.4 - 5.15"]


def test_only_open_ports_become_services():
    scan = parse_nmap_xml(FIXTURES / "sample_scan.xml")
    first = scan.hosts[0]

    # 23 is closed and 445 is filtered, so neither is a service.
    assert [(service.port, service.protocol) for service in first.services] == [
        (21, "tcp"),
        (22, "tcp"),
        (80, "tcp"),
        (8083, "tcp"),
    ]
    second = scan.hosts[1]
    assert [(service.port, service.protocol) for service in second.services] == [
        (8000, "tcp"),
        (8443, "tcp"),
        (53, "udp"),
    ]
    assert scan.hosts[2].services == []


def test_service_fields_cpes_and_scripts():
    scan = parse_nmap_xml(FIXTURES / "sample_scan.xml")
    first = scan.hosts[0]
    ftp = first.services[0]

    assert ftp.name == "ftp"
    assert ftp.product == "vsftpd"
    assert ftp.version == "2.3.4"
    assert ftp.extrainfo == "worked without issues"
    assert ftp.tunnel is None
    assert ftp.cpes == ["cpe:/a:vsftpd:vsftpd:2.3.4"]
    assert ftp.version_text() == "vsftpd 2.3.4 worked without issues"
    assert [script.id for script in ftp.scripts] == ["ftp-anon"]
    assert "Anonymous FTP login allowed (FTP code 230)" in ftp.scripts[0].output
    assert "\n" in ftp.scripts[0].output  # &#10; was decoded

    ssh = first.services[1]
    assert ssh.product == "OpenSSH"
    assert ssh.scripts[0].id == "ssh-hostkey"

    unknown = first.services[3]
    assert unknown.name == "unknown"
    assert unknown.product is None
    assert unknown.cpes == []
    assert unknown.scripts == []


def test_ssl_tunnel_udp_service_and_host_scripts():
    scan = parse_nmap_xml(FIXTURES / "sample_scan.xml")
    second = scan.hosts[1]
    https = second.services[1]

    assert https.name == "https"
    assert https.tunnel == "ssl"
    assert https.port == 8443

    dns = second.services[2]
    assert dns.protocol == "udp"
    assert dns.name == "domain"
    assert dns.version == "9.11.3"
    assert dns.scripts[0].id == "dns-zone-transfer"
    assert dns.scripts[0].output == "DNS zone transfer not allowed"

    assert [script.id for script in second.scripts] == ["smb2-time"]
    assert "start_date" in second.scripts[0].output


def test_empty_scan_has_no_hosts():
    scan = parse_nmap_xml(FIXTURES / "empty_scan.xml")
    assert scan.hosts == []
    assert scan.parse_warnings == []
    assert scan.scanner_version == "7.95"


def test_rejects_non_nmap_xml():
    with pytest.raises(NmapParseError, match="expected <nmaprun>"):
        parse_nmap_xml(FIXTURES / "not_nmap.xml")


def test_rejects_malformed_xml():
    with pytest.raises(NmapParseError, match="Could not parse Nmap XML"):
        parse_nmap_xml(FIXTURES / "malformed.xml")


def test_rejects_external_entities():
    with pytest.raises(NmapParseError, match="Could not parse Nmap XML"):
        parse_nmap_xml(FIXTURES / "xxe.xml")


def test_bad_port_ids_become_parse_warnings_and_are_skipped():
    raw = b"""<?xml version="1.0"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up"/>
    <address addr="192.0.2.9" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="abc"><state state="open"/></port>
      <port protocol="tcp" portid="70000"><state state="open"/></port>
      <port protocol="tcp" portid="22"><state state="open"/><service name="SSH"/></port>
    </ports>
  </host>
</nmaprun>
"""
    scan = parse_nmap_xml_bytes(raw)
    assert [service.port for service in scan.hosts[0].services] == [22]
    assert scan.hosts[0].services[0].name == "ssh"
    assert len(scan.parse_warnings) == 2
    assert any("non-numeric" in warning for warning in scan.parse_warnings)
    assert any("out-of-range" in warning for warning in scan.parse_warnings)


def test_host_primary_address_prefers_ipv4():
    host = Host(
        addresses=[
            Address("fe80::1", "ipv6"),
            Address("192.0.2.10", "ipv4"),
        ]
    )
    assert host.address == "192.0.2.10"
    assert Host().address == "unknown"
    assert Host(hostnames=["box.local"]).address == "box.local"

