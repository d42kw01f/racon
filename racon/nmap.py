"""Parse Nmap XML (``-oX``) output into Racon's data model."""

from __future__ import annotations

from pathlib import Path
from xml.etree.ElementTree import Element, ParseError

from defusedxml import ElementTree as DefusedElementTree
from defusedxml.common import DefusedXmlException

from .models import Address, Host, Scan, ScriptResult, Service


class NmapParseError(ValueError):
    """Raised when input cannot be used as an Nmap XML scan."""


def _clean(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    return value or None


def _scripts(parent: Element) -> list[ScriptResult]:
    results: list[ScriptResult] = []
    for element in parent.findall("script"):
        script_id = _clean(element.get("id")) or "(unnamed)"
        results.append(ScriptResult(id=script_id, output=element.get("output") or ""))
    return results


def _parse_host(element: Element, parse_warnings: list[str]) -> Host:
    status_element = element.find("status")
    status = (
        _clean(status_element.get("state")) if status_element is not None else None
    )

    addresses: list[Address] = []
    for address_element in element.findall("address"):
        addr = _clean(address_element.get("addr"))
        if not addr:
            continue
        addresses.append(
            Address(
                addr=addr,
                addrtype=_clean(address_element.get("addrtype")) or "unknown",
                vendor=_clean(address_element.get("vendor")),
            )
        )

    hostnames: list[str] = []
    for hostname_element in element.findall("hostnames/hostname"):
        hostname = _clean(hostname_element.get("name"))
        if hostname and hostname not in hostnames:
            hostnames.append(hostname)

    os_matches: list[str] = []
    for osmatch_element in element.findall("os/osmatch"):
        name = _clean(osmatch_element.get("name"))
        if name and name not in os_matches:
            os_matches.append(name)

    host_scripts: list[ScriptResult] = []
    for hostscript in element.findall("hostscript"):
        host_scripts.extend(_scripts(hostscript))

    host = Host(
        addresses=addresses,
        hostnames=hostnames,
        status=status or "unknown",
        os_matches=os_matches,
        scripts=host_scripts,
    )

    for port_element in element.findall("ports/port"):
        state_element = port_element.find("state")
        state = (
            _clean(state_element.get("state")) if state_element is not None else None
        )
        # Only ports Nmap reports as open become services. Closed/filtered
        # ports are not interesting for follow-up checks.
        if state != "open":
            continue

        raw_port = _clean(port_element.get("portid")) or ""
        try:
            port = int(raw_port)
        except ValueError:
            parse_warnings.append(
                f"{host.address}: skipped port with non-numeric portid {raw_port!r}"
            )
            continue
        if not 0 < port < 65536:
            parse_warnings.append(
                f"{host.address}: skipped port with out-of-range portid {port}"
            )
            continue

        protocol = (_clean(port_element.get("protocol")) or "tcp").lower()
        service_element = port_element.find("service")
        name = product = version = extrainfo = tunnel = None
        cpes: list[str] = []
        if service_element is not None:
            name = _clean(service_element.get("name"))
            if name is not None:
                name = name.lower()
            product = _clean(service_element.get("product"))
            version = _clean(service_element.get("version"))
            extrainfo = _clean(service_element.get("extrainfo"))
            tunnel = _clean(service_element.get("tunnel"))
            for cpe_element in service_element.findall("cpe"):
                cpe = _clean(cpe_element.text)
                if cpe:
                    cpes.append(cpe)

        host.services.append(
            Service(
                port=port,
                protocol=protocol,
                name=name,
                product=product,
                version=version,
                extrainfo=extrainfo,
                tunnel=tunnel,
                cpes=cpes,
                scripts=_scripts(port_element),
            )
        )

    return host


def parse_nmap_xml(source: str | Path) -> Scan:
    """Read an Nmap XML file and return a :class:`Scan`."""
    path = Path(source)
    raw = path.read_bytes()
    return parse_nmap_xml_bytes(raw, source=str(source))


def parse_nmap_xml_bytes(raw: bytes, *, source: str = "") -> Scan:
    """Parse Nmap XML bytes. Raises :class:`NmapParseError` on bad input."""
    try:
        root = DefusedElementTree.fromstring(raw)
    except (ParseError, DefusedXmlException, ValueError, LookupError) as exc:
        raise NmapParseError(f"Could not parse Nmap XML: {exc}") from exc

    if root.tag != "nmaprun":
        raise NmapParseError(
            f"Not an Nmap XML scan: root element is <{root.tag}>, expected <nmaprun>."
        )

    parse_warnings: list[str] = []
    hosts = [_parse_host(element, parse_warnings) for element in root.findall("host")]

    finished_element = root.find("runstats/finished")
    finished = None
    if finished_element is not None:
        finished = _clean(finished_element.get("timestr")) or _clean(
            finished_element.get("time")
        )

    return Scan(
        source=source,
        args=_clean(root.get("args")),
        scanner_version=_clean(root.get("version")),
        started=_clean(root.get("startstr")) or _clean(root.get("start")),
        finished=finished,
        hosts=hosts,
        parse_warnings=parse_warnings,
    )
