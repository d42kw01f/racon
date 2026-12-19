"""DNS service plugin (port 53, UDP/TCP) - Stage 3.

Active, non-destructive checks:
- CHAOS TXT ``version.bind`` disclosure
- recursive-query check (example.com)
- record enumeration for a known/derived domain (NS, SOA, A, AAAA, MX, TXT)
- AXFR zone-transfer attempt over TCP for a known/derived domain
"""

from __future__ import annotations

import ipaddress
import re

import dns.exception
import dns.flags
import dns.message
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.query
import dns.zone

from ..banner import banner_excerpt
from ..models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Host,
    Service,
    Severity,
)
from .base import CheckContext, ServicePlugin

DNS_SERVICE_NAMES = frozenset({"domain", "dns", "ms-dns"})
DNS_PORTS = frozenset({53})
_RECORD_TYPES = ("NS", "SOA", "A", "AAAA", "MX", "TXT")
_RECURSION_PROBE = "example.com."
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_DOMAIN_RE = re.compile(r"[a-z0-9_.-]+")


def _one_line(value: object) -> str:
    return " ".join(str(value).split())


def _answer_lines(response: dns.message.Message) -> list[str]:
    lines: list[str] = []
    for rrset in response.answer:
        lines.extend(rrset.to_text().splitlines())
    return lines


def _txt_values(response: dns.message.Message) -> list[str]:
    values: list[str] = []
    for rrset in response.answer:
        if rrset.rdtype != dns.rdatatype.TXT:
            continue
        for rdata in rrset:
            try:
                values.append(b"".join(rdata.strings).decode("utf-8", "replace"))
            except Exception:  # pragma: no cover - defensive
                continue
    return values


def _send_query(
    query: dns.message.Message,
    host: str,
    port: int,
    use_tcp: bool,
    timeout: float,
) -> dns.message.Message:
    if use_tcp:
        return dns.query.tcp(query, host, port=port, timeout=timeout)
    response = dns.query.udp(query, host, port=port, timeout=timeout)
    if response.flags & dns.flags.TC:
        response = dns.query.tcp(query, host, port=port, timeout=timeout)
    return response


def _query(
    name: str,
    rdtype: str,
    host: str,
    port: int,
    *,
    rdclass: str = "IN",
    use_tcp: bool = False,
    timeout: float = 5.0,
) -> dns.message.Message:
    query = dns.message.make_query(name, rdtype, rdclass, use_edns=False)
    return _send_query(query, host, port, use_tcp, timeout)


def _is_dns_service(service: Service) -> bool:
    name = (service.name or "").strip().lower()
    return name in DNS_SERVICE_NAMES or service.port in DNS_PORTS


def _is_primary_dns_service(host: Host, service: Service) -> bool:
    """One DNS plugin run per host: prefer TCP (supports AXFR) over UDP."""
    candidates = [item for item in host.services if _is_dns_service(item)]
    if not candidates:
        return False

    def priority(item: Service) -> tuple[int, int, str, int]:
        return (
            0 if item.protocol == "tcp" else 1,
            0 if item.port == 53 else 1,
            item.protocol,
            item.port,
        )

    return min(candidates, key=priority) is service


class DnsPlugin(ServicePlugin):
    name = "dns"
    service_names = DNS_SERVICE_NAMES
    ports = DNS_PORTS

    def __init__(
        self, *, domain: str | None = None, deep: bool = False
    ) -> None:
        cleaned = (domain or "").strip().rstrip(".").lower()
        self._domain = cleaned or None
        self._deep = deep

    def run(
        self, host: Host, service: Service, ctx: CheckContext
    ) -> list[Finding]:
        if not _is_primary_dns_service(host, service):
            return []
        use_tcp = service.protocol == "tcp"
        findings: list[Finding] = []
        findings.extend(self._version_check(host, service, ctx, use_tcp))
        findings.extend(self._recursion_check(host, service, ctx, use_tcp))
        domains = self._domains(host)
        if not domains:
            if self._deep:
                ctx.warn(
                    "DNS: no domain known; pass --dns-domain to enable record "
                    "enumeration and AXFR checks"
                )
            return findings
        findings.extend(self._records_check(host, service, ctx, use_tcp, domains))
        findings.extend(self._zone_transfer_check(host, service, ctx, domains))
        return findings

    # ------------------------------------------------------------- helpers

    def _domains(self, host: Host) -> list[str]:
        if self._domain:
            return [self._domain]
        domains: list[str] = []
        for raw in host.hostnames:
            name = (raw or "").strip().rstrip(".").lower()
            if not name or "." not in name:
                continue
            try:
                ipaddress.ip_address(name)
            except ValueError:
                pass
            else:
                continue
            if _DOMAIN_RE.fullmatch(name) is None:
                continue
            labels = name.split(".")
            candidates = [name]
            if len(labels) >= 3:
                candidates.append(".".join(labels[1:]))
            for candidate in candidates:
                if candidate and "." in candidate and candidate not in domains:
                    domains.append(candidate)
        return domains

    # ------------------------------------------------------------- checks

    def _version_check(
        self, host: Host, service: Service, ctx: CheckContext, use_tcp: bool
    ) -> list[Finding]:
        header = [
            "# Racon DNS CHAOS TXT version.bind",
            f"# target: {host.address}:{service.port}/{service.protocol}",
        ]
        try:
            response = _query(
                "version.bind",
                "TXT",
                host.address,
                service.port,
                rdclass="CH",
                use_tcp=use_tcp,
                timeout=ctx.timeout,
            )
        except Exception as exc:
            ctx.save_artifact(
                "dns-version.txt",
                "\n".join(header + [f"# status: error: {type(exc).__name__}: {_one_line(exc)}"]) + "\n",
            )
            return []
        values = _txt_values(response)
        lines = header + [f"# rcode: {dns.rcode.to_text(response.rcode())}"]
        lines.extend(_answer_lines(response))
        artifact = ctx.save_artifact("dns-version.txt", "\n".join(lines) + "\n")
        if not values:
            return []
        excerpt = "version.bind TXT: " + ", ".join(values)
        return [
            Finding(
                id="dns-version-disclosed",
                host=host.address,
                port=service.port,
                protocol=service.protocol,
                service=service.name or "domain",
                title="DNS server version disclosed",
                category=Category.INFO,
                severity=Severity.INFO,
                confidence=Confidence.CONFIRMED,
                evidence=[
                    Evidence(
                        source="dns-query",
                        excerpt=banner_excerpt(excerpt),
                        artifact=artifact,
                    )
                ],
                next_steps=[
                    "Use the disclosed DNS software/version to guide manual research."
                ],
            )
        ]

    def _recursion_check(
        self, host: Host, service: Service, ctx: CheckContext, use_tcp: bool
    ) -> list[Finding]:
        header = [
            "# Racon DNS recursion check",
            f"# target: {host.address}:{service.port}/{service.protocol}",
            f"# query: {_RECURSION_PROBE} A (RD=1)",
        ]
        try:
            response = _query(
                _RECURSION_PROBE,
                "A",
                host.address,
                service.port,
                use_tcp=use_tcp,
                timeout=ctx.timeout,
            )
        except Exception as exc:
            ctx.save_artifact(
                "dns-recursion.txt",
                "\n".join(header + [f"# status: error: {type(exc).__name__}: {_one_line(exc)}"]) + "\n",
            )
            return []
        answers = _answer_lines(response)
        ra = bool(response.flags & dns.flags.RA)
        lines = header + [
            f"# rcode: {dns.rcode.to_text(response.rcode())}",
            f"# RA flag: {ra}",
        ]
        lines.extend(answers)
        artifact = ctx.save_artifact("dns-recursion.txt", "\n".join(lines) + "\n")
        if response.rcode() != dns.rcode.NOERROR or not ra or not answers:
            return []
        excerpt = (
            f"{_RECURSION_PROBE} A answered via recursion (RA=1): "
            + "; ".join(answers)
        )
        return [
            Finding(
                id="dns-recursion-enabled",
                host=host.address,
                port=service.port,
                protocol=service.protocol,
                service=service.name or "domain",
                title="DNS server allows recursion",
                category=Category.MISCONFIG,
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                evidence=[
                    Evidence(
                        source="dns-query",
                        excerpt=banner_excerpt(excerpt),
                        artifact=artifact,
                    )
                ],
                next_steps=[
                    "Confirm whether open recursion is intended for this network."
                ],
            )
        ]

    def _records_check(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        use_tcp: bool,
        domains: list[str],
    ) -> list[Finding]:
        log: list[str] = [
            "# Racon DNS record enumeration",
            f"# target: {host.address}:{service.port}/{service.protocol}",
            "---",
        ]
        collected: list[tuple[str, list[str]]] = []
        for domain in domains:
            found: list[str] = []
            for rdtype in _RECORD_TYPES:
                try:
                    response = _query(
                        domain,
                        rdtype,
                        host.address,
                        service.port,
                        use_tcp=use_tcp,
                        timeout=ctx.timeout,
                    )
                except Exception as exc:
                    log.append(
                        f";; {domain} {rdtype}: error {type(exc).__name__}: {_one_line(exc)}"
                    )
                    continue
                answers = _answer_lines(response)
                if answers:
                    log.append(f";; {domain} {rdtype}: {len(answers)} record(s)")
                    log.extend(answers)
                    found.extend(answers)
                else:
                    log.append(
                        f";; {domain} {rdtype}: none (rcode {dns.rcode.to_text(response.rcode())})"
                    )
            if found:
                collected.append((domain, found))
        artifact = ctx.save_artifact("dns-records.txt", "\n".join(log) + "\n")
        findings: list[Finding] = []
        for domain, records in collected:
            findings.append(
                Finding(
                    id=f"dns-records:{domain}",
                    host=host.address,
                    port=service.port,
                    protocol=service.protocol,
                    service=service.name or "domain",
                    title=f"DNS records enumerated for {domain}",
                    category=Category.INFO,
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source="dns-query",
                            excerpt=banner_excerpt(" | ".join(records)),
                            artifact=artifact,
                        )
                    ],
                )
            )
        return findings

    def _zone_transfer_check(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        domains: list[str],
    ) -> list[Finding]:
        log: list[str] = [
            "# Racon DNS AXFR attempts",
            f"# target: {host.address}:{service.port}/{service.protocol}",
            "---",
        ]
        findings: list[Finding] = []
        for domain in domains:
            try:
                transfer = dns.query.xfr(
                    host.address,
                    domain,
                    port=service.port,
                    timeout=ctx.timeout,
                    lifetime=ctx.timeout,
                    relativize=False,
                )
                zone = dns.zone.from_xfr(transfer, relativize=False)
                records: list[str] = []
                for owner, rdataset in zone.iterate_rdatasets():
                    owner_text = owner.to_text()
                    for line in rdataset.to_text().splitlines():
                        records.append(f"{owner_text} {line}")
            except Exception as exc:
                log.append(
                    f";; {domain}: AXFR failed: {type(exc).__name__}: {_one_line(exc)}"
                )
                continue
            if not records:
                log.append(f";; {domain}: AXFR returned no records")
                continue
            safe = _SAFE_NAME_RE.sub("_", domain).strip("._") or "zone"
            artifact = ctx.save_artifact(
                f"dns-axfr-{safe}.txt", "\n".join(records) + "\n"
            )
            log.append(f";; {domain}: AXFR succeeded ({len(records)} records)")
            findings.append(
                Finding(
                    id=f"dns-zone-transfer:{domain}",
                    host=host.address,
                    port=service.port,
                    protocol=service.protocol,
                    service=service.name or "domain",
                    title=f"DNS zone transfer allowed for {domain}",
                    category=Category.EXPOSURE,
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source="dns-axfr",
                            excerpt=banner_excerpt("\n".join(records)),
                            artifact=artifact,
                        )
                    ],
                    next_steps=[
                        "Review the transferred records for internal hostnames, IPs and other leads."
                    ],
                )
            )
        ctx.save_artifact("dns-axfr-log.txt", "\n".join(log) + "\n")
        return findings
