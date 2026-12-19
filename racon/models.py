"""Core data model for Racon.

The same model is produced by the Nmap XML parser, enriched by checks, and
serialized by the reports.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Sort order: most severe first."""
        return _SEVERITY_RANK[self]


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.HIGH: 0,
    Severity.MEDIUM: 1,
    Severity.LOW: 2,
    Severity.INFO: 3,
}


class Confidence(StrEnum):
    CONFIRMED = "confirmed"
    LIKELY = "likely"
    VERSION_MATCH = "version_match"

    @property
    def rank(self) -> int:
        """Sort order: most certain first."""
        return _CONFIDENCE_RANK[self]


_CONFIDENCE_RANK: dict[Confidence, int] = {
    Confidence.CONFIRMED: 0,
    Confidence.LIKELY: 1,
    Confidence.VERSION_MATCH: 2,
}


class Category(StrEnum):
    AUTH = "auth"
    EXPOSURE = "exposure"
    MISCONFIG = "misconfig"
    VERSION = "version"
    VULNERABILITY = "vulnerability"
    INFO = "info"


@dataclass(frozen=True)
class Address:
    addr: str
    addrtype: str = "ipv4"
    vendor: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"addr": self.addr, "addrtype": self.addrtype, "vendor": self.vendor}


@dataclass
class ScriptResult:
    id: str
    output: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "output": self.output}


@dataclass
class Service:
    port: int
    protocol: str = "tcp"
    name: str | None = None
    product: str | None = None
    version: str | None = None
    extrainfo: str | None = None
    tunnel: str | None = None
    cpes: list[str] = field(default_factory=list)
    scripts: list[ScriptResult] = field(default_factory=list)

    @property
    def display_name(self) -> str:
        return self.name if self.name else "unknown"

    def version_text(self) -> str:
        """Product, version and extra info on one line (may be empty)."""
        return " ".join(
            part for part in (self.product, self.version, self.extrainfo) if part
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "port": self.port,
            "protocol": self.protocol,
            "name": self.name,
            "product": self.product,
            "version": self.version,
            "extrainfo": self.extrainfo,
            "tunnel": self.tunnel,
            "cpes": list(self.cpes),
            "scripts": [script.to_dict() for script in self.scripts],
        }


@dataclass
class Host:
    addresses: list[Address] = field(default_factory=list)
    hostnames: list[str] = field(default_factory=list)
    status: str = "up"
    os_matches: list[str] = field(default_factory=list)
    scripts: list[ScriptResult] = field(default_factory=list)
    services: list[Service] = field(default_factory=list)

    @property
    def address(self) -> str:
        """Primary address: IPv4 first, then IPv6, then anything else."""
        for address in self.addresses:
            if address.addrtype == "ipv4":
                return address.addr
        for address in self.addresses:
            if address.addrtype == "ipv6":
                return address.addr
        for address in self.addresses:
            if address.addrtype != "mac":
                return address.addr
        if self.addresses:
            return self.addresses[0].addr
        if self.hostnames:
            return self.hostnames[0]
        return "unknown"

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": self.address,
            "status": self.status,
            "hostnames": list(self.hostnames),
            "addresses": [address.to_dict() for address in self.addresses],
            "os_matches": list(self.os_matches),
            "services": [service.to_dict() for service in self.services],
            "scripts": [script.to_dict() for script in self.scripts],
        }


@dataclass
class Scan:
    source: str = ""
    args: str | None = None
    scanner_version: str | None = None
    started: str | None = None
    finished: str | None = None
    hosts: list[Host] = field(default_factory=list)
    parse_warnings: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Evidence:
    source: str
    excerpt: str
    artifact: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "excerpt": self.excerpt,
            "artifact": self.artifact,
        }


@dataclass
class Finding:
    id: str
    host: str
    title: str
    port: int | None = None
    protocol: str | None = None
    service: str | None = None
    category: Category = Category.INFO
    severity: Severity = Severity.INFO
    confidence: Confidence = Confidence.CONFIRMED
    evidence: list[Evidence] = field(default_factory=list)
    cve: list[str] = field(default_factory=list)
    next_steps: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "host": self.host,
            "port": self.port,
            "protocol": self.protocol,
            "service": self.service,
            "title": self.title,
            "category": self.category.value,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "evidence": [evidence.to_dict() for evidence in self.evidence],
            "cve": list(self.cve),
            "next_steps": list(self.next_steps),
        }


@dataclass(frozen=True)
class RunWarning:
    host: str
    check: str
    message: str
    port: int | None = None
    protocol: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "protocol": self.protocol,
            "check": self.check,
            "message": self.message,
        }


@dataclass
class RunResult:
    scan: Scan
    findings: list[Finding] = field(default_factory=list)
    warnings: list[RunWarning] = field(default_factory=list)
