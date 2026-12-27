"""Service capability metadata shared by prompts, config and privilege checks."""

from __future__ import annotations

from dataclasses import dataclass

from .models import Scan
from .options import ScanRequest


@dataclass(frozen=True)
class Capability:
    key: str
    title: str
    services: frozenset[str]
    level: str  # "deep" or "active"
    requires_root: bool = False
    requires: tuple[str, ...] = ()
    prompt: str | None = None


CAPABILITIES: tuple[Capability, ...] = (
    Capability(
        "deep.ftp",
        "Deep FTP checks",
        frozenset({"ftp"}),
        "deep",
    ),
    Capability(
        "deep.smb",
        "Deep SMB enumeration",
        frozenset({"smb"}),
        "deep",
    ),
    Capability(
        "deep.dns",
        "Deep DNS checks",
        frozenset({"dns"}),
        "deep",
    ),
    Capability(
        "deep.ssh",
        "Deep SSH enumeration",
        frozenset({"ssh"}),
        "deep",
    ),
    Capability(
        "deep.smtp",
        "Deep SMTP enumeration",
        frozenset({"smtp"}),
        "deep",
    ),
    Capability(
        "deep.snmp",
        "Deep SNMP enumeration (UDP)",
        frozenset({"snmp"}),
        "deep",
        requires_root=True,
    ),
    Capability(
        "deep.http",
        "Deep HTTP/HTTPS enumeration",
        frozenset({"http"}),
        "deep",
    ),
    Capability(
        "deep.nfs",
        "Deep NFS/RPC enumeration",
        frozenset({"nfs"}),
        "deep",
    ),
    Capability(
        "nfs.mount",
        "NFS read-only export browsing",
        frozenset({"nfs"}),
        "active",
        requires_root=True,
        prompt="Browse NFS exports read-only? (requires root)",
    ),
    Capability(
        "nfs.download",
        "NFS file downloads",
        frozenset({"nfs"}),
        "active",
        requires_root=True,
        requires=("nfs.mount",),
        prompt=(
            "Download readable NFS files? "
            "(limits: 20 files, 2 MiB each, 20 MiB per export)"
        ),
    ),
)

_BY_KEY = {capability.key: capability for capability in CAPABILITIES}


def capability_by_key(key: str) -> Capability:
    return _BY_KEY[key]


def features_in_scan(scan: Scan) -> set[str]:
    """Return service families relevant to interactive choices and capabilities."""
    from .plugins import default_plugins
    from .plugins.base import select_plugins

    plugins = default_plugins()
    feature_by_plugin = {
        "ftp": "ftp",
        "smb": "smb",
        "dns": "dns",
        "ssh": "ssh",
        "smtp": "smtp",
        "snmp": "snmp",
        "http": "http",
        "rpc": "nfs",
    }
    features: set[str] = set()
    for host in scan.hosts:
        for service in host.services:
            for plugin in select_plugins(service, plugins):
                feature = feature_by_plugin.get(plugin.name)
                if feature:
                    features.add(feature)
    return features


def available_capabilities(scan: Scan) -> tuple[Capability, ...]:
    features = features_in_scan(scan)
    return tuple(
        capability
        for capability in CAPABILITIES
        if capability.services & features
    )


def capability_enabled(request: ScanRequest, capability: Capability) -> bool:
    if capability.key in request.disabled_capabilities:
        return False
    if capability.level == "deep":
        return request.deep
    if capability.key == "nfs.mount":
        return request.nfs.mount
    if capability.key == "nfs.download":
        return request.nfs.download
    return False


def selected_capabilities(
    request: ScanRequest, scan: Scan
) -> set[str]:
    selected: set[str] = set()
    for capability in available_capabilities(scan):
        if not capability_enabled(request, capability):
            continue
        if any(required not in selected for required in capability.requires):
            continue
        selected.add(capability.key)
    return selected


def capabilities_requiring_root(
    request: ScanRequest, scan: Scan
) -> tuple[Capability, ...]:
    selected = selected_capabilities(request, scan)
    return tuple(
        capability
        for capability in CAPABILITIES
        if capability.key in selected and capability.requires_root
    )


def set_capability_enabled(
    request: ScanRequest, key: str, enabled: bool
) -> None:
    if key == "nfs.mount":
        request.nfs.mount = enabled
    elif key == "nfs.download":
        request.nfs.download = enabled
    elif enabled:
        request.disabled_capabilities.discard(key)
    else:
        request.disabled_capabilities.add(key)
