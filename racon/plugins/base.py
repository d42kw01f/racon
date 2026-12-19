"""Service plugin interface and the context a check runs with.

Stage 0 defines the contract only.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import ClassVar, Iterable, Sequence

from ..auth import AuthConfig
from ..models import Finding, Host, Service

_UNSAFE_FILENAME_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


def _artifact_filename(filename: str) -> str:
    name = _UNSAFE_FILENAME_CHARS.sub("_", Path(filename).name).strip(" .")
    if not name:
        raise ValueError("artifact filename is empty")
    return name


@dataclass
class CheckContext:
    """What one check gets: target, timeout, artifact folder and warnings."""

    host: Host
    service: Service
    timeout: float
    run_dir: Path
    artifact_dir: Path
    warnings: list[str] = field(default_factory=list)
    auth: AuthConfig = field(default_factory=AuthConfig)

    def warn(self, message: str) -> None:
        """Record a non-fatal problem; the engine surfaces it as a warning."""
        self.warnings.append(str(message))

    def save_artifact(self, filename: str, content: str | bytes) -> str:
        """Write raw check output; return its path relative to the run folder."""
        name = _artifact_filename(filename)
        destination = self.artifact_dir / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        data = content.encode("utf-8") if isinstance(content, str) else bytes(content)
        destination.write_bytes(data)
        return destination.relative_to(self.run_dir).as_posix()


class ServicePlugin(ABC):
    """A check for one or more detected services.

    ``service_names`` are compared with Nmap's detected service name
    (lowercase). ``ports`` are fallback hints, used only when no plugin
    matches the detected service name.
    """

    name: ClassVar[str] = ""
    service_names: ClassVar[frozenset[str]] = frozenset()
    ports: ClassVar[frozenset[int]] = frozenset()

    @abstractmethod
    def run(self, host: Host, service: Service, ctx: CheckContext) -> Sequence[Finding]:
        """Run the check and return zero or more findings."""


def normalize_service_name(name: str | None) -> str:
    return (name or "").strip().lower()


def select_plugins(
    service: Service, plugins: Iterable[ServicePlugin]
) -> list[ServicePlugin]:
    """Choose plugins for a service.

    A detected service name always wins. Port hints are used only when no
    plugin matched the detected name (for example Nmap reported "unknown").
    """
    candidates = list(plugins)
    detected = normalize_service_name(service.name)
    if detected:
        by_name = [
            plugin
            for plugin in candidates
            if detected
            in {normalize_service_name(name) for name in plugin.service_names}
        ]
        if by_name:
            return by_name
    return [plugin for plugin in candidates if service.port in plugin.ports]
