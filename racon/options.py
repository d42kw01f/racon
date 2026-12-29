"""Typed scan options and TOML config loading.

A ``ScanRequest`` is the single source of truth for a scan. CLI flags,
``--config`` and interactive answers all feed into it; plugin builders only
read from it.
"""

from __future__ import annotations

import json
import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .auth import DEFAULT_ATTEMPT_DELAY, DEFAULT_MAX_ATTEMPTS
from .engine import DEFAULT_TIMEOUT, DEFAULT_WORKERS
from .nmap_probe import DEFAULT_NMAP_TIMEOUT


class ConfigError(ValueError):
    """A user-facing problem with a --config file."""


@dataclass
class FtpOptions:
    auth: str | None = None
    users: Path | None = None
    passwords: Path | None = None
    max_attempts: int = DEFAULT_MAX_ATTEMPTS
    attempt_delay: float = DEFAULT_ATTEMPT_DELAY
    dir_wordlist: Path | None = None
    dir_enum: bool = True


@dataclass
class SmbOptions:
    username: str | None = None
    password: str | None = None
    domain: str | None = None


@dataclass
class DnsOptions:
    domain: str | None = None


@dataclass
class SshOptions:
    username: str | None = None


@dataclass
class SmtpOptions:
    domain: str | None = None
    users: Path | None = None


@dataclass
class SnmpOptions:
    community: str | None = None
    communities: Path | None = None


@dataclass
class NfsOptions:
    mount: bool = False
    download: bool = False


@dataclass
class HttpOptions:
    host_header: str | None = None


@dataclass
class ScanRequest:
    """Everything a scan needs, independent of how it was configured."""

    scan_file: Path | None = None
    nmap_ftp: str | None = None
    output: Path | None = None
    usernames: Path | None = None
    timeout: float = DEFAULT_TIMEOUT
    nmap_timeout: float = DEFAULT_NMAP_TIMEOUT
    workers: int = DEFAULT_WORKERS
    deep: bool = False
    ftp: FtpOptions = field(default_factory=FtpOptions)
    smb: SmbOptions = field(default_factory=SmbOptions)
    dns: DnsOptions = field(default_factory=DnsOptions)
    ssh: SshOptions = field(default_factory=SshOptions)
    smtp: SmtpOptions = field(default_factory=SmtpOptions)
    snmp: SnmpOptions = field(default_factory=SnmpOptions)
    nfs: NfsOptions = field(default_factory=NfsOptions)
    http: HttpOptions = field(default_factory=HttpOptions)
    disabled_capabilities: set[str] = field(default_factory=set)


# ------------------------------------------------------------------------------
# Config loading
# ------------------------------------------------------------------------------


_SERVICES = {
    "ftp": {"auth", "users", "passwords", "max_attempts", "attempt_delay", "dir_wordlist", "dir_enum"},
    "smb": {"username", "password", "password_env", "domain"},
    "dns": {"domain"},
    "ssh": {"username"},
    "smtp": {"domain", "users"},
    "snmp": {"community", "communities"},
    "nfs": {"mount", "download"},
    "http": {"host_header"},
}


def _bool(value: Any, label: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"{label} must be true or false")
    return value


def _int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{label} must be an integer")
    return value


def _number(value: Any, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"{label} must be a number")
    return float(value)


def _str(value: Any, label: str) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{label} must be a string")
    return value


def _path(value: Any, base_dir: Path, label: str) -> Path:
    raw = Path(_str(value, label)).expanduser()
    return raw if raw.is_absolute() else base_dir / raw


def apply_config(request: ScanRequest, config_path: Path) -> None:
    """Apply a TOML profile to ``request`` in place."""
    try:
        text = config_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read config {config_path}: {exc}") from exc
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"invalid TOML in {config_path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{config_path}: top level must be a table")
    base_dir = config_path.resolve().parent

    unknown = set(data) - {
        "deep",
        "output",
        "timeout",
        "workers",
        "usernames",
        "services",
    }
    if unknown:
        raise ConfigError("unknown config key(s): " + ", ".join(sorted(unknown)))
    if "deep" in data:
        request.deep = _bool(data["deep"], "deep")
    if "output" in data:
        request.output = _path(data["output"], base_dir, "output")
    if "timeout" in data:
        request.timeout = _number(data["timeout"], "timeout")
    if "workers" in data:
        request.workers = _int(data["workers"], "workers")
    if "usernames" in data:
        request.usernames = _path(data["usernames"], base_dir, "usernames")

    services = data.get("services", {})
    if not isinstance(services, dict):
        raise ConfigError("services must be a table")
    unknown_services = set(services) - set(_SERVICES)
    if unknown_services:
        raise ConfigError(
            "unknown config section(s): "
            + ", ".join(f"services.{name}" for name in sorted(unknown_services))
        )
    for name, raw_section in services.items():
        if not isinstance(raw_section, dict):
            raise ConfigError(f"services.{name} must be a table")
        unknown_fields = set(raw_section) - _SERVICES[name]
        if unknown_fields:
            raise ConfigError(
                f"unknown field(s) in services.{name}: "
                + ", ".join(sorted(unknown_fields))
            )
        section: dict[str, Any] = raw_section
        if name == "ftp":
            if "auth" in section:
                request.ftp.auth = _str(section["auth"], "services.ftp.auth")
            for field_name in ("users", "passwords", "dir_wordlist"):
                if field_name in section:
                    setattr(
                        request.ftp,
                        field_name,
                        _path(section[field_name], base_dir, f"services.ftp.{field_name}"),
                    )
            if "max_attempts" in section:
                request.ftp.max_attempts = _int(
                    section["max_attempts"], "services.ftp.max_attempts"
                )
            if "attempt_delay" in section:
                request.ftp.attempt_delay = _number(
                    section["attempt_delay"], "services.ftp.attempt_delay"
                )
            if "dir_enum" in section:
                request.ftp.dir_enum = _bool(
                    section["dir_enum"], "services.ftp.dir_enum"
                )
        elif name == "smb":
            if "username" in section:
                request.smb.username = _str(
                    section["username"], "services.smb.username"
                )
            if "domain" in section:
                request.smb.domain = _str(section["domain"], "services.smb.domain")
            if "password" in section and "password_env" in section:
                raise ConfigError(
                    "services.smb.password and services.smb.password_env cannot be combined"
                )
            if "password" in section:
                request.smb.password = _str(
                    section["password"], "services.smb.password"
                )
            if "password_env" in section:
                env_name = _str(
                    section["password_env"], "services.smb.password_env"
                )
                if env_name not in os.environ:
                    raise ConfigError(
                        f"environment variable {env_name!r} for "
                        "services.smb.password_env is not set"
                    )
                request.smb.password = os.environ[env_name]
        elif name == "dns":
            if "domain" in section:
                request.dns.domain = _str(section["domain"], "services.dns.domain")
        elif name == "ssh":
            if "username" in section:
                request.ssh.username = _str(
                    section["username"], "services.ssh.username"
                )
        elif name == "smtp":
            if "domain" in section:
                request.smtp.domain = _str(section["domain"], "services.smtp.domain")
            if "users" in section:
                request.smtp.users = _path(
                    section["users"], base_dir, "services.smtp.users"
                )
        elif name == "snmp":
            if "community" in section:
                request.snmp.community = _str(
                    section["community"], "services.snmp.community"
                )
            if "communities" in section:
                request.snmp.communities = _path(
                    section["communities"], base_dir, "services.snmp.communities"
                )
        elif name == "nfs":
            if "mount" in section:
                request.nfs.mount = _bool(section["mount"], "services.nfs.mount")
            if "download" in section:
                request.nfs.download = _bool(
                    section["download"], "services.nfs.download"
                )
        elif name == "http":
            if "host_header" in section:
                request.http.host_header = _str(
                    section["host_header"], "services.http.host_header"
                )


# ------------------------------------------------------------------------------
# Config serialization (used for the sudo re-exec snapshot)
# ------------------------------------------------------------------------------


def _toml_value(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, Path):
        return json.dumps(str(value.resolve()), ensure_ascii=False)
    return json.dumps(str(value), ensure_ascii=False)


def dump_config(request: ScanRequest) -> str:
    """Serialize a fully resolved request for a private re-exec snapshot."""
    lines = [
        f"deep = {_toml_value(request.deep)}",
        f"timeout = {_toml_value(request.timeout)}",
        f"workers = {_toml_value(request.workers)}",
    ]
    if request.output is not None:
        lines.append(f"output = {_toml_value(request.output)}")
    if request.usernames is not None:
        lines.append(f"usernames = {_toml_value(request.usernames)}")

    def section(name: str, values: dict[str, object]) -> None:
        lines.append("")
        lines.append(f"[services.{name}]")
        for key, value in values.items():
            if value is not None:
                lines.append(f"{key} = {_toml_value(value)}")

    section(
        "ftp",
        {
            "auth": request.ftp.auth,
            "users": request.ftp.users,
            "passwords": request.ftp.passwords,
            "max_attempts": request.ftp.max_attempts,
            "attempt_delay": request.ftp.attempt_delay,
            "dir_wordlist": request.ftp.dir_wordlist,
            "dir_enum": request.ftp.dir_enum,
        },
    )
    section(
        "smb",
        {
            "username": request.smb.username,
            "password": request.smb.password,
            "domain": request.smb.domain,
        },
    )
    section("dns", {"domain": request.dns.domain})
    section("ssh", {"username": request.ssh.username})
    section(
        "smtp",
        {"domain": request.smtp.domain, "users": request.smtp.users},
    )
    section(
        "snmp",
        {"community": request.snmp.community, "communities": request.snmp.communities},
    )
    section("nfs", {"mount": request.nfs.mount, "download": request.nfs.download})
    section("http", {"host_header": request.http.host_header})
    return "\n".join(lines) + "\n"
