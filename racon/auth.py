"""Authentication policy, credential candidates and attempt records.

Plugins own their service-specific candidate lists (for example FTP's
anonymous and default credentials). This module owns the user's chosen tier,
the hard attempt cap and the shared record type for each attempt.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path


class AuthTier(StrEnum):
    NONE = "none"
    ANON = "anon"
    DEFAULTS = "defaults"
    WORDLIST = "wordlist"


DEFAULT_MAX_ATTEMPTS = 16
DEFAULT_ATTEMPT_DELAY = 0.3


@dataclass(frozen=True)
class Credential:
    username: str
    password: str
    tier: AuthTier = AuthTier.ANON


@dataclass(frozen=True)
class AuthAttempt:
    """One login attempt actually made against a service."""

    index: int
    username: str
    password: str
    tier: AuthTier
    outcome: str  # "success" | "failed" | "error"
    detail: str = ""


@dataclass(frozen=True)
class AuthConfig:
    """User-selected authentication policy.

    Tiers are cumulative for the built-in lists:
    ``anon`` tries only anonymous-tier candidates; ``defaults`` tries those
    plus the plugin's curated defaults; ``wordlist`` tries the anonymous
    candidates plus every supplied username x password pair (the curated
    defaults are not added, so custom candidates get the attempt budget).
    """

    tier: AuthTier = AuthTier.ANON
    max_attempts: int = DEFAULT_MAX_ATTEMPTS
    delay: float = DEFAULT_ATTEMPT_DELAY
    users: tuple[str, ...] = ()
    passwords: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.tier, AuthTier):
            object.__setattr__(self, "tier", AuthTier(self.tier))
        if self.max_attempts < 1:
            raise ValueError("max_attempts must be at least 1")
        if self.delay < 0:
            raise ValueError("delay must not be negative")
        if self.tier is AuthTier.WORDLIST and (
            not self.users or not self.passwords
        ):
            raise ValueError("wordlist tier requires non-empty users and passwords")


def load_wordlist(path: str | Path) -> tuple[str, ...]:
    """Read one entry per line; ignore blanks and ``#`` comments; dedupe."""
    entries: list[str] = []
    seen: set[str] = set()
    with Path(path).open("r", encoding="utf-8", errors="replace") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line not in seen:
                seen.add(line)
                entries.append(line)
    if not entries:
        raise ValueError(f"wordlist is empty: {path}")
    return tuple(entries)


def build_candidates(
    config: AuthConfig,
    *,
    anonymous: Sequence[Credential],
    defaults: Sequence[Credential],
) -> list[Credential]:
    """Return the ordered, de-duplicated candidates within the attempt cap."""
    if config.tier is AuthTier.NONE:
        return []

    result: list[Credential] = []
    seen: set[tuple[str, str]] = set()

    def add(credential: Credential) -> bool:
        key = (credential.username, credential.password)
        if key in seen:
            return False
        seen.add(key)
        result.append(credential)
        return len(result) >= config.max_attempts

    for credential in anonymous:
        if add(credential):
            return result

    if config.tier is AuthTier.DEFAULTS:
        for credential in defaults:
            if add(credential):
                return result
    elif config.tier is AuthTier.WORDLIST:
        for username in config.users:
            for password in config.passwords:
                if add(Credential(username, password, AuthTier.WORDLIST)):
                    return result
    return result
