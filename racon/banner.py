"""Generic, protocol-agnostic TCP banner grab.

This is the only built-in check in Stage 0. It connects, reads whatever the
service sends first, and records it. It never sends protocol-specific probes.
"""

from __future__ import annotations

import socket
import time
from dataclasses import dataclass

MAX_BANNER_BYTES = 4096


@dataclass(frozen=True)
class BannerProbe:
    data: bytes = b""
    error: str | None = None
    elapsed: float = 0.0


def grab_banner(
    host: str,
    port: int,
    timeout: float,
    max_bytes: int = MAX_BANNER_BYTES,
) -> BannerProbe:
    """Connect to host:port and read up to ``max_bytes`` of banner data.

    Never raises for network errors; they are returned in ``BannerProbe.error``.
    """
    started = time.monotonic()
    deadline = started + timeout

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            chunks: list[bytes] = []
            total = 0
            while total < max_bytes:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                sock.settimeout(remaining)
                try:
                    chunk = sock.recv(min(1024, max_bytes - total))
                except (TimeoutError, socket.timeout):
                    # A service that waits for the client to speak (e.g. HTTP)
                    # simply has no banner. That is not an error.
                    break
                except ConnectionResetError:
                    break
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            return BannerProbe(
                data=b"".join(chunks), elapsed=time.monotonic() - started
            )
    except OSError as exc:
        return BannerProbe(
            error=f"{type(exc).__name__}: {exc}",
            elapsed=time.monotonic() - started,
        )


def clean_banner(data: bytes) -> str:
    """Decode banner bytes to readable single-byte-safe text."""
    text = data.decode("utf-8", errors="replace")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return "".join(
        character
        if character.isprintable() or character in "\n\t"
        else " "
        for character in text
    ).strip()


def banner_excerpt(text: str, limit: int = 300) -> str:
    """One-line excerpt of a banner for the finding's evidence."""
    collapsed = " ".join(text.split())
    if len(collapsed) <= limit:
        return collapsed
    return collapsed[: limit - 3].rstrip() + "..."

