"""Minimal SMB2 negotiate probe used by the SMB plugin.

Sends one SMB2 NEGOTIATE request, reads the response's dialect and security
mode bits, and stops. No session is established, no credentials are sent, and
nothing is modified on the server.
"""

from __future__ import annotations

import os
import socket
import struct
import time
from dataclasses import dataclass

SMB2_DIALECTS: tuple[int, ...] = (0x0202, 0x0210, 0x0300, 0x0302)
DIALECT_NAMES: dict[int, str] = {
    0x0202: "2.0.2",
    0x0210: "2.1",
    0x0300: "3.0",
    0x0302: "3.0.2",
    0x0311: "3.1.1",
}
SIGNING_ENABLED = 0x0001
SIGNING_REQUIRED = 0x0002

_PROTOCOL_ID = b"\xfeSMB"
_HEADER_SIZE = 64
_MAX_MESSAGE_SIZE = 16 * 1024 * 1024


class SmbProtocolError(RuntimeError):
    """The SMB2 negotiate exchange failed or produced an invalid response."""


@dataclass(frozen=True)
class SmbNegotiateResult:
    dialect: int
    security_mode: int
    capabilities: int
    raw: bytes
    elapsed: float = 0.0

    @property
    def dialect_name(self) -> str:
        return DIALECT_NAMES.get(self.dialect, f"0x{self.dialect:04x}")

    @property
    def signing_enabled(self) -> bool:
        return bool(self.security_mode & SIGNING_ENABLED)

    @property
    def signing_required(self) -> bool:
        return bool(self.security_mode & SIGNING_REQUIRED)

    @property
    def signing_state(self) -> str:
        """One of ``required``, ``not_required`` or ``disabled``."""
        if self.signing_required:
            return "required"
        if self.signing_enabled:
            return "not_required"
        return "disabled"


def build_negotiate_request(client_guid: bytes | None = None) -> bytes:
    """Build a NetBIOS-framed SMB2 NEGOTIATE request (no SMB3.1.1 contexts)."""
    if client_guid is None:
        client_guid = os.urandom(16)
    if len(client_guid) != 16:
        raise ValueError("client_guid must be 16 bytes")

    header = bytearray(_HEADER_SIZE)
    header[0:4] = _PROTOCOL_ID
    struct.pack_into("<H", header, 4, _HEADER_SIZE)  # StructureSize
    struct.pack_into("<H", header, 12, 0x0000)  # Command: NEGOTIATE
    struct.pack_into("<H", header, 14, 1)  # CreditRequest

    body = bytearray(36 + 2 * len(SMB2_DIALECTS))
    struct.pack_into("<H", body, 0, 36)  # StructureSize
    struct.pack_into("<H", body, 2, len(SMB2_DIALECTS))  # DialectCount
    struct.pack_into("<H", body, 4, SIGNING_ENABLED)  # SecurityMode
    struct.pack_into("<I", body, 8, 0)  # Capabilities
    body[12:28] = client_guid
    # bytes 28..35: ClientStartTime / NegotiateContext fields are zero.
    for index, dialect in enumerate(SMB2_DIALECTS):
        struct.pack_into("<H", body, 36 + 2 * index, dialect)

    message = bytes(header) + bytes(body)
    return struct.pack(">I", len(message)) + message


def parse_negotiate_response(
    data: bytes, elapsed: float = 0.0
) -> SmbNegotiateResult:
    """Parse a complete SMB2 NEGOTIATE response (without NetBIOS header)."""
    if len(data) < _HEADER_SIZE + 64:
        raise SmbProtocolError("short SMB2 negotiate response")
    if data[0:4] != _PROTOCOL_ID:
        raise SmbProtocolError("response is not an SMB2 message")
    status = struct.unpack_from("<I", data, 8)[0]
    if status != 0:
        raise SmbProtocolError(f"SMB2 negotiate failed with status 0x{status:08X}")

    structure_size, security_mode, dialect = struct.unpack_from(
        "<HHH", data, _HEADER_SIZE
    )
    if structure_size != 65:
        raise SmbProtocolError(
            f"unexpected SMB2 negotiate response size {structure_size}"
        )
    capabilities = struct.unpack_from("<I", data, _HEADER_SIZE + 24)[0]
    return SmbNegotiateResult(
        dialect=dialect,
        security_mode=security_mode,
        capabilities=capabilities,
        raw=bytes(data),
        elapsed=elapsed,
    )


def _recv_exact(sock: socket.socket, size: int, deadline: float) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        seconds_left = deadline - time.monotonic()
        if seconds_left <= 0:
            raise socket.timeout("timed out")
        sock.settimeout(seconds_left)
        chunk = sock.recv(remaining)
        if not chunk:
            raise SmbProtocolError("connection closed during SMB2 negotiation")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def negotiate_smb2(
    host: str, port: int, timeout: float = 5.0
) -> SmbNegotiateResult:
    """Send one SMB2 NEGOTIATE and parse the reply. Raises SmbProtocolError."""
    if timeout <= 0:
        raise ValueError("timeout must be greater than 0")
    started = time.monotonic()
    deadline = started + timeout
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(max(deadline - time.monotonic(), 0.001))
            sock.sendall(build_negotiate_request())
            netbios_header = _recv_exact(sock, 4, deadline)
            message_length = int.from_bytes(netbios_header, "big") & 0x00FFFFFF
            if message_length == 0 or message_length > _MAX_MESSAGE_SIZE:
                raise SmbProtocolError(
                    f"invalid SMB2 message length {message_length}"
                )
            payload = _recv_exact(sock, message_length, deadline)
            return parse_negotiate_response(
                payload, elapsed=time.monotonic() - started
            )
    except socket.timeout as exc:
        raise SmbProtocolError(f"timed out after {timeout:g}s") from exc
    except OSError as exc:
        raise SmbProtocolError(f"{type(exc).__name__}: {exc}") from exc
