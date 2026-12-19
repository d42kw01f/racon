from __future__ import annotations

import socket
import struct
import threading
from collections.abc import Iterator
from contextlib import contextmanager


def build_negotiate_response(
    *,
    dialect: int = 0x0302,
    security_mode: int = 0x0001,
    capabilities: int = 0,
    status: int = 0,
) -> bytes:
    """Build a minimal SMB2 NEGOTIATE response (header + fixed body)."""
    header = bytearray(64)
    header[0:4] = b"\xfeSMB"
    struct.pack_into("<H", header, 4, 64)  # StructureSize
    struct.pack_into("<I", header, 8, status)
    struct.pack_into("<H", header, 12, 0)  # Command: NEGOTIATE
    struct.pack_into("<H", header, 14, 1)  # CreditResponse

    body = bytearray(64)
    struct.pack_into("<H", body, 0, 65)  # StructureSize
    struct.pack_into("<H", body, 2, security_mode)
    struct.pack_into("<H", body, 4, dialect)
    struct.pack_into("<I", body, 24, capabilities)
    return bytes(header) + bytes(body)


@contextmanager
def smb_server(response: bytes) -> Iterator[tuple[int, list[bytes]]]:
    """Loopback server that replies to each SMB2 negotiate request.

    It accepts multiple concurrent connections because the generic banner
    check will also connect (and send nothing). ``received`` collects the SMB2
    request bodies that were sent.
    """
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    listener.settimeout(0.05)
    port = listener.getsockname()[1]
    stop = threading.Event()
    received: list[bytes] = []
    connections: list[socket.socket] = []

    def handle(conn: socket.socket) -> None:
        conn.settimeout(1.0)
        try:
            header = b""
            while len(header) < 4:
                chunk = conn.recv(4 - len(header))
                if not chunk:
                    return
                header += chunk
            length = int.from_bytes(header[1:4], "big")
            if not 0 < length < 1_000_000:
                return
            body = b""
            while len(body) < length:
                chunk = conn.recv(length - len(body))
                if not chunk:
                    return
                body += chunk
            received.append(body)
            conn.sendall(len(response).to_bytes(4, "big") + response)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def accept_loop() -> None:
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            connections.append(conn)
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    thread = threading.Thread(target=accept_loop, daemon=True)
    thread.start()
    try:
        yield port, received
    finally:
        stop.set()
        try:
            listener.close()
        except OSError:
            pass
        for conn in connections:
            try:
                conn.close()
            except OSError:
                pass
        thread.join(timeout=2)

