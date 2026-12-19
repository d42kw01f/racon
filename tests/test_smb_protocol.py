import socket
import struct
import threading

import pytest

from racon.smb_protocol import (
    SMB2_DIALECTS,
    SmbProtocolError,
    build_negotiate_request,
    negotiate_smb2,
    parse_negotiate_response,
)
from smb_helpers import build_negotiate_response, smb_server


def test_build_negotiate_request_layout():
    guid = bytes(range(16))
    request = build_negotiate_request(client_guid=guid)
    assert int.from_bytes(request[:4], "big") == len(request) - 4
    message = request[4:]
    assert message[0:4] == b"\xfeSMB"
    assert struct.unpack_from("<H", message, 4)[0] == 64
    assert struct.unpack_from("<H", message, 12)[0] == 0  # NEGOTIATE
    assert struct.unpack_from("<H", message, 14)[0] == 1  # CreditRequest

    body = message[64:]
    assert struct.unpack_from("<H", body, 0)[0] == 36
    assert struct.unpack_from("<H", body, 2)[0] == len(SMB2_DIALECTS)
    assert struct.unpack_from("<H", body, 4)[0] == 0x0001  # signing enabled
    assert body[12:28] == guid
    dialects = [
        struct.unpack_from("<H", body, 36 + 2 * index)[0]
        for index in range(len(SMB2_DIALECTS))
    ]
    assert dialects == list(SMB2_DIALECTS)


@pytest.mark.parametrize(
    ("security_mode", "state"),
    [(0x0003, "required"), (0x0001, "not_required"), (0x0000, "disabled")],
)
def test_parse_negotiate_response_reads_dialect_and_signing(security_mode, state):
    raw = build_negotiate_response(
        dialect=0x0302, security_mode=security_mode, capabilities=7
    )
    result = parse_negotiate_response(raw, elapsed=0.25)
    assert result.dialect == 0x0302
    assert result.dialect_name == "3.0.2"
    assert result.security_mode == security_mode
    assert result.capabilities == 7
    assert result.signing_state == state
    assert result.signing_required is (state == "required")
    assert result.raw == raw
    assert result.elapsed == 0.25


def test_parse_negotiate_response_rejects_bad_messages():
    with pytest.raises(SmbProtocolError, match="short"):
        parse_negotiate_response(b"\xfeSMB")
    with pytest.raises(SmbProtocolError, match="not an SMB2"):
        parse_negotiate_response(b"X" * 200)
    with pytest.raises(SmbProtocolError, match="status 0xC000006D"):
        parse_negotiate_response(build_negotiate_response(status=0xC000006D))
    bad = bytearray(build_negotiate_response())
    struct.pack_into("<H", bad, 64, 64)
    with pytest.raises(SmbProtocolError, match="unexpected SMB2 negotiate response size"):
        parse_negotiate_response(bytes(bad))


def test_negotiate_smb2_over_loopback():
    response = build_negotiate_response(
        dialect=0x0302, security_mode=0x0001, capabilities=0x00000007
    )
    with smb_server(response) as (port, received):
        result = negotiate_smb2("127.0.0.1", port, timeout=1.0)
    assert result.dialect == 0x0302
    assert result.signing_state == "not_required"
    assert result.capabilities == 7
    assert len(received) == 1
    assert received[0][:4] == b"\xfeSMB"


def test_negotiate_smb2_reports_connection_failure():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    with pytest.raises(SmbProtocolError):
        negotiate_smb2("127.0.0.1", port, timeout=0.5)


def test_negotiate_smb2_reports_bad_response():
    with smb_server(b"not an smb response") as (port, _received):
        with pytest.raises(SmbProtocolError, match="not an SMB2 message|short"):
            negotiate_smb2("127.0.0.1", port, timeout=1.0)


def test_negotiate_smb2_times_out_when_server_is_silent():
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    accepted: list[socket.socket] = []

    def accept_and_hold() -> None:
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        accepted.append(conn)  # keep it open so the client has to time out

    thread = threading.Thread(target=accept_and_hold, daemon=True)
    thread.start()
    try:
        with pytest.raises(SmbProtocolError, match="timed out"):
            negotiate_smb2("127.0.0.1", port, timeout=0.15)
    finally:
        listener.close()
        for conn in accepted:
            conn.close()
