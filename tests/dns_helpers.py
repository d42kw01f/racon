"""Tiny loopback DNS server used by tests for UDP/TCP queries and AXFR."""

from __future__ import annotations

import socket
import struct
import threading
from collections.abc import Iterator
from contextlib import contextmanager

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset


def _recv_exact(sock: socket.socket, size: int) -> bytes | None:
    chunks = b""
    while len(chunks) < size:
        chunk = sock.recv(size - len(chunks))
        if not chunk:
            return None
        chunks += chunk
    return chunks


@contextmanager
def dns_server(
    *,
    zone: str = "lab.test.",
    version: str | None = "9.9.9-test",
    recursion: bool = True,
    allow_axfr: bool = True,
) -> Iterator[int]:
    """Serve a small zone (NS/SOA/A/AAAA/MX/TXT) over UDP and TCP."""
    zone = zone if zone.endswith(".") else zone + "."
    z = zone.lower()
    # Pick an ephemeral port that is free for both UDP and TCP on loopback.
    for _attempt in range(100):
        tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp.bind(("127.0.0.1", 0))
        port = tcp.getsockname()[1]
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            udp.bind(("127.0.0.1", port))
        except OSError:
            tcp.close()
            udp.close()
            continue
        break
    else:  # pragma: no cover
        raise OSError("could not find a free UDP+TCP port pair")
    tcp.listen(8)
    udp.settimeout(0.1)
    tcp.settimeout(0.1)
    stop = threading.Event()
    connections: list[socket.socket] = []

    zone_records = {
        (z, "NS"): f"ns1.{z}",
        (z, "SOA"): f"ns1.{z} hostmaster.{z} 1 3600 600 86400 60",
        (z, "A"): "10.0.0.10",
        (z, "AAAA"): "2001:db8::10",
        (z, "MX"): f"10 mail.{z}",
        (z, "TXT"): '"v=spf1 -all"',
        (f"www.{z}", "A"): "10.0.0.11",
        (f"ns1.{z}", "A"): "10.0.0.10",
    }

    def build_response(query: dns.message.Message) -> dns.message.Message:
        response = dns.message.make_response(query)
        question = query.question[0]
        qname = question.name.to_text().lower()
        qtype = dns.rdatatype.to_text(question.rdtype)
        if recursion:
            response.flags |= dns.flags.RA

        if question.rdclass == dns.rdataclass.CH:
            if qname == "version.bind." and qtype == "TXT" and version is not None:
                rrset = dns.rrset.from_text(
                    "version.bind.", 0, "CH", "TXT", f'"{version}"'
                )
                response.answer.append(rrset)
            else:
                response.set_rcode(dns.rcode.REFUSED)
            return response

        if question.rdclass != dns.rdataclass.IN:
            response.set_rcode(dns.rcode.REFUSED)
            return response

        if qname == "example.com." and qtype == "A":
            if recursion:
                response.flags |= dns.flags.RA
                response.answer.append(
                    dns.rrset.from_text(qname, 300, "IN", "A", "93.184.216.34")
                )
            else:
                response.set_rcode(dns.rcode.REFUSED)
            return response

        if qname.endswith(z):
            response.flags |= dns.flags.AA
            rdata = zone_records.get((qname, qtype))
            if rdata is not None:
                response.answer.append(
                    dns.rrset.from_text(qname, 300, "IN", qtype, rdata)
                )
            elif qname in {name for name, _ in zone_records}:
                # Existing name, other type: NOERROR / NODATA.
                pass
            else:
                response.set_rcode(dns.rcode.NXDOMAIN)
            return response

        response.set_rcode(dns.rcode.REFUSED)
        return response

    def axfr_message(query: dns.message.Message) -> dns.message.Message:
        response = dns.message.make_response(query)
        response.flags |= dns.flags.AA
        entries = [
            (z, "SOA", zone_records[(z, "SOA")]),
            (z, "NS", zone_records[(z, "NS")]),
            (z, "A", zone_records[(z, "A")]),
            (z, "AAAA", zone_records[(z, "AAAA")]),
            (z, "MX", zone_records[(z, "MX")]),
            (z, "TXT", zone_records[(z, "TXT")]),
            (f"www.{z}", "A", zone_records[(f"www.{z}", "A")]),
            (z, "SOA", zone_records[(z, "SOA")]),
        ]
        for owner, rtype, text in entries:
            response.answer.append(
                dns.rrset.from_text(owner, 300, "IN", rtype, text)
            )
        return response

    def udp_loop() -> None:
        while not stop.is_set():
            try:
                data, address = udp.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                query = dns.message.from_wire(data)
                if query.question and query.question[0].rdtype == dns.rdatatype.AXFR:
                    response = dns.message.make_response(query)
                    response.set_rcode(dns.rcode.NOTIMP)
                else:
                    response = build_response(query)
                udp.sendto(response.to_wire(), address)
            except Exception:
                continue

    def handle_tcp(conn: socket.socket) -> None:
        conn.settimeout(1.0)
        try:
            while True:
                header = _recv_exact(conn, 2)
                if header is None:
                    return
                length = struct.unpack("!H", header)[0]
                data = _recv_exact(conn, length)
                if data is None:
                    return
                query = dns.message.from_wire(data)
                question = query.question[0]
                if question.rdtype == dns.rdatatype.AXFR:
                    if allow_axfr and question.name.to_text().lower() == z:
                        messages = [axfr_message(query)]
                    else:
                        message = dns.message.make_response(query)
                        message.set_rcode(dns.rcode.REFUSED)
                        messages = [message]
                else:
                    messages = [build_response(query)]
                for message in messages:
                    wire = message.to_wire()
                    conn.sendall(struct.pack("!H", len(wire)) + wire)
                if question.rdtype == dns.rdatatype.AXFR:
                    return
        except (OSError, dns.exception.DNSException):
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def tcp_loop() -> None:
        while not stop.is_set():
            try:
                conn, _ = tcp.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            connections.append(conn)
            threading.Thread(
                target=handle_tcp, args=(conn,), daemon=True
            ).start()

    udp_thread = threading.Thread(target=udp_loop, daemon=True)
    tcp_thread = threading.Thread(target=tcp_loop, daemon=True)
    udp_thread.start()
    tcp_thread.start()
    try:
        yield port
    finally:
        stop.set()
        for sock in (udp, tcp, *connections):
            try:
                sock.close()
            except OSError:
                pass
        udp_thread.join(timeout=2)
        tcp_thread.join(timeout=2)
