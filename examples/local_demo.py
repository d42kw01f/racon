"""Local Racon demo (Stage 1: FTP).

Starts a real loopback FTP server with anonymous read-only access plus
loopback greeting-banner listeners for SSH and SMTP and a silent web-like
listener. It writes a synthetic Nmap XML scan for their ephemeral ports and
runs Racon against it. Nothing leaves 127.0.0.1.

The FTP server needs the development dependency pyftpdlib (installed by
``pip install -e ".[dev]"``).

Run from the project root (with the virtualenv active):

    python examples/local_demo.py
"""

from __future__ import annotations

import logging
import shutil
import socket
import subprocess
import sys
import threading
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


@dataclass
class FakeService:
    name: str
    product: str
    version: str | None
    banner: bytes | None


# FTP is a real anonymous FTP server in this demo; these are banner senders.
BANNER_SERVICES = [
    FakeService(
        "ssh",
        "OpenSSH",
        "9.2p1 Debian-2+deb12u2",
        b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2\r\n",
    ),
    FakeService(
        "smtp",
        "Postfix smtpd",
        None,
        b"220 demo.local ESMTP Postfix (Debian/GNU)\r\n",
    ),
    FakeService("http", "Werkzeug httpd", "2.0.3", None),
]


class BannerListener:
    """A one-connection loopback server that optionally sends a banner."""

    def __init__(self, banner: bytes | None) -> None:
        self.banner = banner
        self.stop = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.sock.settimeout(5)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        try:
            conn, _ = self.sock.accept()
        except OSError:
            return
        with conn:
            try:
                if self.banner is not None:
                    conn.sendall(self.banner)
                    conn.shutdown(socket.SHUT_WR)
                self.stop.wait(10)
            except OSError:
                pass

    def close(self) -> None:
        self.stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=2)


def start_ftp_server(home: Path):
    """Start an anonymous, read-only FTP server on an ephemeral loopback port."""
    from pyftpdlib.authorizers import DummyAuthorizer
    from pyftpdlib.handlers import FTPHandler
    from pyftpdlib.servers import FTPServer

    authorizer = DummyAuthorizer()
    authorizer.add_anonymous(str(home), perm="elr")
    handler = type(
        "RaconDemoFTPHandler",
        (FTPHandler,),
        {
            "authorizer": authorizer,
            "auth_failed_timeout": 0.0,
            # Synthetic banner so the demo also shows the version-match hint.
            "banner": "(vsFTPd 2.3.4)",
        },
    )
    server = FTPServer(("127.0.0.1", 0), handler)
    port = server.socket.getsockname()[1]
    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"timeout": 0.05, "blocking": True, "handle_exit": False},
        daemon=True,
    )
    thread.start()
    return server, port, thread


def build_scan(
    ftp_port: int, listeners: list[tuple[FakeService, BannerListener]]
) -> str:
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<nmaprun scanner="nmap" args="nmap -sV -sC -p- -oX scan.xml 127.0.0.1" '
        'start="1766044800" startstr="Thu Dec 18 18:00:00 2026" version="7.95" '
        'xmloutputversion="1.05">',
        '<host starttime="1766044800" endtime="1766044801">',
        '<status state="up" reason="syn-ack"/>',
        '<address addr="127.0.0.1" addrtype="ipv4"/>',
        '<hostnames><hostname name="demo.local" type="PTR"/></hostnames>',
        "<ports>",
        f'<port protocol="tcp" portid="{ftp_port}">'
        '<state state="open" reason="syn-ack"/>'
        '<service name="ftp" method="probed" conf="10"/></port>',
    ]
    for service, listener in listeners:
        version = f' version="{service.version}"' if service.version else ""
        lines.append(
            f'<port protocol="tcp" portid="{listener.port}">'
            '<state state="open" reason="syn-ack"/>'
            f'<service name="{service.name}" product="{service.product}"{version} '
            'method="probed" conf="10"/></port>'
        )
    lines.extend(
        [
            "</ports>",
            "</host>",
            '<runstats><finished time="1766044801" timestr="Thu Dec 18 18:00:01 2026" '
            'elapsed="1.00" summary="local demo" exit="success"/>'
            '<hosts up="1" down="0" total="1"/></runstats>',
            "</nmaprun>",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    try:
        import pyftpdlib  # noqa: F401
    except ImportError:
        print(
            "This demo needs pyftpdlib; install development dependencies with "
            'pip install -e ".[dev]".',
            file=sys.stderr,
        )
        return 2

    output_dir = ROOT / "results" / "demo"
    output_dir.mkdir(parents=True, exist_ok=True)
    ftp_home = output_dir / "ftp-root"
    ftp_home.mkdir(exist_ok=True)
    (ftp_home / "notes.txt").write_text(
        "Demo FTP root - nothing secret here.\n", encoding="utf-8"
    )
    (ftp_home / "pub").mkdir(exist_ok=True)
    (ftp_home / "pub" / "readme.txt").write_text(
        "A file inside the common 'pub' directory.\n", encoding="utf-8"
    )
    shutil.rmtree(output_dir / "raw", ignore_errors=True)

    listeners = [BannerListener(service.banner) for service in BANNER_SERVICES]
    previous_log_disable = logging.root.manager.disable
    logging.disable(logging.CRITICAL)
    server, ftp_port, server_thread = start_ftp_server(ftp_home)
    try:
        scan_path = output_dir / "scan.xml"
        scan_path.write_text(
            build_scan(ftp_port, list(zip(BANNER_SERVICES, listeners))),
            encoding="utf-8",
        )

        print(
            "Running Racon against a local anonymous FTP server and three "
            "loopback listeners...",
            flush=True,
        )
        print(flush=True)
        completed = subprocess.run(
            [
                sys.executable,
                "-m",
                "racon",
                str(scan_path),
                "--output",
                str(output_dir),
                "--timeout",
                "1.5",
                "--workers",
                "4",
            ],
            cwd=ROOT,
            check=False,
        )
        return completed.returncode
    finally:
        server.close_all()
        server_thread.join(timeout=3)
        logging.disable(previous_log_disable)
        for listener in listeners:
            listener.close()


if __name__ == "__main__":
    raise SystemExit(main())
