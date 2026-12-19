import subprocess
from pathlib import Path
from xml.sax.saxutils import escape

from racon.models import (
    Address,
    Category,
    Confidence,
    Host,
    ScriptResult,
    Service,
    Severity,
)
from racon.plugins import default_plugins
from racon.plugins.base import CheckContext
from racon.plugins.rpc import (
    RpcPlugin,
    parse_nfs_exports,
    parse_nfs_ls_volumes,
)

RPCINFO_OUTPUT = """\
program version   port/proto  service
100000  2,3,4        111/tcp  rpcbind
100000  2,3,4        111/udp  rpcbind
100003  3,4          2049/tcp nfs
100005  1,2,3        20048/tcp mountd
"""

EXPORTS_OUTPUT = """\
/home/storage/backup 10.46.200.0/255.255.255.0
/home 1.2.3.4/255.255.255.255 10.46.200.0/255.255.255.0
/srv/share *
"""

NFS_LS_OUTPUT = """\
Volume /home/storage/backup
access: Read Lookup Modify Extend Delete NoExecute
PERMISSION  UID   GID   SIZE     MODIFICATION TIME  FILENAME
drwxr-xr-x  1000  100   4096     2010-06-11 22:31   /home/storage/backup
-rw-r--r--  1000  1002  0        2010-06-10 08:34   filetest

Volume /mnt/nfs/files
access: Read Lookup NoModify NoExtend NoDelete NoExecute
PERMISSION  UID   GID   SIZE     MODIFICATION TIME  FILENAME
drwxr-xr-x  1000  100   4096     2010-06-17 12:28   /mnt/nfs/files
-rw-------  1000  1002  23606    2010-06-17 12:28   notes
"""

NFS_STATFS_OUTPUT = """\
Filesystem           1K-blocks  Used     Available  Use%  Blocksize
/mnt/nfs/files       5542276    2732012  2528728    52%   4096
/mnt/nfs/opensource  5534416    620640   4632644    12%   4096
"""


def make_host(services=None):
    if services is None:
        services = [Service(port=111, protocol="tcp", name="rpcbind")]
    return Host(addresses=[Address("127.0.0.1", "ipv4")], services=services)


def make_ctx(host, service, workdir: Path):
    return CheckContext(
        host=host,
        service=service,
        timeout=1.0,
        run_dir=workdir,
        artifact_dir=workdir
        / "raw"
        / "127.0.0.1"
        / f"{service.protocol}{service.port}",
    )


def by_id(findings):
    return {finding.id: finding for finding in findings}


def xml_output(text: str) -> str:
    return escape(text).replace("\n", "&#10;").replace('"', "&quot;")


def nmap_xml(scripts: list[tuple[str, str]]) -> str:
    tags = "\n".join(
        f'<script id="{script_id}" output="{xml_output(output)}"/>'
        for script_id, output in scripts
    )
    return f"""<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -Pn -p 111,2049" version="7.95">
<host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="111"><state state="open"/><service name="rpcbind"/>
{tags}
</port>
<port protocol="tcp" portid="2049"><state state="open"/><service name="nfs"/></port>
</ports></host>
</nmaprun>"""


SCRIPTS = [
    ("rpcinfo", RPCINFO_OUTPUT),
    ("nfs-showmount", EXPORTS_OUTPUT),
    ("nfs-ls", NFS_LS_OUTPUT),
    ("nfs-statfs", NFS_STATFS_OUTPUT),
]


def test_rpc_plugin_is_registered():
    assert "rpc" in {plugin.name for plugin in default_plugins()}


def test_rpc_parsers():
    exports = parse_nfs_exports(EXPORTS_OUTPUT)
    assert [item["path"] for item in exports] == [
        "/home/storage/backup",
        "/home",
        "/srv/share",
    ]
    assert exports[1]["clients"] == [
        "1.2.3.4/255.255.255.255",
        "10.46.200.0/255.255.255.0",
    ]
    assert parse_nfs_exports("not an export list") == []

    volumes = parse_nfs_ls_volumes(NFS_LS_OUTPUT)
    assert [item["path"] for item in volumes] == [
        "/home/storage/backup",
        "/mnt/nfs/files",
    ]
    assert volumes[0]["writable"] is True
    assert volumes[1]["writable"] is False
    assert "Modify" in volumes[0]["access"]


def test_rpc_nse_reuse_creates_findings(workdir: Path):
    scripts = [ScriptResult(script_id, output) for script_id, output in SCRIPTS]
    host = make_host(
        [Service(port=111, protocol="tcp", name="rpcbind", scripts=scripts)]
    )
    service = host.services[0]
    ctx = make_ctx(host, service, workdir)

    def should_not_run(*args, **kwargs):
        raise AssertionError("deep tools must not run without --deep")

    findings = RpcPlugin(runner=should_not_run).run(host, service, ctx)
    found = by_id(findings)

    assert found["rpcinfo"].severity is Severity.INFO
    assert "100003" in found["rpcinfo"].evidence[0].excerpt
    exports = found["nfs-exports"]
    assert exports.title == "NFS exports available (3)"
    assert "/home/storage/backup" in exports.evidence[0].excerpt
    world = found["nfs-world-export"]
    assert world.title == "NFS export accessible to any host"
    assert world.severity is Severity.MEDIUM
    assert world.confidence is Confidence.CONFIRMED
    assert world.category is Category.EXPOSURE
    assert "/srv/share" in world.evidence[0].excerpt
    assert "nfs-ls" in found
    assert found["nfs-ls"].title == "NFS file listings"
    writable = found["nfs-writable-exports"]
    assert writable.title == "NFS export writable by current access"
    assert writable.severity is Severity.HIGH
    assert "/home/storage/backup" in writable.evidence[0].excerpt
    assert "/mnt/nfs/files" not in writable.evidence[0].excerpt
    assert found["nfs-statfs"].title == "NFS filesystem statistics"
    assert "5542276" in found["nfs-statfs"].evidence[0].excerpt

    raw = workdir / "raw" / "127.0.0.1" / "tcp111"
    for script_id, _output in SCRIPTS:
        assert (raw / f"{script_id}-nse.txt").is_file()
    assert ctx.warnings == []


def test_rpc_deep_runs_nmap_and_skips_non_primary(monkeypatch, workdir: Path):
    host = make_host(
        [
            Service(port=111, protocol="tcp", name="rpcbind"),
            Service(port=111, protocol="udp", name="rpcbind"),
            Service(port=2049, protocol="tcp", name="nfs"),
        ]
    )
    service = host.services[0]
    ctx = make_ctx(host, service, workdir)
    calls = []
    xml = nmap_xml(SCRIPTS).encode()

    def fake_run(command, **kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(command, 0, stdout=xml, stderr=b"")

    monkeypatch.setattr(
        "racon.plugins.rpc.shutil.which",
        lambda name: "/usr/bin/nmap" if name == "nmap" else None,
    )
    findings = RpcPlugin(deep=True, runner=fake_run, tool_timeout=5).run(
        host, service, ctx
    )
    found = by_id(findings)
    assert calls == [
        [
            "/usr/bin/nmap",
            "-Pn",
            "-p",
            "111,2049",
            "--script",
            "rpcinfo,nfs-showmount,nfs-ls,nfs-statfs",
            "-oX",
            "-",
            "127.0.0.1",
        ]
    ]
    assert found["nfs-world-export"].severity is Severity.MEDIUM
    assert found["nfs-writable-exports"].severity is Severity.HIGH
    assert found["rpcinfo"].severity is Severity.INFO
    raw = workdir / "raw" / "127.0.0.1" / "tcp111"
    assert (raw / "rpc-nse.xml").is_file()
    assert (raw / "nfs-showmount-nse.txt").is_file()
    assert ctx.warnings == []

    # The UDP rpcbind entry is not the primary service and must not re-run
    # the deep enumeration.
    udp_ctx = make_ctx(host, host.services[1], workdir)
    assert RpcPlugin(deep=True, runner=fake_run).run(
        host, host.services[1], udp_ctx
    ) == []
    assert len(calls) == 1


def test_rpc_deep_missing_nmap_warns(monkeypatch, workdir: Path):
    monkeypatch.setattr("racon.plugins.rpc.shutil.which", lambda name: None)
    host = make_host()
    service = host.services[0]
    ctx = make_ctx(host, service, workdir)
    findings = RpcPlugin(deep=True).run(host, service, ctx)
    assert findings == []
    assert len(ctx.warnings) == 1
    assert "nmap" in ctx.warnings[0]
