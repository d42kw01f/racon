from racon.capabilities import (
    available_capabilities,
    capabilities_requiring_root,
    capability_by_key,
    capability_enabled,
    features_in_scan,
    selected_capabilities,
    set_capability_enabled,
)
from racon.models import Address, Host, Scan, Service
from racon.options import NfsOptions, ScanRequest


def make_scan() -> Scan:
    return Scan(
        hosts=[
            Host(
                addresses=[Address("10.0.0.5", "ipv4")],
                services=[
                    Service(port=21, protocol="tcp", name="ftp"),
                    Service(port=445, protocol="tcp", name="microsoft-ds"),
                    Service(port=53, protocol="udp", name="domain"),
                    Service(port=22, protocol="tcp", name="ssh"),
                    Service(port=587, protocol="tcp", name="submission"),
                    Service(port=161, protocol="udp", name="snmp"),
                    Service(port=111, protocol="tcp", name="rpcbind"),
                    Service(port=2049, protocol="tcp", name="nfs"),
                    Service(port=8080, protocol="tcp", name="http-alt"),
                ],
            )
        ]
    )


def test_features_in_scan_covers_all_service_families():
    assert features_in_scan(make_scan()) == {
        "ftp",
        "smb",
        "dns",
        "ssh",
        "smtp",
        "snmp",
        "http",
        "nfs",
    }


def test_capabilities_depend_on_deep_and_active_choices():
    scan = make_scan()
    request = ScanRequest(deep=True)
    selected = selected_capabilities(request, scan)
    assert "deep.ftp" in selected
    assert "deep.snmp" in selected
    assert "deep.http" in selected
    assert "deep.nfs" in selected
    assert "nfs.mount" not in selected
    assert {cap.key for cap in capabilities_requiring_root(request, scan)} == {
        "deep.snmp"
    }

    request.nfs = NfsOptions(mount=True, download=True)
    selected = selected_capabilities(request, scan)
    assert "nfs.mount" in selected
    assert "nfs.download" in selected
    assert {cap.key for cap in capabilities_requiring_root(request, scan)} == {
        "deep.snmp",
        "nfs.mount",
        "nfs.download",
    }


def test_disabling_a_capability_removes_dependents():
    scan = make_scan()
    request = ScanRequest(deep=True, nfs=NfsOptions(mount=True, download=True))
    set_capability_enabled(request, "deep.snmp", False)
    assert not capability_enabled(request, capability_by_key("deep.snmp"))
    assert "deep.snmp" not in selected_capabilities(request, scan)
    assert capability_enabled(request, capability_by_key("deep.nfs"))

    set_capability_enabled(request, "nfs.mount", False)
    selected = selected_capabilities(request, scan)
    assert "nfs.mount" not in selected
    assert "nfs.download" not in selected


def test_available_capabilities_have_unique_keys():
    keys = [cap.key for cap in available_capabilities(make_scan())]
    assert len(keys) == len(set(keys))
