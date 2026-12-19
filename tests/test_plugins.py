from pathlib import Path

from racon.models import Finding, Host, Service
from racon.plugins.base import CheckContext, ServicePlugin, select_plugins


class FtpLike(ServicePlugin):
    name = "ftp-like"
    service_names = frozenset({"ftp"})
    ports = frozenset({80})

    def run(self, host, service, ctx):
        return []


class PortOnly(ServicePlugin):
    name = "port-only"
    ports = frozenset({2121})

    def run(self, host, service, ctx):
        return []


class WebLike(ServicePlugin):
    name = "web-like"
    service_names = frozenset({"web"})
    ports = frozenset({2121})

    def run(self, host, service, ctx):
        return []


def test_detected_service_name_wins_over_port_hint():
    plugins = [PortOnly(), FtpLike()]
    # Port 80 would match FtpLike's port hint, and port 2121 would match
    # PortOnly, but the detected name "ftp" decides: only FtpLike runs.
    service = Service(port=2121, name="ftp")
    assert select_plugins(service, plugins) == [plugins[1]]


def test_port_hint_is_used_when_name_is_unknown():
    plugins = [WebLike(), FtpLike()]
    service = Service(port=2121, name="unknown")
    assert select_plugins(service, plugins) == [plugins[0]]


def test_port_hint_is_fallback_when_name_matches_nothing():
    plugins = [WebLike(), FtpLike()]
    service = Service(port=2121, name="something-else")
    assert select_plugins(service, plugins) == [plugins[0]]


def test_no_match_returns_empty_list():
    plugins = [WebLike(), FtpLike()]
    assert select_plugins(Service(port=9999, name="weird"), plugins) == []
    assert select_plugins(Service(port=2121, name=None), plugins) == [plugins[0]]


def test_service_name_matching_is_case_insensitive_and_trimmed():
    plugins = [FtpLike()]
    assert select_plugins(Service(port=9999, name=" FTP "), plugins) == plugins


def test_multiple_name_matches_keep_registration_order():
    first = PortOnly()
    second = FtpLike()

    class AlsoFtp(ServicePlugin):
        name = "also-ftp"
        service_names = frozenset({"ftp"})

        def run(self, host, service, ctx):
            return []

    third = AlsoFtp()
    service = Service(port=21, name="ftp")
    assert select_plugins(service, [first, second, third]) == [second, third]


def test_check_context_saves_artifact_relative_to_run_dir(workdir: Path):
    host = Host()
    service = Service(port=21, name="ftp")
    ctx = CheckContext(
        host=host,
        service=service,
        timeout=1.0,
        run_dir=workdir,
        artifact_dir=workdir / "raw" / "host" / "tcp21",
    )
    relative = ctx.save_artifact("../evil|name.txt", "payload\n")
    assert relative == "raw/host/tcp21/evil_name.txt"
    assert (workdir / relative).read_text(encoding="utf-8") == "payload\n"
    assert ctx.warnings == []
    ctx.warn("something odd")
    assert ctx.warnings == ["something odd"]


def test_check_context_rejects_empty_artifact_filename(workdir: Path):
    ctx = CheckContext(
        host=Host(),
        service=Service(port=1),
        timeout=1.0,
        run_dir=workdir,
        artifact_dir=workdir / "raw" / "x",
    )
    try:
        ctx.save_artifact("...", "x")
    except ValueError as exc:
        assert "empty" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("empty artifact name should raise ValueError")
