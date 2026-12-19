from typer.testing import CliRunner

from racon.smb_shell import (
    app,
    build_smbclient_interactive_command,
    build_smbclient_list_command,
)

runner = CliRunner()


def test_build_list_command_defaults_to_null_session():
    assert build_smbclient_list_command("10.10.10.5") == [
        "smbclient",
        "-L",
        "//10.10.10.5",
        "--port",
        "445",
        "-N",
    ]


def test_build_list_command_with_credentials_and_domain():
    command = build_smbclient_list_command(
        "10.10.10.5",
        port=139,
        username="alice",
        password="s3cret",
        domain="LAB",
        smbclient="/usr/bin/smbclient",
    )
    assert command == [
        "/usr/bin/smbclient",
        "-L",
        "//10.10.10.5",
        "--port",
        "139",
        "-U",
        "alice%s3cret",
        "-W",
        "LAB",
    ]


def test_build_interactive_command_with_share():
    assert build_smbclient_interactive_command("10.10.10.5", "Data") == [
        "smbclient",
        "//10.10.10.5/Data",
        "--port",
        "445",
        "-N",
    ]
    command = build_smbclient_interactive_command(
        "10.10.10.5",
        "Shared Files",
        username="admin",
        password="pw",
        domain="CORP",
    )
    assert command[:2] == ["smbclient", "//10.10.10.5/Shared Files"]
    assert "-U" in command and "admin%pw" in command
    assert "-W" in command and "CORP" in command
    assert "-N" not in command


def test_help_lists_options():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0, result.output
    for flag in ("--share", "--port", "--user", "--password", "--domain"):
        assert flag in result.output


def test_missing_smbclient_is_a_clear_error(monkeypatch):
    monkeypatch.setattr("racon.smb_shell.shutil.which", lambda name: None)
    result = runner.invoke(app, ["10.10.10.5"])
    assert result.exit_code == 1
    assert "smbclient was not found on PATH" in result.output


def test_list_mode_runs_smbclient_list(monkeypatch):
    calls = []
    monkeypatch.setattr("racon.smb_shell.shutil.which", lambda name: "/usr/bin/smbclient")
    monkeypatch.setattr(
        "racon.smb_shell.run_command",
        lambda command: calls.append(command) or 0,
    )
    result = runner.invoke(app, ["10.10.10.5"])
    assert result.exit_code == 0, result.output
    assert calls == [
        ["/usr/bin/smbclient", "-L", "//10.10.10.5", "--port", "445", "-N"]
    ]
    assert "null session" in result.output
    assert "To open a share interactively" in result.output


def test_share_mode_runs_interactive_smbclient(monkeypatch):
    calls = []
    monkeypatch.setattr("racon.smb_shell.shutil.which", lambda name: "/usr/bin/smbclient")
    monkeypatch.setattr(
        "racon.smb_shell.run_command",
        lambda command: calls.append(command) or 0,
    )
    result = runner.invoke(
        app,
        [
            "10.10.10.5",
            "--share",
            "Data",
            "--user",
            "alice",
            "--password",
            "wonderland",
            "--domain",
            "LAB",
        ],
    )
    assert result.exit_code == 0, result.output
    assert calls == [
        [
            "/usr/bin/smbclient",
            "//10.10.10.5/Data",
            "--port",
            "445",
            "-U",
            "alice%wonderland",
            "-W",
            "LAB",
        ]
    ]
    assert "Opening interactive SMB session" in result.output


def test_password_without_user_is_rejected(monkeypatch):
    monkeypatch.setattr("racon.smb_shell.shutil.which", lambda name: "/usr/bin/smbclient")
    result = runner.invoke(app, ["10.10.10.5", "--password", "pw"])
    assert result.exit_code == 2
    assert "--password requires --user" in result.output

