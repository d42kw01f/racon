"""Interactive SMB client built on the ``smbclient`` binary.

``racon-smb TARGET`` lists shares with ``smbclient -L`` (null session unless
credentials are supplied). ``racon-smb TARGET --share NAME`` opens smbclient's
full interactive session for that share.
"""

from __future__ import annotations

import shutil
import subprocess
from typing import Annotated, Optional

import typer

app = typer.Typer(
    name="racon-smb",
    add_completion=False,
    no_args_is_help=True,
    help="Interactive SMB client (wraps the smbclient binary).",
)


def _auth_args(
    username: str | None, password: str | None, domain: str | None
) -> list[str]:
    args: list[str] = []
    if username is None:
        args.append("-N")
    else:
        args.extend(["-U", f"{username}%{password or ''}"])
    if domain:
        args.extend(["-W", domain])
    return args


def build_smbclient_list_command(
    target: str,
    *,
    port: int = 445,
    username: str | None = None,
    password: str | None = None,
    domain: str | None = None,
    smbclient: str = "smbclient",
) -> list[str]:
    command = [smbclient, "-L", f"//{target}", "--port", str(port)]
    command.extend(_auth_args(username, password, domain))
    return command


def build_smbclient_interactive_command(
    target: str,
    share: str,
    *,
    port: int = 445,
    username: str | None = None,
    password: str | None = None,
    domain: str | None = None,
    smbclient: str = "smbclient",
) -> list[str]:
    if not share.strip():
        raise ValueError("share must not be empty")
    command = [smbclient, f"//{target}/{share.strip()}", "--port", str(port)]
    command.extend(_auth_args(username, password, domain))
    return command


def run_command(command: list[str]) -> int:
    """Run smbclient with inherited stdio so it stays interactive."""
    return subprocess.run(command, check=False).returncode


@app.command()
def connect(
    target: Annotated[str, typer.Argument(help="Target IP address or hostname.")],
    share: Annotated[
        Optional[str],
        typer.Option(
            "--share",
            help="Share to open interactively. Omit to list shares first.",
        ),
    ] = None,
    port: Annotated[int, typer.Option("--port", help="SMB TCP port.")] = 445,
    user: Annotated[
        Optional[str],
        typer.Option("--user", help="Username. Omit for a null session."),
    ] = None,
    password: Annotated[
        Optional[str],
        typer.Option("--password", help="Password (use with --user)."),
    ] = None,
    domain: Annotated[
        Optional[str],
        typer.Option("--domain", help="Domain or workgroup."),
    ] = None,
) -> None:
    """List shares, or open an interactive smbclient session on a share."""
    target = target.strip()
    if not target or target.startswith("-") or any(ch.isspace() for ch in target):
        typer.echo("Error: provide a single target IP or hostname.", err=True)
        raise typer.Exit(code=2)
    if port < 1 or port > 65535:
        typer.echo("Error: --port must be between 1 and 65535.", err=True)
        raise typer.Exit(code=2)
    if password is not None and user is None:
        typer.echo("Error: --password requires --user.", err=True)
        raise typer.Exit(code=2)

    executable = shutil.which("smbclient")
    if not executable:
        typer.echo(
            "Error: smbclient was not found on PATH (Kali: sudo apt install smbclient).",
            err=True,
        )
        raise typer.Exit(code=1)

    if share:
        try:
            command = build_smbclient_interactive_command(
                target,
                share,
                port=port,
                username=user,
                password=password,
                domain=domain,
                smbclient=executable,
            )
        except ValueError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=2)
        typer.echo(f"Opening interactive SMB session //{target}/{share} ...")
        raise typer.Exit(code=run_command(command))

    command = build_smbclient_list_command(
        target,
        port=port,
        username=user,
        password=password,
        domain=domain,
        smbclient=executable,
    )
    typer.echo(
        f"Listing SMB shares on {target} "
        f"({'null session' if user is None else 'supplied credentials'}) ..."
    )
    code = run_command(command)
    if code == 0:
        typer.echo("")
        typer.echo(
            "To open a share interactively, rerun with --share SHARE "
            "and the same credentials."
        )
    raise typer.Exit(code=code)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
