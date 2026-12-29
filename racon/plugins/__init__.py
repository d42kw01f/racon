"""Service plugins and plugin helpers."""

from collections.abc import Sequence

from .base import CheckContext, ServicePlugin, select_plugins


def default_plugins(
    *,
    ftp_dir_wordlist: Sequence[str] | None = None,
    ftp_dir_enum: bool = True,
    smb_deep: bool = False,
    smb_username: str | None = None,
    smb_password: str | None = None,
    smb_domain: str | None = None,
    dns_domain: str | None = None,
    dns_deep: bool = False,
    http_deep: bool = False,
    http_host_header: str | None = None,
    ssh_deep: bool = False,
    ssh_user: str | None = None,
    smtp_deep: bool = False,
    smtp_domain: str | None = None,
    smtp_users: str | None = None,
    usernames: Sequence[str] | None = None,
    usernames_file: str | None = None,
    snmp_deep: bool = False,
    snmp_community: str | None = None,
    snmp_communities: str | None = None,
    rpc_deep: bool = False,
    rpc_mount: bool = False,
    rpc_download: bool = False,
) -> list[ServicePlugin]:
    """Return the service plugins shipped with this version.

    ``ftp_dir_wordlist=None`` uses the plugin's built-in common-directory
    list. ``ftp_dir_enum=False`` disables post-login directory enumeration.
    """
    from .ftp import FtpPlugin
    from .smb import SmbPlugin
    from .dns import DnsPlugin
    from .http import HttpPlugin
    from .ssh import SshPlugin
    from .smtp import SmtpPlugin
    from .snmp import SnmpPlugin
    from .rpc import RpcPlugin

    return [
        FtpPlugin(
            dir_wordlist=ftp_dir_wordlist,
            enumerate_dirs=ftp_dir_enum,
        ),
        SmbPlugin(
            deep=smb_deep,
            username=smb_username,
            password=smb_password,
            domain=smb_domain,
        ),
        DnsPlugin(domain=dns_domain, deep=dns_deep),
        HttpPlugin(deep=http_deep, host_header=http_host_header),
        SshPlugin(deep=ssh_deep, user=ssh_user, extra_users=usernames),
        SmtpPlugin(
            deep=smtp_deep,
            domain=smtp_domain,
            users=smtp_users,
            extra_users_file=usernames_file,
        ),
        SnmpPlugin(
            deep=snmp_deep,
            community=snmp_community,
            communities=snmp_communities,
        ),
        RpcPlugin(
            deep=rpc_deep,
            nfs_mount=rpc_mount,
            nfs_download=rpc_download,
        ),
    ]


__all__ = ["CheckContext", "ServicePlugin", "default_plugins", "select_plugins"]
