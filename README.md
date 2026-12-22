# Racon

**Local, evidence-backed service enumeration from Nmap XML — for authorized CTF and OSCP-style labs.**

Racon reads an Nmap XML scan, automatically enumerates the open services it finds, and produces an interactive graph report, a Markdown report, machine-readable findings and raw evidence. It runs locally, is deterministic, and never uses AI/LLM features or remote intelligence services.

> **Authorized use only.** Run Racon only against systems you own or have explicit permission to test (CTF labs, exam machines, your own lab).

> **No AI. No LLM. No telemetry.** Racon's checks are deterministic and local: Python/socket checks, Nmap NSE scripts and the optional CLI tools you install yourself. It needs no API keys, uses no machine-learning models, sends no data to AI or remote-intelligence services, and the generated report makes no network requests.

## Screenshots

*Screenshots use the synthetic showcase sample report — they are not from a real target.*

![Racon interactive report in dark theme: host, port and finding graph with overview and scope tree](docs/report-dark-overview.png)

**Dark theme —** hosts connect to services and findings; the scope tree lists every host and port, and the right-hand inspector becomes a full findings explorer. Use the header button to switch to light mode.

![Racon interactive report in light theme with the SMB port inspector open showing CVE and user findings](docs/report-light-smb.png)

**Light theme —** clicking a port (here `445/tcp smb`) shows product/version, CVE chips, findings, user enumeration results, evidence, artifacts and raw NSE output.

## Supported services

| Service | Default checks | `--deep` adds |
|---|---|---|
| **FTP** (21) | NSE `ftp-anon` reuse; tiered login attempts (`anon` by default); root listing and common-directory checks after login; vsftpd 2.3.4 version hint | If `--auth` is not given, switches to the `defaults` credential tier (anonymous + 12 curated pairs); directory checks and listings are the same |
| **SMB** (139/445) | NSE reuse: signing, SMBv1, `smb-vuln-*`, shares, OS, users/groups/domains; active SMB2 negotiate signing check | Runs SMB NSE scripts; `smbclient -L` null-session and optional authenticated listing; `smbmap`; `enum4linux[-ng]`; structured share/user/group findings |
| **DNS** (53/UDP or TCP) | `version.bind`, recursion check, NS/SOA/A/AAAA/MX/TXT enumeration and AXFR for a known domain | No extra checks — these already run by default |
| **SSH** (22) | Banner/version parsing; NSE reuse: algorithms, host keys, authentication methods, SSHv1 | Runs SSH NSE scripts; `ssh-audit`; `ssh-keyscan` host keys with SHA256 fingerprints |
| **SMTP** (25, 465, 587) | Native banner + `EHLO` capability/AUTH parsing (implicit TLS on 465); NSE reuse: commands, enumerated users, NTLM info, open relay, `smtp-vuln-*` VULNERABLE results | Runs `smtp-commands`, `smtp-enum-users`, `smtp-ntlm-info`, `smtp-open-relay` via Nmap; MX/SPF/DMARC lookups for `--smtp-domain` |
| **SNMP** (161/UDP) | NSE reuse: `snmp-brute` communities, `snmp-info`, `snmp-sysdescr`, interfaces, netstat, processes, Windows system/users/shares/services/software | Runs `snmp-brute` for community discovery, then enumerates with Nmap SNMP scripts using the first valid community (or `--snmp-community`) |
| **NFS / rpcbind** (111, 2049) | NSE reuse: `rpcinfo`, `nfs-showmount` exports, `nfs-ls` file listings, `nfs-statfs` | Runs `rpcinfo,nfs-showmount,nfs-ls,nfs-statfs` via Nmap; flags world-accessible and writable exports. Optional `--nfs-mount` (root) mounts exports read-only and lists files; `--nfs-download` retrieves readable files |

**HTTP/HTTPS is intentionally not covered** — use manual tools for web. Other services and AD-specific enumeration (LDAP, Kerberos, AD CS) are not implemented yet. Racon only works on ports present in the input XML; it does not discover hosts or scan ports itself (except the optional single-target FTP probe described below).

## Requirements

- Kali Linux or another Linux distribution (the intended runtime)
- Python **3.11+** and `python3-venv`
- Nmap (`sudo apt install nmap`) — to produce the XML and for the optional live FTP probe
- Runtime Python dependencies are installed automatically: Typer, Rich, defusedxml, dnspython

Optional tools for `--deep` (missing tools are reported as warnings and skipped):

| Service | Tools |
|---|---|
| SMB | `nmap`, `smbclient`, `smbmap`, `enum4linux-ng` or `enum4linux` |
| SSH | `nmap`, `ssh-audit`, `ssh-keyscan` (from `openssh-client`) |
| SMTP | `nmap` (SMTP NSE scripts) |
| SNMP | `nmap` (SNMP NSE scripts; `snmp-brute` may need root / raw-packet privileges) |
| NFS / rpcbind | `nmap` (RPC/NFS NSE scripts); `mount`, `umount`, `find` (only for `--nfs-mount`) |

On Kali these are available from apt. Install the ones you need, for example:

```bash
sudo apt update
sudo apt install nmap smbclient smbmap enum4linux-ng ssh-audit openssh-client
```

## Installation

```bash
git clone https://github.com/d42kw01f/racon.git
cd racon

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e .
racon --version
```

To also run the test suite and local demo:

```bash
pip install -e ".[dev]"
```

If the `racon` command is not found, make sure the virtual environment is active, or use `python -m racon`.

## Quick start

```bash
# 1. Produce a full-port Nmap scan with service detection
sudo nmap -sV -sC -p- -oX scan.xml <TARGET>

# 2. Enumerate every supported service in the scan
racon scan.xml --deep

# 3. Read the report
xdg-open results/scan/report.html
```

A default Nmap scan only covers the top ports. Use `-p-` (and UDP scanning where relevant, e.g. DNS/53, SNMP/161) if you want Racon to see those services. Racon does not rescan the target.

## Interactive graph report

Every run writes a self-contained **`report.html`** alongside the Markdown and JSON reports. Open it directly in any modern browser — no server, CDN or internet connection is needed:

```bash
xdg-open results/<scan-name>/report.html
```

- **Graph:** host nodes connect to port/service nodes, and (toggleable) finding nodes connect to their port. The host badge shows the port count; severity rings/badges and finding colours make notable ports stand out. Drag to pan, scroll to zoom, use **Fit** to reset.
- **Click a host, port or finding:** the right-hand inspector shows the full story. A port shows product/version, CPEs, severity summary, every finding (severity, confidence, category, CVE chips, evidence, artifact links, next steps), raw NSE script output in collapsible blocks, and warnings. Hosts show addresses, hostnames, OS matches, services, host-level findings/scripts and warnings.
- **Search** (press `/`) across hosts, ports, services, CVEs and evidence text; matching nodes stay bright while others dim. The Scope tree on the left lists every host and port and jumps straight to it.
- **Severity chips** and the **Show findings on graph** switch filter finding nodes. They affect the graph only — the inspector always lists every finding for the selected host/port.
- **Dark and light themes** — the button in the header switches themes; the choice is remembered in the browser (when local storage is available).
- The complete `findings.json` payload is embedded in the page, so `report.html` works on its own (the `report.md` and `findings.json` links open the neighbouring files). Artifact links are relative to the report directory. The page makes no network requests.

## Live terminal dashboard

In an interactive terminal, Racon shows the scan while it runs instead of a wall of log lines:

![Racon live terminal dashboard: active checks, recently finished results, and the completion panel with clickable report links](docs/terminal-dashboard.png)

*The live dashboard mid-scan (top) and the final completion panel (bottom).*

- **ACTIVE** lists the checks currently running, with their target, service and check name.
- **RECENTLY FINISHED** moves each completed check below with a green tick (or a yellow `!` when there were warnings), its finding/warning counts and duration.
- The progress bar, finished-check total, finding count, warning count and elapsed time update live. When the report is written, a **SCAN COMPLETE** panel shows the summary, top findings and clickable paths for `report.html`, `report.md`, `findings.json` and `raw/`.

### Optional inputs

Before the live scan starts, Racon looks at the parsed XML and offers to collect optional context without rerunning the command:

- **DNS domain** and **SMTP domain** when those services are present;
- with `--deep`: **SMB username/password/domain**, **SSH username** and **SNMP community**.

Answer `y` at the prompt, fill in only what you need, and leave any answer blank to skip it. Passwords are hidden while typing, and prompts are skipped for values already supplied on the command line. Press Enter at the initial confirmation to skip all optional inputs.

The live dashboard and prompts are only used when stdin and stdout are terminals; pipes, logs and CI get the classic output automatically. Use `--plain` to force the classic output and skip prompts in an interactive terminal.

## Usage

```bash
racon scan.xml                                  # default --auth anon
racon scan.xml --deep                           # deep non-destructive enumeration
racon --nmap-ftp 10.10.10.5                     # live nmap -sV -p 21 probe, then analyze
racon scan.xml --auth none                      # no active FTP logins
racon scan.xml --auth defaults                  # curated FTP credentials
racon scan.xml --auth wordlist --users users.txt --passwords passwords.txt
racon scan.xml --ftp-dir-wordlist dirs.txt
racon scan.xml --no-ftp-dir-enum
racon scan.xml --dns-domain lab.test            # DNS records + AXFR target zone
racon scan.xml --deep --smb-user alice --smb-password 'pw' --smb-domain LAB
racon scan.xml --deep --ssh-user alice          # username for ssh-auth-methods
racon scan.xml --smtp-domain lab.test           # EHLO domain + deep MX/SPF/DMARC lookups
racon scan.xml --deep --smtp-users users.txt    # userdb for Nmap smtp-enum-users
racon scan.xml --deep --snmp-community public   # skip community discovery
racon scan.xml --deep --snmp-communities communities.txt
sudo racon scan.xml --deep --nfs-mount         # read-only mount + list NFS exports
sudo racon scan.xml --deep --nfs-mount --nfs-download  # also download readable files
racon scan.xml --timeout 3 --workers 4 --output results/my-box
```

Run `racon --help` for the complete option list.

`--nfs-mount` needs root. If `racon` is installed in a user-local path (for example with pipx), run it as `sudo "$(command -v racon)" scan.xml --deep --nfs-mount`.

### Main options

| Option | Meaning |
|---|---|
| `SCAN_XML` | Nmap XML scan (`nmap -oX`). Omit when using `--nmap-ftp`. |
| `-o`, `--output PATH` | Output directory (default `results/<scan-name>/`). |
| `--deep` | Enable the deep enumeration profile for supported services. |
| `--plain` | Disable the live terminal dashboard and optional input prompts (classic output). Automatic when not running in a terminal. |
| `--timeout SECONDS` | Per-check socket timeout (default 5). |
| `--workers N` | Number of checks run in parallel (default 4). |
| `--auth none\|anon\|defaults\|wordlist` | FTP login tier. Default: `anon`, or `defaults` when `--deep` is used. |
| `--users FILE`, `--passwords FILE` | One entry per line, `#` comments ignored. Both required with `--auth wordlist`. |
| `--max-attempts N` | Hard cap on FTP login attempts per service (default 16). |
| `--attempt-delay SECONDS` | Delay between FTP login attempts (default 0.3). |
| `--ftp-dir-wordlist FILE` | Custom directory-name list for FTP (one relative path per line). |
| `--no-ftp-dir-enum` | Disable the FTP directory check. |
| `--dns-domain NAME` | Domain/zone for DNS records and AXFR (otherwise derived from scan hostnames). |
| `--smb-user`, `--smb-password`, `--smb-domain` | Authenticated SMB deep-tool runs; only valid with `--deep`. Password/domain require a user. |
| `--ssh-user USER` | Username passed to Nmap's `ssh-auth-methods`; only valid with `--deep`. |
| `--smtp-domain NAME` | Domain used in the SMTP `EHLO`, Nmap `smtp.domain`, and deep MX/SPF/DMARC lookups. |
| `--smtp-users FILE` | Username list (one per line) passed to Nmap `smtp-enum-users` as `userdb`; only valid with `--deep`. |
| `--snmp-community TEXT` | Community string to use directly for SNMP deep enumeration (skips `snmp-brute`); only valid with `--deep`. |
| `--snmp-communities FILE` | Community-string wordlist passed to Nmap `snmp-brute` as `snmp-brute.communitiesdb`; only valid with `--deep` and not combinable with `--snmp-community`. |
| `--nfs-mount` | With `--deep`, mount exports discovered by `nfs-showmount`/`nfs-ls` **read-only** and list their files (requires root; limits below). |
| `--nfs-download` | With `--nfs-mount`, also download readable regular files from the read-only mount into `raw/.../nfs-downloads/`. |
| `--nmap-ftp TARGET` | Run `nmap -Pn -sV -p 21 -oX - TARGET` first, then analyze. Single IP/hostname only. |
| `--nmap-timeout SECONDS` | Timeout for the live FTP probe (default 120). |

### Deep mode

`--deep` turns on the active enumeration profile for the services Racon supports:

- **FTP:** default FTP credential tier becomes `defaults` (anonymous + 12 curated pairs) unless `--auth` is passed explicitly. Directory enumeration and the version hint still run.
- **SMB:** runs `smb2-security-mode,smb-security-mode,smb-protocols,smb-enum-shares,smb-enum-users,smb-enum-groups,smb-enum-domains,smb-os-discovery,smb-vuln-ms17-010` via Nmap; then `smbclient -L` null-session listing, `smbmap`, and `enum4linux-ng -A` (or `enum4linux -a`). Tool output is parsed into findings and saved as raw artifacts.
- **SSH:** runs `ssh2-enum-algos,ssh-hostkey,ssh-auth-methods,sshv1` via Nmap; `ssh-audit` for weak/legacy algorithms; `ssh-keyscan` for host keys (SHA256 fingerprints computed locally).
- **SMTP:** runs `smtp-commands,smtp-enum-users,smtp-ntlm-info,smtp-open-relay` via Nmap. With `--smtp-domain`, adds `smtp.domain=…` (also used by the native `EHLO`), and performs MX/SPF/DMARC lookups through the system resolver. With `--smtp-users`, passes `userdb=…` to `smtp-enum-users`.
- **SNMP:** runs `snmp-brute` over UDP (Nmap's bundled community list by default, or `--snmp-communities FILE`) to find valid community strings. If one is found — or if `--snmp-community` is supplied — runs `snmp-info,snmp-sysdescr,snmp-interfaces,snmp-netstat,snmp-processes,snmp-win32-system,snmp-win32-users,snmp-win32-shares,snmp-win32-services,snmp-win32-software` with `creds.snmp=<community>,snmp.version=v2c`.
- **NFS / rpcbind:** once per host (primary RPC service preferred), runs `rpcinfo,nfs-showmount,nfs-ls,nfs-statfs` via Nmap against ports 111, 2049 and any other matched RPC ports (including dynamic `mountd`/`nlockmgr` ports). With `--nfs-mount` (root), mounts the discovered exports read-only and lists their files; see NFS notes.
- **DNS:** checks are already active in the default run; `--deep` only adds a warning when no domain is known for record/AXFR checks.

Deep tools run anonymously unless credentials are supplied. For SMB:

```bash
racon scan.xml --deep --smb-user alice --smb-password 'wonderland' --smb-domain LAB
```

With credentials, the Nmap SMB scripts, authenticated `smbclient -L`, `smbmap` and `enum4linux[-ng]` all receive the username/password; SMB null-session checking still runs separately. Credentials appear in local subprocess argument lists while tools run, so protect your shell history/process list accordingly. Missing tools produce warnings; each deep tool has a 300-second timeout. Authentication-denied outcomes are recorded silently rather than as warnings.

### FTP credential tiers

| `--auth` | What Racon tries |
|---|---|
| `none` | No active login attempts (NSE `ftp-anon` reuse still applies) |
| `anon` (default) | anonymous and guest candidates with blank/example passwords |
| `defaults` | `anon` candidates plus 12 common username/password pairs |
| `wordlist` | `anon` candidates plus every `--users` × `--passwords` pair (curated defaults are not added) |

Racon stops at the first successful FTP login, applies `--max-attempts` per service, and logs every attempt to `ftp-auth.txt`. Rejected logins are recorded but are not warnings.

### FTP directory checks

After a successful FTP login, Racon checks 30 built-in common directory names relative to the login directory with `CWD`, then lists each hit. Use `--ftp-dir-wordlist FILE` for custom relative paths or `--no-ftp-dir-enum` to disable this. Results are info findings plus `ftp-dirs.txt`. **No file contents are downloaded.**

### DNS notes

DNS checks run once per host on the primary DNS service (TCP preferred over UDP when both are present). The domain comes from `--dns-domain` or is derived from scan hostnames (e.g. `dc01.lab.test` also tries `lab.test`). Without a domain, only `version.bind` and the recursion check run. `--deep` then warns and suggests `--dns-domain`.

### SMTP notes

The SMTP plugin matches services named `smtp`, `smtps`, `submission` or `smtp-alt`, and ports 25, 465 and 587. Every default run reads the greeting and sends `EHLO <domain>` (domain from `--smtp-domain`, default `racon.local`), saving the transcript to `smtp-session.txt`. Capabilities and advertised `AUTH` mechanisms become info findings (`smtp-commands`, `smtp-auth-methods`). Port 465 / service name `smtps` uses implicit TLS with certificate verification disabled for enumeration; STARTTLS upgrade is **not** attempted.

Reused NSE output becomes:

- `smtp-commands` → capabilities info
- `smtp-enum-users` → info `smtp-users-enumerated` (`RCPT, root` / `VRFY, admin` lines)
- `smtp-ntlm-info` → info `smtp-ntlm-info`
- `smtp-open-relay` → **high / confirmed** `smtp-open-relay` “SMTP server is an open relay”
- `smtp-vuln-*` with a VULNERABLE result → **high / likely** finding (the NSE script id is used as the finding id)

Deep mode runs the four enumeration scripts above with Nmap and saves `smtp-nse.xml`. The Nmap `userdb` for `smtp-enum-users` can be set with `--smtp-users FILE`; the default Nmap user database is used otherwise. With `--smtp-domain` on the primary SMTP service, deep mode also looks up **MX**, **SPF** (TXT starting `v=spf1`) and **DMARC** (TXT at `_dmarc.<domain>`) via the system DNS resolver and writes `smtp-mail-dns.txt`. No SMTP emails are sent, and no SMTP authentication/password guessing is performed.

### SNMP notes

The SNMP plugin matches services named `snmp`, or port 161/UDP. Without `--deep`, it only parses NSE output already present in the scan XML:

- `snmp-brute` valid community lines (`public - Valid credentials`) → **high / confirmed** `snmp-community` “SNMP community string accepted”
- `snmp-info`, `snmp-sysdescr`, `snmp-interfaces`, `snmp-netstat`, `snmp-processes`, `snmp-win32-system`, `snmp-win32-users`, `snmp-win32-shares`, `snmp-win32-services`, `snmp-win32-software` → an **info** finding per script, with raw output saved as `snmp-<script>-nse.txt`

With `--deep`, Racon runs two Nmap stages over UDP:

1. `nmap -Pn -sU -p <port> --script snmp-brute [--script-args snmp-brute.communitiesdb=FILE] -oX - HOST`
   - default community list: Nmap's bundled `nselib/data/snmpcommunities.lst`
   - raw XML saved as `snmp-brute.xml`
2. with the first valid community (or `--snmp-community`), runs the enumeration script set above using `--script-args creds.snmp=<community>,snmp.version=v2c`
   - raw XML saved as `snmp-enum.xml`

`--snmp-community` skips stage 1. `--snmp-community` and `--snmp-communities` are mutually exclusive. A valid community discovered through `snmp-brute` becomes the **high / confirmed** `snmp-community` finding. UDP scanning and `snmp-brute` generally require root/raw-socket privileges on Kali. Racon never calls `snmpset`, never checks write access, and does not query trap port 162/UDP.

**Not implemented:** SNMPv3 username/auth/priv credential guessing or offline cracking, Metasploit `snmp_login`/`snmp_enum*`, `onesixtyone`/`snmp-check`/`snmpwalk` wrappers, SNMP write tests or device configuration changes.

### NFS / rpcbind (RPC) notes

The RPC plugin matches `rpcbind`, `sunrpc`, `portmapper`, `nfs`, `nfs_acl`, `mountd`, `rquotad`, `nlockmgr` and `status` services, plus ports 111 and 2049. One primary service per host is processed (TCP 111 preferred, then UDP 111, then 2049/TCP) to avoid duplicates.

Without `--deep`, it parses NSE output already in the scan XML:

- `rpcinfo` → info `rpcinfo` “RPC programs registered with rpcbind”
- `nfs-showmount` → info `nfs-exports` “NFS exports available (N)”; exports with client `*` or `0.0.0.0/0` → **medium / confirmed** `nfs-world-export`
- `nfs-ls` → info `nfs-ls` “NFS file listings”; volumes whose access flags include `Modify`, `Extend` or `Delete` → **high / confirmed** `nfs-writable-exports`
- `nfs-statfs` → info `nfs-statfs` “NFS filesystem statistics”

With `--deep`, Racon runs once per host:

```text
nmap -Pn -p 111,2049[,other matched RPC ports] --script rpcinfo,nfs-showmount,nfs-ls,nfs-statfs -oX - HOST
```

Raw XML is saved as `rpc-nse.xml`; per-script output is `rpcinfo-nse.txt`, `nfs-showmount-nse.txt`, `nfs-ls-nse.txt` and `nfs-statfs-nse.txt`. By default Racon does not mount shares or download contents. Export options such as `ro`/`rw` and `no_root_squash` are not shown by `nfs-showmount`, so writable is inferred only from `nfs-ls` access flags. The `showmount` and `rpcinfo` binaries are not wrapped separately; the Nmap NSE equivalents are used. MSRPC (Windows RPC on 135/593) is not part of this plugin.

#### Read-only NFS export browsing (`--nfs-mount`)

Add `--nfs-mount` to `--deep` (and run as root). Racon takes export paths discovered by `nfs-showmount` (falling back to `nfs-ls` volumes), mounts up to 8 exports one at a time with:

```text
mount -t nfs -o ro,nolock,soft,timeo=30,retrans=2 HOST:/export TEMPDIR
```

It lists up to 6 levels and 1000 entries per export with `find` (not following symlinks), saves the listing as `nfs-browse-01.txt` (numbers follow the export order) and creates an info finding `nfs-browse:N`. Each successful mount is unmounted with `umount -l` afterwards (a failed unmount is recorded as a warning). Racon mounts **read-only**, never writes to the export, and only removes unmounted temporary directories.

Add `--nfs-download` to also copy readable regular files from the read-only mount. Limits: **20 files per export**, **2 MiB per file** and **20 MiB total per export**. Files land under `raw/<host>/<proto><port>/nfs-downloads/export-NN/...` and appear as evidence on an info finding `nfs-download:N`. Directories and symlinks are not downloaded; listing paths are filtered so they cannot escape the export.

`--nfs-mount` requires `--deep`; `--nfs-download` requires `--nfs-mount`. If Racon is not running as root, or `mount`/`umount`/`find` is missing, the browse step records a warning and skips. A failed mount, failed listing or failed unmount is a warning; the scan continues. Listings are truncated to the entry limit, and listing or download failures never abort other checks.

### Interactive SMB client (`racon-smb`)

A separate command wraps `smbclient` for manual browsing after Racon has enumerated SMB:

```bash
racon-smb 10.10.10.5                                  # smbclient -L null session
racon-smb 10.10.10.5 --user alice --password 'pw' --domain LAB
racon-smb 10.10.10.5 --share Data --user alice --password 'pw'
racon-smb 10.10.10.5 --share Data                      # anonymous share session
racon-smb 10.10.10.5 --port 139
```

- Without `--share`, it runs `smbclient -L` and prints how to open a share.
- With `--share`, it opens an **interactive** smbclient session; commands you type there (`ls`, `get`, `put`, etc.) behave exactly as in smbclient. This is manual and outside Racon's read-only checks.
- Credentials passed as CLI arguments are visible in the local process list.

## Live Nmap FTP probe

`--nmap-ftp TARGET` is an alternative to supplying a scan file (do not use both). It runs:

```text
nmap -Pn -sV -p 21 -oX - TARGET
```

with `--nmap-timeout` (default 120 s), saves the raw XML as `<output>/nmap-ftp.xml`, and analyzes it. `TARGET` must be a single IP address or hostname — no ranges or CIDR. If Nmap is missing or fails, Racon exits nonzero with an error and writes no report.

## Output and findings

Default output directory is `results/<scan-name>/` (or `results/ftp-<target>/` for the live probe):

```text
results/<scan-name>/
├── report.html           # interactive graph + findings explorer (open in a browser)
├── report.md             # human-readable inventory, findings and warnings
├── findings.json         # machine-readable payload (same data)
├── nmap-ftp.xml          # raw Nmap XML (live FTP probe only)
└── raw/
    └── <host>/
        └── <proto><port>/
            ├── banner.txt              # generic TCP banner check
            ├── ftp-auth.txt            # FTP attempt log
            ├── ftp-listing.txt         # root listing after login
            ├── ftp-dirs.txt            # directory enumeration
            ├── smb-nse.xml             # SMB NSE run (--deep)
            ├── smbmap.txt              # smbmap output (--deep)
            ├── enum4linux.txt          # enum4linux output (--deep)
            ├── ssh-banner.txt          # SSH banner
            ├── ssh-audit.txt           # ssh-audit output (--deep)
            ├── nfs-browse-01.txt       # read-only NFS export listing (--nfs-mount)
            ├── nfs-downloads/          # downloaded NFS files (--nfs-download)
            └── ...                     # per-service raw evidence
```

Each finding includes:

- `severity`: `high`, `medium`, `low` or `info`
- `confidence`: `confirmed`, `likely` or `version_match`
- one or more evidence entries: source check, excerpt, and path to the raw artifact (relative to the output directory)

`findings.json` contains scan metadata, host/service inventory, findings and warnings. `report.md` and `report.html` are rendered from the same payload.

Exit codes: `0` for a completed scan (warnings do not change this), `1` for an unreadable/invalid scan, a failed Nmap probe or output error, `2` for invalid options.

## Try the local demo

After installing the dev extras:

```bash
python examples/local_demo.py
```

This starts fake services on loopback (including a pyftpdlib anonymous FTP server), writes a synthetic Nmap XML scan for their ephemeral ports, runs Racon and leaves output in `results/demo/`. It never contacts external targets.

## Limitations and scope

Racon is a **non-destructive enumeration** tool, not an exploitation framework.

- **Not implemented yet:** HTTP/HTTPS, databases, MSRPC (Windows RPC on 135/593), RDP, WinRM and other services; AD-specific enumeration (LDAP, Kerberos, AD CS).
- **Within current plugins:** no SMBv1 active negotiation, no active MS17-010 probing; no DNS subdomain brute force or cache snooping; no SSH user enumeration (Metasploit `ssh_enumusers`) or brute force; no SMTP STARTTLS upgrade, SMTP auth brute force, spoofing, injection, phishing mail sending, or `swaks`/`sendemail`/`smtp-user-enum` wrappers. SMTP user enumeration and open-relay testing rely on Nmap NSE scripts. No SNMPv3 credential testing, write access checks or trap-port probing; SNMP enumeration uses Nmap NSE scripts only. NFS is not mounted and no file contents are downloaded; export options/no-root-squash are not verified.
- **Never automated:** exploitation, post-exploitation, write tests, file content downloads, password brute force beyond the bounded FTP tiers/opt-in wordlist.
- The generic banner grab runs on open TCP ports only. UDP services are inventory-only except DNS.
- Deep-tool output formats can vary by version; tests use mocked tool subprocesses and loopback fixture servers. Real Kali/tool smoke testing is recommended before relying on a new environment.

## Testing

```bash
source .venv/bin/activate
pytest -q
```

The suite uses Nmap XML fixtures, loopback servers (FTP, SMB2-negotiate, UDP/TCP DNS with AXFR, SSH banner, SMTP plain/implicit TLS) and mocked Nmap/smbclient/ssh-audit/ssh-keyscan subprocesses. No external targets are contacted.

## Project layout

```text
racon/
├── cli.py            CLI
├── models.py         Host, Service, Finding, Evidence, ...
├── nmap.py           Nmap XML parser
├── nmap_probe.py     optional live nmap -Pn -sV -p 21 probe
├── smb_protocol.py   minimal SMB2 NEGOTIATE probe + parser
├── engine.py         check scheduling, dedupe, artifacts
├── terminal.py       live terminal dashboard and optional interactive prompts
├── auth.py           FTP credential tiers and wordlist loading
├── banner.py         generic TCP banner grab
├── smb_shell.py      `racon-smb` interactive smbclient wrapper
├── plugins/
│   ├── base.py       ServicePlugin interface and CheckContext
│   ├── ftp.py        FTP checks
│   ├── smb.py        SMB checks
│   ├── dns.py        DNS checks
│   ├── ssh.py        SSH checks
│   ├── smtp.py       SMTP checks
│   ├── snmp.py       SNMP checks
│   └── rpc.py        RPC / rpcbind / NFS checks
└── report/           JSON payload + Markdown/HTML renderers
tests/                fixtures, tests and loopback test servers
examples/local_demo.py
docs/                 README screenshots (synthetic sample data)
```
