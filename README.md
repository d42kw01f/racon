# Racon

Local, deterministic reconnaissance companion for CTF and OSCP-style labs.
Give Racon an Nmap XML scan (or one target for a live FTP probe); it reads the
inventory, runs the enabled checks, and writes an evidence-backed report.

> **Status: Stage 1 (FTP), Stage 2 (SMB, deep tooling complete), Stage 3
> (DNS) + Stage 4 (SSH), v0.9.0.** HTTP/HTTPS and SMTP checks and the
> interactive graph report are not built yet.
> See [PLAN.md](PLAN.md).

## What it does now

- Parses Nmap XML (`nmap -oX`) into hosts, open services, versions/CPEs, NSE
  script output and scan metadata.
- **Live FTP identification (optional):** `racon --nmap-ftp TARGET` runs
  `nmap -Pn -sV -p 21 -oX - TARGET` and analyzes the result directly. The raw
  XML is saved as `nmap-ftp.xml`. Needs `nmap` on `PATH`.
- Performs a **generic TCP banner grab** on each open TCP service and records
  the banner as an info-level finding plus a raw artifact.
- **FTP plugin** (services named `ftp`, or port 21 as a fallback hint):
  - Reuses `ftp-anon` NSE output already present in the scan and reports
    "Anonymous FTP login allowed" as a high / confirmed finding.
  - Tries tiered login candidates (see below) with a hard per-service attempt
    cap, a short delay, and stops on first success. Every attempt goes into
    `ftp-auth.txt`.
  - A successful login becomes a high / confirmed finding. After a successful
    login it captures the FTP root listing (`LIST`, with `NLST` fallback) as
    an info finding and `ftp-listing.txt`.
  - **Common-directory check:** after a successful login it checks a small
    built-in list of common/default directory names (`pub`, `public`, `ftp`,
    `files`, `upload`, `uploads`, `backup`, `backups`, `admin`, `config`,
    `private`, `data`, `tmp`, `temp`, `www`, `html`, `web`, `logs`, `home`,
    `users`, `share`, `shared`, `incoming`, `anonymous`, `hidden`, `secret`,
    `old`, `test`, `dev`, `.git`) with the authenticated session. Each hit is
    an info / confirmed "FTP directory found: NAME" finding with a listing
    excerpt; full detail goes to `ftp-dirs.txt`. Use
    `--ftp-dir-wordlist FILE` for your own names, or `--no-ftp-dir-enum` to
    disable the check.
  - A small **version hint**: vsftpd 2.3.4, detected from the Nmap
    product/version fields or the FTP welcome banner, is reported as
    `high` severity with `confidence: version_match`, CVE-2011-2523 and a
    reminder to verify manually. Racon never triggers the backdoor.
- **SMB plugin** (services named `smb`, `microsoft-ds`, `netbios-ssn`, or
  ports 445 / 139 as fallback):
  - **NSE reuse:** parses SMB host/port NSE results already present in the
    scan XML. No NSE scripts are run by Racon itself.
    - `smb2-security-mode` → medium / confirmed **"SMB signing is not
      required"** (or **"SMB signing is disabled"**) with evidence + artifact.
    - `smb-protocols` listing `NT LM 0.12` → medium / confirmed **"SMBv1
      (NT LM 0.12) is supported"**.
    - `smb-vuln-*` output that reports `VULNERABLE` (but not `NOT
      VULNERABLE`) → high / likely vulnerability finding, with CVEs extracted
      from the output. MS17-010 gets the EternalBlue title. Racon never
      exploits anything.
    - `smb-enum-shares` → per-share anonymous-access findings: medium for
      anonymous read, high if write is allowed (`<none>` shares and `IPC$`
      are skipped); the NSE output is saved as evidence.
    - `smb-os-discovery` → info finding with OS / computer / domain / FQDN
      fields.
    - `smb-security-mode` → legacy signing status: disabled → medium
      “SMB signing is disabled”; supported (not required) → medium “SMB
      signing is not required”.
    - `smb-enum-users` → info finding with extracted `DOMAIN\user` accounts.
    - `smb-enum-groups` → info finding with group names and members.
    - `smb-enum-domains` → info finding with domains, password policy and
      account-lockout lines.
  - **Active SMB2 negotiate (no login):** on each matched TCP service except
    139, Racon sends one SMB2 NEGOTIATE and reads the dialect + security mode.
    Signing not required or disabled → medium / confirmed finding; signing
    required → info finding. Raw summary is in `smb-negotiate.txt`. Probe
    failures become warnings. No session, credentials, or writes.
  - Host-level NSE scripts are processed once per host (port 445 preferred
    over 139) so both ports do not duplicate the same findings.
  - **Not yet:** SMBv1 active negotiation, active MS17-010 probing, password
    brute force. Without `--deep`, share/user/group/domain/vulnerability
    results come only from NSE output already in your scan (plus the SMB2
    negotiate probe).
- **DNS plugin** (service names `domain`/`dns`/`ms-dns`, or port 53; one
  primary DNS service per host, TCP preferred over UDP):
  - **`version.bind` CHAOS TXT** → info/confirmed finding when the server
    discloses its version (`dns-version-disclosed`, artifact `dns-version.txt`).
  - **Recursion check** — sends a recursive query for `example.com` and looks
    for an answer with the RA flag → medium/confirmed
    `dns-recursion-enabled` (“DNS server allows recursion”), artifact
    `dns-recursion.txt`.
  - **Record enumeration** for a known domain (NS, SOA, A, AAAA, MX, TXT) →
    info finding `dns-records:<domain>`, artifact `dns-records.txt`.
  - **Zone transfer (AXFR)** over TCP for a known domain → on success,
    high/confirmed `dns-zone-transfer:<domain>` “DNS zone transfer allowed
    for …”, records in `dns-axfr-<domain>.txt`; failed attempts go to
    `dns-axfr-log.txt`. Failures are logged silently (normal REFUSED/failed
    transfers are not warnings).
  - Domain comes from `--dns-domain`, otherwise derived from the scan’s
    hostnames (e.g. `dc01.lab.test` also tries `lab.test`). Without a domain
    only `version.bind` and the recursion check run (a `--deep` run warns
    about the missing domain).
  - `--deep` does not change DNS behaviour: these checks already run by
    default. Only non-destructive lookups are performed (NS/SOA/A/AAAA/MX/TXT,
    CHAOS TXT, recursive example.com query, AXFR). No brute-force subdomain
    enumeration, cache snooping, spoofing or exfiltration.
- **SSH plugin** (service names `ssh`/`openssh`/`ssh-alt`, or port 22):
  - Grabs and parses the SSH banner → info `ssh-banner` (“SSH server:
    OpenSSH_8.9p1”), artifact `ssh-banner.txt`. An `SSH-1.5`/`SSH-1.99`
    banner, or NSE `sshv1` reporting “Server supports SSHv1”, → medium
    `ssh-v1-supported`.
  - Reuses NSE output already in the scan: `ssh2-enum-algos` → info
    `ssh-algorithms` and, for obvious legacy/weak tokens, medium
    `ssh-weak-algorithms`; `ssh-hostkey` → info `ssh-hostkeys`;
    `ssh-auth-methods` → info listing the supported methods; `sshv1` →
    medium `ssh-v1-supported`.
  - **`--deep` adds:**
    - Nmap: `ssh2-enum-algos,ssh-hostkey,ssh-auth-methods,sshv1` with
      `--script-args ssh_hostkey=sha256[,ssh.user=<--ssh-user>]`; raw
      `ssh-nse.xml`.
    - `ssh-audit -b --skip-rate-test -p PORT host` (falls back to omitting
      `--skip-rate-test` on older versions). Exit codes 0/2/3 are treated as
      a completed audit; `[warn]`/`[fail]` lines become medium
      `ssh-weak-algorithms` evidence. Raw `ssh-audit.txt`; if no weak lines,
      info `ssh-audit`.
    - `ssh-keyscan -p PORT -T TIMEOUT host`; Racon computes SHA256
      fingerprints itself → info `ssh-hostkeys`, raw `ssh-keyscan.txt`.
    - Missing tools become warnings. `--ssh-user USER` is only valid with
      `--deep` and is passed as `ssh.user` to `ssh-auth-methods`; without it
      Nmap's script picks a random username.
  - **Not implemented:** Metasploit `ssh_enumusers`, hydra brute force, SSH
    key cracking, port forwarding/tunneling, SCP/SFTP, command execution and
    maintaining access (post-exploitation, out of scope).
- Writes `report.md` and `findings.json`; a failing check becomes a warning,
  never a crash.

It never exploits anything and never tests write access. The generic banner
check runs only on open TCP ports; open UDP ports are listed in the inventory
but not banner-probed (DNS port/name services are actively queried by the DNS
plugin). HTTP(S) and SMTP plugins and the graph report do not exist yet.

Use it only against machines you are authorized to test (CTF labs, OSCP exam
machines, your own lab).

For SMB NSE-backed checks, include the scripts when producing the scan, e.g.:

```bash
nmap -sV -p 139,445 --script smb2-security-mode,smb-security-mode,smb-protocols,smb-enum-shares,smb-enum-users,smb-enum-groups,smb-enum-domains,smb-vuln-ms17-010,smb-os-discovery -oX scan.xml <target>
```

## Interactive SMB client (`racon-smb`)

A separate command wraps the `smbclient` binary (Kali: `sudo apt install smbclient`).

```bash
racon-smb 10.10.10.5                         # smbclient -L null session
racon-smb 10.10.10.5 --user alice --password 'pw' --domain LAB
racon-smb 10.10.10.5 --share Data --user alice --password 'pw'
racon-smb 10.10.10.5 --share Data             # anonymous share session
racon-smb 10.10.10.5 --port 139
```

- Without `--share`, it runs `smbclient -L //TARGET` (with `-N` if no
  `--user`) and then prints how to open a share.
- With `--share`, it opens smbclient's full interactive session on
  `//TARGET/SHARE`: `ls`, `cd`, `get`, `put`, etc. behave as in smbclient.
- `--user`/`--password` add `-U user%password`; `--domain` adds `-W domain`.
- Requires smbclient on `PATH`. Credentials passed as CLI args are visible in
  the local process list while it runs.

## Requirements

- **Kali Linux** (or another Linux distribution) - the supported target.
- Python 3.11+ and the `python3-venv` package.
- Nmap (`sudo apt install nmap`) to produce scan files and for the optional
  `--nmap-ftp` probe.
- Runtime dependencies: Typer, defusedxml and dnspython. Development/testing
  also uses pytest and pyftpdlib (the local FTP test/demo server).

The code uses only portable Python APIs (`pathlib`, `socket`, `ftplib`,
subprocesses with argument lists) and POSIX-style artifact paths in reports.

## Install (Kali / Linux)

Run these from the project directory:

```bash
# only if the venv module is missing
sudo apt update && sudo apt install -y python3-venv

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[dev]"        # runtime only: pip install -e .
racon --version
```

You can also run it straight from the checkout without installing the
entry point:

```bash
source .venv/bin/activate
python -m racon scan.xml
```

If `racon` is not found, check that the virtualenv is activated (or use
`python -m racon`).

## Try it without a lab

```bash
python examples/local_demo.py
```

This starts a real anonymous-FTP server on loopback (pyftpdlib, read-only root
with `notes.txt` and a `pub/` directory, synthetic `220 (vsFTPd 2.3.4)` banner),
plus SSH and SMTP banner listeners and a silent HTTP-like listener. It writes a
synthetic Nmap XML scan for their ephemeral ports, runs Racon, and leaves the
output in `results/demo/`. It only talks to `127.0.0.1`. The FTP and banner
listeners are deliberately fake lab services, not real servers. The demo needs
the dev dependencies (pyftpdlib).

## Usage

```text
racon scan.xml                                  # default: --auth anon
racon scan.xml --deep                           # deep non-destructive enumeration
racon --nmap-ftp 10.10.10.5                     # live nmap -sV -p 21 probe, then analyze
racon --nmap-ftp 10.10.10.5 --nmap-timeout 120
racon scan.xml --auth none                      # no active logins
racon scan.xml --auth defaults                  # add curated default creds
racon scan.xml --auth wordlist --users users.txt --passwords passwords.txt
racon scan.xml --ftp-dir-wordlist dirs.txt
racon scan.xml --no-ftp-dir-enum
racon scan.xml --dns-domain lab.test             # DNS records + AXFR target zone
racon scan.xml --deep --smb-user alice --smb-password wonderland --smb-domain LAB
racon scan.xml --deep --ssh-user alice            # username for ssh-auth-methods NSE
racon scan.xml --max-attempts 8 --attempt-delay 0.3
racon scan.xml --timeout 3 --workers 4
racon scan.xml --output results/my-box
python -m racon --version
```

### Deep mode — `--deep`

One flag turns on the deep, non-destructive enumeration profile for the
services Racon supports (FTP, SMB and SSH; DNS checks are already on by default
and the flag only adds a missing-domain warning for DNS):

- **FTP:** if you did not pass `--auth`, the tier becomes `defaults` (anon +
  12 curated pairs); listing, common-directory checks and the version hint
  run as usual. An explicit `--auth` (e.g. `--auth anon` or `--auth wordlist`)
  still wins. Brute-force wordlists remain explicit (`--auth wordlist`).
- **SMB**, once per host (primary SMB service, 445 preferred over 139):
  - runs Nmap NSE scripts against the SMB port:
    `smb2-security-mode,smb-security-mode,smb-protocols,smb-enum-shares,smb-enum-users,smb-enum-groups,smb-enum-domains,smb-os-discovery,smb-vuln-ms17-010`;
    their output is parsed by the normal SMB findings logic, raw XML saved as
    `smb-nse.xml`. With `--smb-user` it adds script arguments
    `smbusername`, `smbpassword` and optionally `smbdomain`;
  - runs `smbclient -L //host --port <port> -N` (null session);
    success → **medium / confirmed “SMB null session allowed (anonymous share
    listing)”**, raw output `smbclient-list.txt`. With credentials it also
    runs an authenticated listing (`-U user%password`, optional `-W domain`)
    → info `smb-authenticated-share-list`, raw `smbclient-auth.txt`;
  - runs `smbmap -H host -P port` and `enum4linux-ng -A host` (or
    `enum4linux -a host` if the -ng variant is absent), raw `smbmap.txt` /
    `enum4linux.txt`.
    - **smbmap rows are parsed:** readable/writable shares without credentials
      → medium/high `smb-anon-share:<name>` (same IDs as NSE share findings,
      so the engine merges evidence); with credentials → info
      `smb-share:<name>` “SMB share accessible: …”. `NO ACCESS` and `IPC$`
      rows are skipped. If no accessible share is parsed, a generic info
      `smbmap-enumeration` is still emitted.
    - **enum4linux users/groups are parsed:** classic `user:[…]` and
      `group:[…]` lines and SID lines such as
      `S-1-5-21-…-500 LAB\\Administrator (Local User)` →
      info `smb-users-enumerated` / `smb-groups-enumerated` (same IDs as the
      NSE findings). If no users/groups are parsed, a generic info
      `enum4linux-enumeration` is emitted.
    - With credentials, smbmap gets `-u/-p` (and `-d`), enum4linux gets
      `-u/-p` (and `-w`).
  - missing tools are warnings (you asked for deep), other tool failures are
    warnings too; auth-denied results are recorded silently.
- **SMB credentials:** `--smb-user USER`, `--smb-password PASS` and optional
  `--smb-domain DOMAIN` are only accepted with `--deep`; password/domain
  require a user. Without them all SMB tools run anonymously/null-session.
  With them, the password is passed on tool command lines (visible in local
  process listings) and is not saved in findings. Each tool has a
  300-second timeout; deep never writes or exploits anything.
- **SSH:** runs the Nmap SSH NSE set, `ssh-audit` and `ssh-keyscan` (details in
  the SSH plugin bullet above). `--ssh-user` sets the username used by
  `ssh-auth-methods`.
- Deep does **not** create new service support: services without a plugin
  still get only inventory + generic banner. And it only sees ports present in
  the XML, so scan with `-p-` if you need every port.

### Live Nmap FTP probe

`--nmap-ftp TARGET` is an alternative to passing `SCAN_XML` (do not use both).
It runs exactly:

```
nmap -Pn -sV -p 21 -oX - TARGET
```

with the given timeout (`--nmap-timeout`, default 120 seconds). Target must be
a single IP address or hostname (no ranges/CIDR). Nmap's raw XML is saved to
`<output>/nmap-ftp.xml`; output defaults to `results/ftp-<target>/`. If Nmap is
missing or fails, Racon exits nonzero with an error and writes no report.

### FTP directory enumeration

After any successful FTP login, Racon checks the directory names from the
wordlist relative to the login directory using `CWD`, then lists each hit.
It is a native `ftplib` check (no gobuster; gobuster's `dir` mode is HTTP/HTTPS
only). Default is the built-in list above, single-level. `--ftp-dir-wordlist`
takes one relative path per line (`#` comments and blank lines ignored; paths
like `pub/upload` are allowed). Results are info findings
(`ftp-dir:<name>`) plus `ftp-dirs.txt` containing found listings and misses.
No file contents are downloaded.

### Auth tiers

| `--auth` | What the FTP plugin tries |
|---|---|
| `none` | No active login attempts (NSE `ftp-anon` reuse still runs) |
| `anon` (default) | `anonymous` / `anonymous@example.com`, `anonymous` / blank, `guest` / `guest`, `guest` / blank |
| `defaults` | The `anon` candidates, then `ftp:ftp`, `admin:admin`, `admin:password`, `administrator:administrator`, `administrator:password`, `root:root`, `root:password`, `user:user`, `test:test`, `test:password`, `ftpuser:ftpuser`, `ftpuser:ftp` |
| `wordlist` | The `anon` candidates, then every `--users` x `--passwords` pair (the curated defaults are not added) |

- `--users` / `--passwords`: one entry per line; blank lines and `#` comments
  are ignored. Both files are required with `--auth wordlist`.
- `--max-attempts` (default 16) is a hard cap on login attempts per FTP
  service, including anonymous candidates.
- `--attempt-delay` (default 0.3 seconds) is the wait between attempts.
- Stop on first success. Connection/protocol errors stop further attempts for
  that service and add a warning. Rejected logins (530) are recorded but are
  not warnings.
- Every attempt is recorded in `ftp-auth.txt` (username, password, tier,
  outcome, detail).
- `--timeout` is the per-check socket timeout (default 5 seconds).

By default output goes to `results/<scan-name>/` (or `results/ftp-<target>/`
with `--nmap-ftp`):

```text
results/<scan-name>/
├── report.md             # human-readable inventory, findings, warnings
├── findings.json         # machine-readable payload (same data)
├── nmap-ftp.xml          # raw Nmap XML, only in --nmap-ftp mode
└── raw/
    └── <host>/
        └── tcp<port>/
            ├── banner.txt          # generic banner check raw log
            ├── ftp-anon-nse.txt    # NSE ftp-anon output reused from the scan
            ├── ftp-auth.txt        # FTP attempt log (when attempts ran)
            ├── ftp-listing.txt     # root listing after a successful login
            └── ftp-dirs.txt        # common-directory enumeration log
```

Exit codes: `0` on a completed scan (warnings do not change this), `1` for an
unreadable/invalid scan, a failed Nmap probe, or output error, `2` for invalid
options.

## Findings

Each finding has a `severity` (`high` / `medium` / `low` / `info`) and a
`confidence` (`confirmed` / `likely` / `version_match`). Confirmed login
successes and NSE-derived anonymous access are high severity; banners, FTP
listings and found directories are info; the vsftpd hint is high severity but
`version_match` only. Every finding carries evidence with the source check and
a path to its raw artifact (relative to the output folder).

`findings.json` contains the scan metadata, host/service inventory, findings
and warnings. `report.md` is rendered from the same payload.

## Tests

```bash
source .venv/bin/activate
pytest -q
```

162 tests; they use Nmap XML fixtures, loopback sockets, local pyftpdlib FTP
servers, a small loopback SMB2-negotiate server, a loopback UDP/TCP DNS server
with AXFR support, a loopback SSH banner server, and mocked Nmap/smbclient/
ssh-audit/ssh-keyscan subprocesses. No external targets are contacted. DNS
tests send queries only to the loopback server.

## Layout

```text
racon/
├── cli.py            CLI
├── models.py         Host, Service, Finding, Evidence, ...
├── nmap.py           Nmap XML parser
├── nmap_probe.py     optional live nmap -Pn -sV -p 21 -oX - TARGET probe
├── smb_protocol.py   minimal SMB2 NEGOTIATE probe + response parser
├── engine.py         check scheduling, dedupe, artifact folders
├── auth.py           auth tiers, candidate planning, wordlist loading
├── banner.py         generic TCP banner grab
├── smb_shell.py      `racon-smb` interactive smbclient wrapper
├── plugins/
│   ├── base.py       ServicePlugin interface, CheckContext, matcher
│   ├── ftp.py        FTP checks (NSE reuse, logins, listings, dirs, hint)
│   ├── smb.py        SMB checks (NSE reuse, signing, vuln scripts)
│   ├── dns.py        DNS checks (version.bind, recursion, records, AXFR)
│   └── ssh.py        SSH checks (banner, NSE, ssh-audit, ssh-keyscan)
└── report/           JSON payload + Markdown renderer
tests/                fixtures, tests and test FTP server helpers
examples/local_demo.py
```

See [PLAN.md](PLAN.md) for the milestone plan and remaining roadmap.
