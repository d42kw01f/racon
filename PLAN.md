# Racon - Build Plan (foundation first)

_Status: v0.9.0 adds Stage 4 SSH: banner parsing, NSE reuse, deep Nmap SSH scripts, ssh-audit and ssh-keyscan, `--ssh-user`. Verified on the Windows dev machine; Kali/Linux smoke test pending. HTTP/HTTPS remains parked; AD enumeration deferred; no later stage starts without a go-ahead._

Racon is a local, deterministic reconnaissance companion for CTF and
OSCP-style labs. Give it an Nmap XML scan; it runs service-specific checks
plus limited login probes, then produces evidence-backed findings and an
offline interactive report.

**Input:** an existing Nmap XML scan, e.g. `nmap -sV -sC -p- -oX scan.xml <target>`,
or one target with `--nmap-ftp TARGET` for a live FTP-only Nmap probe.
**Output:** a ranked findings list and (later) a clickable graph report.

Racon is **not** a Nessus/OpenVAS-style vulnerability scanner, an exploitation
tool, a brute-force framework, or an AI/LLM tool.

## 1. Decisions locked so far

- **Language:** Python 3.11+.
- **Input:** existing Nmap XML, plus an optional single-target live FTP probe
  (`--nmap-ftp TARGET` runs `nmap -Pn -sV -p 21 -oX - TARGET`). Racon does not
  run a general port scan.
- **Runtime:** local and offline. No telemetry, no CDN assets, no LLM calls.
- **Only authorized targets:** CTF labs / exam machines.
- **Current stage:** Stages 0-4 (foundation, FTP, SMB, DNS, SSH) are implemented. The next stage starts only when you say so.
- **HTTP / HTTPS is parked** until you explicitly say to pick it up.
- **One stage at a time:** no later stage begins without your go-ahead.
- **Evidence rule:** every finding has evidence and a confidence level;
  severity is not confidence. Version-to-CVE matches are hypotheses only.
- **No auto-exploitation.**
- **Safe auth defaults:** only anonymous / guest / blank logins by default.
  Default-credential and wordlist tiers are opt-in, capped and rate-limited.
  Every attempt is logged.

## 2. Stage order

| Stage | Status | Scope |
|---|---|---|
| **Stage 0 - Foundation** | **Implemented** | Project scaffold, Nmap XML parser, data model, plugin API/registry, check engine, generic banner grab, JSON + Markdown inventory report, tests |
| **Stage 1 - FTP (21)** | **Implemented** - v0.3.0 | FTP banner/version, anonymous login (default tier), opt-in expanded default creds, NSE `ftp-anon` reuse, root listing, common-directory enumeration, live Nmap FTP probe, version-match hints |
| **Stage 2 - SMB (139/445)** | **Implemented** - v0.4.0 | SMB NSE reuse (signing, SMBv1, `smb-vuln-*`, shares, OS discovery) + active SMB2 negotiate signing check |
| **Stage 3 - DNS (53/UDP+TCP)** | **Implemented** - v0.7.0 | version.bind CHAOS TXT, recursion check, NS/SOA/A/AAAA/MX/TXT enumeration, AXFR zone transfer; `--dns-domain` option |
| **Stage 4 - SSH (22)** | **Implemented** - v0.9.0 | Banner/version + SSHv1 hint, NSE reuse (algorithms, hostkeys, auth methods, sshv1); deep: Nmap SSH scripts, ssh-audit, ssh-keyscan, `--ssh-user` |
| Interactive graph report | Deferred; timing to be decided | Single-file offline HTML: host -> service -> finding, click for details, filters |
| HTTP / HTTPS | **Parked until you say so** | Nothing scheduled |
| SMTP | Deferred; order not decided | Details from earlier draft remain ideas only |
| Databases, RDP, SNMP, LDAP, NFS, WinRM; credential reuse; AutoRecon import; Docker | Backlog | Later |

Stages 0, 1, 2, 3 and 4 are complete (162 tests), with SMB deep tooling completed in v0.8.0 and SSH added in v0.9.0. Nothing in this table commits us to starting a later stage without your explicit go-ahead.

## 3. Stage 0 - Foundation (implemented)

**Goal:** read an Nmap scan in, produce a clean structured inventory and report.
No service-specific logic at all.

### In scope

1. **Project scaffold**
   - `pyproject.toml`, `racon/` package, `tests/`, `.gitignore`, README.
   - Console entry point: `racon scan.xml` (plus `--output`, `--help`, `--version`).
   - Python 3.11+, Typer for CLI, pytest for tests.
2. **Nmap XML parser** (`racon/nmap.py`)
   - host: IPv4/IPv6, MAC, hostnames, up/down status;
   - ports: protocol, portid, state (only `open` becomes a Service), reason;
   - service: name, product, version, extrainfo, tunnel, CPE;
   - NSE `<script id=... output=...>` results, kept with the service;
   - OS matches if present; scan metadata (args, start time).
   - Safe XML parsing; friendly error for invalid/non-Nmap files.
3. **Data model** (`racon/models.py`)
   - `Host`, `Service`, `ScriptResult`, `Evidence`, `Finding`, `Severity`,
     `Confidence`.
   - `Finding` fields: id, host, port, service, title, category, severity,
     confidence, evidence list, optional cve, next_steps.
4. **Plugin interface and registry** (`racon/plugins/base.py`, `racon/engine.py`)
   - A plugin declares which service names (and fallback ports) it handles.
   - Matcher: detected service name first, port list only as a hint.
   - No concrete service plugins are written in Stage 0.
5. **Check engine**
   - Runs checks in a small thread pool (default 4 workers).
   - Per-check timeout, raw stdout/stderr saved under `results/<scan>/raw/`.
   - A failed check becomes a warning, never a crash.
   - Dedupe findings and merge evidence (host, port, check id).
6. **Generic banner grab** (the only built-in check in Stage 0)
   - For every open port: connect, read up to a small limit with a short
     timeout, record the banner as an info-level observation.
   - It does not send protocol-specific probes and does not attempt logins.
7. **Reports**
   - `findings.json`: machine-readable inventory + findings.
   - `report.md`: host list, open ports, detected services/versions, banners.
   - Stable ordering: host, then port.
8. **Tests**
   - Fixture Nmap XML files: single host, multiple hosts, scripts, closed and
     filtered ports, missing service fields.
   - Tests for parser, matcher, engine timeouts/dedupe and report output.
   - No live network in the test suite.

### Explicitly out of scope for Stage 0

- Any FTP-specific logic (banner parsing, anonymous login, NSE invocation).
- Any credential attempts or auth engine behavior.
- HTTP probing, graph UI, external tool wrappers.

### Done when

- `racon scan.xml` lists hosts and open services with any NSE output found in
  the XML, and saves a raw log per check.
- The JSON and Markdown reports are generated and consistent.
- Fixture tests pass, including a scan with no services and one with
  unlabeled ports (banner shown or marked unknown).
- No network activity other than the generic banner grab.

## 4. Stage 1 - FTP (implemented, v0.3.0)

Implemented in `racon/auth.py` and `racon/plugins/ftp.py`, verified with tests
against local pyftpdlib servers.

- Trigger on service `ftp` or port 21.
- Checks: banner/version parse; anonymous login via `ftplib`; opt-in default
  credential pairs; reuse `ftp-anon` output already present in the input XML.
- After a successful anonymous login: capture the root directory listing as
  info and as evidence.
- Version hints (e.g. vsftpd 2.3.4) are reported as `version_match` only.
  Racon never triggers a backdoor or exploit.
- Never test write access by default (it mutates the target).

### Auth model

| Tier | Tries | Default? |
|---|---|---|
| `anon` | anonymous / guest / blank candidates | yes |
| `defaults` | `anon` candidates + curated defaults (`ftp:ftp`, `admin:admin`, `admin:password`, `administrator:administrator`, `administrator:password`, `root:root`, `root:password`, `user:user`, `test:test`, `test:password`, `ftpuser:ftpuser`, `ftpuser:ftp`) | no (`--auth defaults`) |
| `wordlist` | `anon` candidates + every `--users` x `--passwords` pair (curated defaults are not added) | no (`--auth wordlist`) |

Rules: `--max-attempts` (default 16) is a hard cap per service; `--attempt-delay`
(default 0.3s) waits between attempts; stop on first success or when the cap or
candidate list is exhausted. Connection/protocol errors stop further attempts
and add a warning; rejected logins (530) are recorded but are not warnings.
Every attempt is recorded (user, password, tier, outcome, detail) in
`ftp-auth.txt`. Success becomes a confirmed high-severity finding linked to the
service (anonymous: "Anonymous FTP login allowed"; other accounts: "Valid FTP
credentials: user / password"). `--auth none` disables active attempts but
still reuses `ftp-anon` NSE output.

### Done when

- Tests against a local FTP server cover anonymous allowed and denied.
- Default-tier attempts are clearly opt-in and capped.
- A captured XML fixture with `ftp-anon` output is parsed correctly.
- Findings appear in JSON/Markdown with evidence and raw artifact path.

All four are covered by tests. Additional implemented details: the vsftpd
2.3.4 hint is detected from Nmap's product/version fields or the FTP welcome
banner, and is `high` / `version_match` with CVE-2011-2523; the generated
`ftp-listing.txt` captures the root listing after any successful login.

### v0.3.0 additions (implemented)

- **Live Nmap FTP identification:** `--nmap-ftp TARGET` runs
  `nmap -Pn -sV -p 21 -oX - TARGET` with `--nmap-timeout` (default 120s), saves
  the raw XML as `<output>/nmap-ftp.xml`, then analyzes it. TARGET is one IP or
  hostname (no CIDR, no option-like values). Mutually exclusive with
  `SCAN_XML`. Missing/failed Nmap is a clear nonzero error; no report is
  written. Output defaults to `results/ftp-<target>/`.
- **Common-directory enumeration (native `ftplib`, not gobuster):** after any
  successful FTP login, checks the built-in `COMMON_FTP_DIRECTORIES` (30
  common names) relative to the login directory with `CWD`, lists each hit,
  and returns to the base directory. Hits become info/confirmed findings
  `ftp-dir:<name>` (category exposure) plus `ftp-dirs.txt` (found listings and
  misses). `--ftp-dir-wordlist FILE` replaces the built-in names (one relative
  path per line; nested paths allowed); `--no-ftp-dir-enum` disables the
  check. Gobuster was checked: its `dir` mode is HTTP/HTTPS and has no FTP
  mode, so Racon uses native FTP commands instead. No file contents are
  downloaded.
- **Expanded common credentials:** added administrator, ftpuser and extra
  password pairs (full list in the auth model table above). Default attempt
  cap raised to 16 so the 4 anonymous + 12 curated candidates fit.

## 4a. Stage 2 - SMB (implemented, v0.4.0)

Implemented in `racon/plugins/smb.py` and `racon/smb_protocol.py`; SMB was
chosen after FTP. No new runtime dependencies.

- **Triggers:** service names `smb`, `microsoft-ds`, `netbios-ssn`, or ports
  445 / 139 as fallback hints.
- **Passive NSE reuse** (host-level or service-level scripts already in the
  XML; Racon does not run NSE):
  - `smb2-security-mode`: "enabled but not required" -> medium/confirmed
    `smb-signing-not-required`; "signing disabled" -> medium/confirmed
    `smb-signing-disabled`.
  - `smb-protocols` listing `NT LM 0.12` -> medium/confirmed
    `smb-v1-enabled`.
  - `smb-vuln-*` whose output reports `VULNERABLE` (but not `NOT VULNERABLE`)
    -> high/likely finding under category `vulnerability`, with CVEs extracted
    from the output. `smb-vuln-ms17-010` gets the EternalBlue title. Nothing
    is exploited.
  - `smb-enum-shares`: per-share anonymous-access findings
    (`smb-anon-share:<name>`); medium for anonymous read, high if write is
    allowed; `<none>` and `IPC$` skipped. Full raw script output is saved.
  - `smb-os-discovery`: info finding with OS, computer name, domain and FQDN.
- **Active SMB2 negotiate** on each matched TCP service except 139: sends one
  SMB2 NEGOTIATE (no session, no credentials, no writes) and reads dialect +
  security-mode bits. Signing not required -> medium/confirmed
  `smb-signing-not-required`; disabled -> `smb-signing-disabled`; required ->
  info `smb-negotiate` with dialect. Evidence artifact `smb-negotiate.txt`
  contains parsed fields and the raw response hex. Probe failures become
  warnings, never crashes.
- **No duplicates across 139 + 445:** host-level NSE scripts are processed by
  the primary SMB service only (445 preferred, then 139).
- **Not yet:** active null/guest SMB login, active share enumeration, active
  SMBv1 detection, active MS17-010 probing. Share/vuln results currently come
  from NSE output already present in the scan.

### v0.5.0 additions (implemented)

- NSE parsers added for `smb-security-mode` (legacy signing), `smb-enum-users`,
  `smb-enum-groups` and `smb-enum-domains` -> info findings with raw artifacts.
  All are passive reuse of scan XML output; NSE is still not executed by Racon.
- New console script `racon-smb` (`racon/smb_shell.py`): wraps the `smbclient`
  binary. Without `--share` it runs `smbclient -L //TARGET --port PORT`
  (`-N` when no `--user`, `-U user%password`, `-W domain`), i.e. a manual
  null-session/share-list attempt. With `--share` it opens smbclient's full
  interactive session on that share (`ls`, `cd`, `get`, `put`, ...).
  Requires smbclient on PATH; not available in the current Windows dev
  environment, so command construction is unit-tested with a mocked runner.
- **Still pending from the user's SMB list:** automated smbclient / smbmap /
  enum4linux runs as findings during a scan (the interactive wrapper and NSE
  parsers exist, but these tools are not invoked by the plugin yet), an
  automated null-session finding, and active share/user/group enumeration.

### v0.6.0 additions (implemented): `--deep`

- New CLI flag `racon scan.xml --deep`. It sets the FTP `--auth` default to
  `defaults` unless `--auth` is explicitly given.
- SMB deep stages (primary SMB service only, tools must be on PATH):
  - Nmap: `nmap -Pn -p <port> --script smb2-security-mode,smb-security-mode,smb-protocols,smb-enum-shares,smb-enum-users,smb-enum-groups,smb-enum-domains,smb-os-discovery,smb-vuln-ms17-010 -oX - <host>`; output parsed into the existing NSE findings; raw `smb-nse.xml`.
  - `smbclient -L //host --port <port> -N` → success → medium/confirmed
    `smb-null-session` finding; raw `smbclient-list.txt`.
  - `smbmap -H host -P port` → info `smbmap-enumeration`; raw `smbmap.txt`.
  - `enum4linux-ng -A host` (preferred) or `enum4linux -a host` → info
    `enum4linux-enumeration`; raw `enum4linux.txt`.
  - Missing tools and non-auth failures are warnings; anonymous/null only;
    per-tool timeout 300s; no writes or exploitation.
- (v0.6.0 note, superseded) Deep SMB originally used anonymous tools only.
  Credentials and structured parsing were added in v0.8.0 — see below.

### v0.8.0 additions (implemented): SMB deep tooling completion

- New CLI options `--smb-user`, `--smb-password`, `--smb-domain` (only with
  `--deep`; password/domain require `--smb-user`).
- Nmap SMB NSE run gets `--script-args smbusername=...,smbpassword=...[,smbdomain=...]`
  when a username is supplied.
- `smbclient -L -N` null-session check always runs; with credentials a second
  authenticated listing runs (`-U user%password [-W domain]`) → info
  `smb-authenticated-share-list`, artifact `smbclient-auth.txt`.
- `smbmap` gets `-u/-p [-d]`; parsed share table now produces findings:
  anonymous → `smb-anon-share:<name>` (medium, or high when writable),
  authenticated → info `smb-share:<name>`; `NO ACCESS`/`IPC$` skipped;
  fallback `smbmap-enumeration` when no accessible shares parsed.
- `enum4linux[-ng]` gets `-u/-p [-w]`; output parsed for users/groups
  (classic `user:[..]`/`group:[..]` and SID lines) → `smb-users-enumerated` /
  `smb-groups-enumerated`; fallback `enum4linux-enumeration`.
- Tests added for parsers, credential propagation to all tools, CLI validation:
  153 tests total.

## 4b. Stage 3 - DNS (implemented, v0.7.0)

Implemented in `racon/plugins/dns.py`; depends on dnspython. Triggers on service
names `domain`/`dns`/`ms-dns` or port 53 (UDP or TCP). One primary DNS service
per host is processed (TCP preferred over UDP); other DNS entries skip to avoid
duplicates.

- **version.bind:** CHAOS TXT query → info/confirmed `dns-version-disclosed`
  when text is returned; artifact `dns-version.txt`.
- **Recursion:** recursive query for `example.com` A; NOERROR + RA flag + answer
  → medium/confirmed `dns-recursion-enabled`; artifact `dns-recursion.txt`.
- **Domain source:** `--dns-domain NAME`, otherwise derived from hostnames
  (e.g. `dc01.lab.test` also tries `lab.test`).
- **Records:** for each domain query NS, SOA, A, AAAA, MX, TXT → one info
  finding per domain with records (`dns-records:<domain>`), artifact
  `dns-records.txt` with all results and error/status lines.
- **AXFR:** `dns.query.xfr` over TCP for each domain → success (records parsed
  via `dns.zone.from_xfr`) → high/confirmed `dns-zone-transfer:<domain>`,
  artifact `dns-axfr-<domain>.txt`; attempts logged in `dns-axfr-log.txt`.
  Failures/timeouts are logged there without warnings.
- All DNS checks are active by default. `--deep` doesn't change them (they are
  already safe/non-destructive); with `--deep` and no known domain Racon warns
  to pass `--dns-domain`.
- **Not implemented:** subdomain brute force (dnsrecon/dnsenum/fierce),
  cache snooping, reverse-range sweeps, google dorks, online/KT tools, DNS
  spoofing/tunneling/exfiltration (out of scope). NSE DNS script reuse is not
  parsed (raw NSE output still appears in inventory/report).
- Tests use a loopback UDP+TCP DNS server (zone, recursion, AXFR) only.

## 4c. Stage 4 - SSH (implemented, v0.9.0)

Implemented in `racon/plugins/ssh.py`. Triggers on service names
`ssh`/`openssh`/`ssh-alt` or port 22.

- **Banner:** connects and reads the SSH identification string; info
  `ssh-banner` (software in title) with artifact `ssh-banner.txt`.
  Protocols 1.5/1.99 → medium `ssh-v1-supported`.
- **NSE reuse:** `ssh2-enum-algos` → info `ssh-algorithms` + medium
  `ssh-weak-algorithms` for obvious legacy/weak tokens; `ssh-hostkey` →
  info `ssh-hostkeys`; `ssh-auth-methods` → info listing methods; `sshv1`
  “Server supports SSHv1” → medium `ssh-v1-supported`.
- **Deep Nmap:** runs `ssh2-enum-algos,ssh-hostkey,ssh-auth-methods,sshv1`
  with `--script-args ssh_hostkey=sha256[,ssh.user=...]`, raw
  `ssh-nse.xml`. `--ssh-user` is optional and only valid with `--deep`.
- **Deep ssh-audit:** `ssh-audit -b --skip-rate-test -p PORT HOST` (retries
  without `--skip-rate-test` if unrecognised); exit 0/2/3 accepted; `[warn]`
  and `[fail]` lines → medium `ssh-weak-algorithms` evidence, raw
  `ssh-audit.txt`; otherwise info `ssh-audit`.
- **Deep ssh-keyscan:** `ssh-keyscan -p PORT -T TIMEOUT HOST`; SHA256
  fingerprints computed in Python → info `ssh-hostkeys`, raw
  `ssh-keyscan.txt`.
- Missing deep tools → warnings; tools get 300s timeout; no credentials.
- **Not implemented:** Metasploit `ssh_enumusers`, hydra brute force, SSH
  key cracking, port forwarding/tunneling, SCP/SFTP, command execution and
  maintaining access (out of scope).
- Tests use a loopback SSH banner server and mocked deep tools.

## 5. Target architecture (built up across stages)

```
scan.xml
   |
   v
Nmap XML parser  ->  Host / Service model (port, service, version, CPE, NSE)
   |
   v
Plugin matcher (service name first; port hints; web probing later if unparked)
   |
   +--> enumeration probes (native Python first; optional NSE reuse/wrappers)
   +--> auth probes        (FTP stage onward; tiered, capped, logged)
   |
   v
Parsers -> Finding objects -> dedupe / merge evidence
   |
   v
findings.json --> report.md --> (later) report.html single-file offline graph
```

Finding fields: `id`, `host`, `port`, `service`, `title`, `category`
(auth, exposure, misconfig, version, vulnerability, info), `severity` (high/medium/low/info),
`confidence` (confirmed/likely/version_match), `evidence` (excerpt + source +
raw artifact path), optional `cve`, `next_steps`.

Reports are ordered by severity, then host, then port. Engine behavior:
reuse NSE output already in the XML; never re-run an available probe;
validated host/port values only; no `shell=True`; raw artifacts per check.

### Target repo layout

```
racon/
|-- pyproject.toml
|-- PLAN.md
|-- README.md
|-- racon/
|   |-- __init__.py, __main__.py
|   |-- cli.py
|   |-- models.py
|   |-- nmap.py
|   |-- engine.py
|   |-- banner.py
|   |-- auth.py            # added in FTP stage
|   |-- report/
|   |   |-- __init__.py
|   |   |-- json_report.py
|   |   `-- markdown.py
|   `-- plugins/
|       |-- __init__.py
|       `-- base.py        # Stage 0; ftp.py etc. added later
|-- tests/
|   |-- conftest.py
|   |-- fixtures/
|   `-- test_*.py
`-- results/               # generated, gitignored
```

Dependencies: Typer, defusedxml, pytest. (The Markdown report is rendered by
a small explicit Python builder; Jinja2 was dropped because its whitespace
trimming made the Markdown brittle.)

Target runtime: **Kali Linux**. Development is on Windows, so the code uses
only portable Python (`pathlib`, `socket`, `subprocess` with argument lists)
and no Windows-specific APIs or tools. Artifact paths in reports and JSON
are always POSIX-style (`/`). The suite has not yet been executed on a Linux
host - do that as the first Kali smoke test. External binaries are optional
adapters added in later stages, and missing tools are skipped cleanly.

## 6. CLI sketch

```
racon scan.xml
racon scan.xml --auth none
racon scan.xml --auth defaults --max-attempts 16 --attempt-delay 0.3
racon scan.xml --auth wordlist --users users.txt --passwords passwords.txt
racon scan.xml --ftp-dir-wordlist dirs.txt
racon scan.xml --no-ftp-dir-enum
racon --nmap-ftp 10.10.10.5 --nmap-timeout 120
racon scan.xml --output results/
```

## 7. Testing approach

- pytest with Nmap XML fixtures and captured tool output; no live network in
  the default test suite.
- Optional smoke tests against local deliberately-vulnerable services.
- Report tests assert content against fixed payloads and a fixed timestamp.
- Every stage adds its own tests before it is considered done.

## 8. Guardrails for OSCP-relevant behavior

- Enumeration and authentication checks only; no exploitation, no brute-force
  wordlists by default, no mass vulnerability scanners, no AI features.
- All activity stays local on the machine running Racon.
- Tool output is a lead for manual verification, not exam proof. Commands
  actually used and their output still have to be documented by the candidate.
- Re-read the OffSec exam guide before the exam; rules can change.

## 9. Immediate next step

**Stages 0, 1, 2, 3 and 4 (v0.9.0) are implemented and verified** (162 tests; local
FTP demo in `results/demo/`).
The next stage has not been chosen and starts only when you say so.
HTTP / HTTPS stays parked until you raise it.
