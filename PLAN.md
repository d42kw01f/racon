# Racon CLI simplification plan

**Status:** proposed; no code changes yet.

## Why

The CLI currently exposes 25 option flags. Most are service-specific input
(`--smb-user`, `--smtp-users`, `--nfs-download`, and so on), so users have to
remember one flag per port and every new capability adds more flags.

The goal is a small, stable command line. Service knowledge and choices belong
inside Racon, not in the user's head.

## Target command line

```text
racon SCAN_XML [--deep] [--config FILE] [--output PATH] [--workers N]
               [--timeout S] [--plain]
```

`--version` and `--help` remain standard.

| Flag | Purpose |
|---|---|
| `--deep` | Enable all non-destructive deep checks for the services in the scan. |
| `--config FILE` | Load a reusable option profile for unattended runs. |
| `--output PATH` | Output directory. |
| `--workers N` / `--timeout S` | Runtime tuning only. |
| `--plain` | Classic output; never prompt, never start the live dashboard. |

Everything service-specific moves out of the top-level help:

- SMB credentials and domain
- DNS domain, SMTP domain and username list, SSH username, SNMP community/list
- FTP auth tier, username/password files, directory options
- NFS mount and download choices

`--nmap-ftp` becomes its own small command (`racon ftp-probe TARGET`) rather
than another flag on the scanner.

## How choices work

After parsing the XML, Racon knows which services are present.

1. **Terminal, not `--plain`:** show what was found and ask whether to use the
   deep profile if `--deep` was not passed. Then offer only relevant extras:
   credentials, domains, NFS browsing, downloads, and so on. Blank answers skip;
   passwords are hidden; existing `--config` values are not asked again.
2. **No TTY, or `--plain`:** never ask. Use defaults and `--config`. This keeps
   pipes, logs, CI and scripts deterministic.
3. **`--config`:** one namespaced file (for example, a `[services.nfs]` section)
   expresses the same choices non-interactively. Password values come from a
   prompt or an environment-variable reference, not from the command line.
4. **Sudo:** capabilities declare whether they need root. If a selected
   capability needs root and Racon is not root, explain which check needs it
   and offer: **re-run with sudo**, **skip that check**, or **cancel**. Never
   elevate silently. A declined prompt simply leaves that capability off.
5. **Live dashboard:** stays, but the completion summary remains the main place
   for results and report links.

## Architecture

- Introduce one typed `ScanRequest` holding the mode, selected capabilities,
  per-service context, output settings and privilege choices.
- Plugins publish a **capability list** (key, title, services, level,
  `requires_root`, prompt fields). The interactive wizard, config loader and
  validation all use that one list.
- CLI flags, config file and prompt answers are only three front ends that
  build the same `ScanRequest`; plugin and engine behavior stays unchanged.
- Adding a service later means adding its capabilities and fields once, not
  adding another public flag.

## Delivery phases

| Phase | Scope | Done when |
|---|---|---|
| 0 | Approve this plan and the remaining choices below. | Scope is frozen. |
| 1 | Add `ScanRequest`, capability metadata, config loader and translations from today's flags. No CLI behavior change. | Existing tests pass unchanged. |
| 2 | Add the interactive chooser and optional-context prompts, including the explicit sudo decision. | All service inputs are reachable without a service flag. |
| 3 | Slim the public CLI: hide/deprecate per-service flags, move FTP live probe to its own command, rewrite README/help. | Public help shows only the target flags. |
| 4 | Validate on Kali against real targets, including an NFS box with dynamic `mountd`/`nlockmgr` ports. | Acceptance criteria below pass on a real target. |

## Acceptance criteria

- Public scanning help has six flags for scanning plus `--help` and `--version`;
  no per-service flags.
- A TTY user can enable deep checks, supply credentials/domains and choose NFS
  mount/download without knowing a service-specific flag.
- Non-TTY and `--plain` runs never block on input; `--config` gives the same
  control there.
- Sudo is requested only for selected root-requiring capabilities, with clear
  skip/cancel choices; declining leaves the rest of the scan intact.
- Same `--deep` selection produces equivalent findings to v0.16.0.
- Existing per-service flags either keep working as hidden deprecated aliases
  for a transition period or are removed only after the new path is documented
  and tested.

## Decisions to confirm before phase 1

1. Keep `--deep` as the one deep-check switch, with interactive mode offering
   it when it was not passed? **Recommended: yes.**
2. Keep old per-service flags as deprecated hidden aliases for one release, or
   cut them immediately? **Recommended: aliases for one release.**
3. Move `--nmap-ftp` to `racon ftp-probe TARGET` as a separate command?
   **Recommended: yes.**
4. Prefer whole-command sudo re-exec for v1 (simplest, reliable) and narrow to
   individual privileged helpers later? **Recommended: yes.**
