"""FTP service plugin (Stage 1).

Checks:
- reuse ``ftp-anon`` NSE output already present in the input scan;
- try the tiered login candidates from the auth policy with a hard cap,
  short delay, and stop on first success;
- capture the FTP root listing after any successful login;
- report a small curated version hint (vsftpd 2.3.4) as version-match only.

It never exploits anything and never tests write access.
"""

from __future__ import annotations

import ftplib
import re
import time
from collections.abc import Sequence

from ..auth import AuthAttempt, AuthTier, Credential, build_candidates
from ..banner import banner_excerpt
from ..models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Host,
    Service,
    Severity,
)
from .base import CheckContext, ServicePlugin

_ANON_ALLOWED_RE = re.compile(r"anonymous\s+ftp\s+login\s+allowed", re.IGNORECASE)
_NSE_PREFIX_RE = re.compile(r"^[|_ ]+")
_VSFTPD_234_RE = re.compile(r"(?<![\d.])2\.3\.4(?![\d.])")

ANONYMOUS_CANDIDATES: tuple[Credential, ...] = (
    Credential("anonymous", "anonymous@example.com", AuthTier.ANON),
    Credential("anonymous", "", AuthTier.ANON),
    Credential("guest", "guest", AuthTier.ANON),
    Credential("guest", "", AuthTier.ANON),
)

DEFAULT_CANDIDATES: tuple[Credential, ...] = (
    Credential("ftp", "ftp", AuthTier.DEFAULTS),
    Credential("admin", "admin", AuthTier.DEFAULTS),
    Credential("admin", "password", AuthTier.DEFAULTS),
    Credential("administrator", "administrator", AuthTier.DEFAULTS),
    Credential("administrator", "password", AuthTier.DEFAULTS),
    Credential("root", "root", AuthTier.DEFAULTS),
    Credential("root", "password", AuthTier.DEFAULTS),
    Credential("user", "user", AuthTier.DEFAULTS),
    Credential("test", "test", AuthTier.DEFAULTS),
    Credential("test", "password", AuthTier.DEFAULTS),
    Credential("ftpuser", "ftpuser", AuthTier.DEFAULTS),
    Credential("ftpuser", "ftp", AuthTier.DEFAULTS),
)

# Small built-in list checked relative to the login directory after success.
COMMON_FTP_DIRECTORIES: tuple[str, ...] = (
    "pub",
    "public",
    "ftp",
    "files",
    "upload",
    "uploads",
    "backup",
    "backups",
    "admin",
    "config",
    "private",
    "data",
    "tmp",
    "temp",
    "www",
    "html",
    "web",
    "logs",
    "home",
    "users",
    "share",
    "shared",
    "incoming",
    "anonymous",
    "hidden",
    "secret",
    "old",
    "test",
    "dev",
    ".git",
)

_ANON_NEXT_STEPS = (
    "Inspect the FTP root listing for readable files, backups or credentials.",
    "Check write access manually only if it is in scope; Racon does not test writes.",
)
_WEAK_CREDENTIAL_NEXT_STEPS = (
    "Inspect the FTP root with these credentials.",
    "Check whether the same credentials work on other in-scope services.",
    "Check write access manually only if it is in scope; Racon does not test writes.",
)
_VERSION_NEXT_STEPS = (
    "Confirm the exact vsftpd build manually; a version match is not proof of a backdoor.",
    "Research CVE-2011-2523 and verify in a controlled way; Racon never triggers the backdoor.",
)
_LISTING_NEXT_STEPS = (
    "Review the listing for readable files, backups or credentials.",
)


def _one_line(value: str) -> str:
    return " ".join(str(value).split())


def _password_label(password: str) -> str:
    return password if password else "(blank)"


def parse_ftp_anon(output: str) -> str | None:
    """Return the success line from NSE ``ftp-anon`` output, if present."""
    for raw_line in (output or "").splitlines():
        line = _NSE_PREFIX_RE.sub("", raw_line).strip()
        if _ANON_ALLOWED_RE.search(line):
            return line
    return None


def is_vsftpd_234(text: str) -> bool:
    """True when text names vsftpd and exactly version 2.3.4."""
    return "vsftpd" in text.lower() and _VSFTPD_234_RE.search(text) is not None


class FtpPlugin(ServicePlugin):
    name = "ftp"
    service_names = frozenset({"ftp"})
    ports = frozenset({21})

    def __init__(
        self,
        *,
        dir_wordlist: Sequence[str] | None = None,
        enumerate_dirs: bool = True,
    ) -> None:
        self._dir_wordlist = tuple(
            COMMON_FTP_DIRECTORIES if dir_wordlist is None else dir_wordlist
        )
        self._enumerate_dirs = enumerate_dirs

    def run(
        self, host: Host, service: Service, ctx: CheckContext
    ) -> list[Finding]:
        findings: list[Finding] = []
        findings.extend(self._nse_findings(host, service, ctx))

        field_text = " ".join(
            part for part in (service.product, service.version) if part
        )
        if field_text and is_vsftpd_234(field_text):
            findings.append(
                self._version_finding(
                    host,
                    service,
                    Evidence("nmap-service", banner_excerpt(field_text), None),
                )
            )

        candidates = build_candidates(
            ctx.auth,
            anonymous=ANONYMOUS_CANDIDATES,
            defaults=DEFAULT_CANDIDATES,
        )
        if candidates:
            probe_findings, welcome, auth_artifact = self._probe_logins(
                host, service, ctx, candidates
            )
            findings.extend(probe_findings)
            if welcome and is_vsftpd_234(welcome):
                findings.append(
                    self._version_finding(
                        host,
                        service,
                        Evidence(
                            "ftp-banner",
                            banner_excerpt(welcome),
                            auth_artifact,
                        ),
                    )
                )
        return findings

    # ------------------------------------------------------------------ NSE

    def _nse_findings(
        self, host: Host, service: Service, ctx: CheckContext
    ) -> list[Finding]:
        findings: list[Finding] = []
        for script in service.scripts:
            if script.id.lower() != "ftp-anon":
                continue
            success_line = parse_ftp_anon(script.output or "")
            if success_line is None:
                continue
            raw = script.output or ""
            if not raw.endswith("\n"):
                raw += "\n"
            artifact = ctx.save_artifact("ftp-anon-nse.txt", raw)
            findings.append(
                Finding(
                    id="ftp-login:anonymous",
                    host=host.address,
                    port=service.port,
                    protocol=service.protocol,
                    service=service.name or "ftp",
                    title="Anonymous FTP login allowed",
                    category=Category.AUTH,
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source="nmap-xml:nse:ftp-anon",
                            excerpt=banner_excerpt(success_line),
                            artifact=artifact,
                        )
                    ],
                    next_steps=list(_ANON_NEXT_STEPS),
                )
            )
        return findings

    # ------------------------------------------------------------- version

    def _version_finding(
        self, host: Host, service: Service, evidence: Evidence
    ) -> Finding:
        return Finding(
            id="ftp-version-hint:vsftpd-2.3.4",
            host=host.address,
            port=service.port,
            protocol=service.protocol,
            service=service.name or "ftp",
            title="vsftpd 2.3.4 - possible backdoor (CVE-2011-2523)",
            category=Category.VERSION,
            severity=Severity.HIGH,
            confidence=Confidence.VERSION_MATCH,
            evidence=[evidence],
            cve=["CVE-2011-2523"],
            next_steps=list(_VERSION_NEXT_STEPS),
        )

    # ---------------------------------------------------------------- auth

    def _probe_logins(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        candidates: list[Credential],
    ) -> tuple[list[Finding], str | None, str | None]:
        attempts: list[AuthAttempt] = []
        welcome: str | None = None
        success: Credential | None = None
        success_detail = ""
        stop_reason = "no more candidates"
        listing_findings: list[Finding] = []

        for index, credential in enumerate(candidates, start=1):
            ftp = ftplib.FTP(timeout=ctx.timeout)
            try:
                ftp.connect(host.address, service.port)
                if welcome is None:
                    raw_welcome = ftp.getwelcome() or ""
                    welcome = _one_line(raw_welcome) or None

                reply = ftp.login(credential.username, credential.password)
                success_detail = _one_line(reply) or f"FTP {ftp.lastresp}"
                attempts.append(
                    AuthAttempt(
                        index=index,
                        username=credential.username,
                        password=credential.password,
                        tier=credential.tier,
                        outcome="success",
                        detail=success_detail,
                    )
                )
                success = credential
                stop_reason = "success"
                listing_findings = self._capture_listing(
                    host, service, ctx, ftp
                )
                if self._enumerate_dirs:
                    listing_findings.extend(
                        self._enumerate_directories(host, service, ctx, ftp)
                    )
                break
            except ftplib.error_perm as exc:
                attempts.append(
                    AuthAttempt(
                        index=index,
                        username=credential.username,
                        password=credential.password,
                        tier=credential.tier,
                        outcome="failed",
                        detail=_one_line(str(exc)) or "login refused",
                    )
                )
            except (ftplib.Error, OSError, EOFError, UnicodeError) as exc:
                detail = f"{type(exc).__name__}: {_one_line(str(exc))}".rstrip(": ")
                attempts.append(
                    AuthAttempt(
                        index=index,
                        username=credential.username,
                        password=credential.password,
                        tier=credential.tier,
                        outcome="error",
                        detail=detail,
                    )
                )
                ctx.warn(
                    f"FTP login attempt {index} ({credential.username}) failed: {detail}"
                )
                stop_reason = "connection or protocol error"
                break
            except Exception as exc:  # pragma: no cover - defensive
                detail = f"{type(exc).__name__}: {_one_line(str(exc))}".rstrip(": ")
                attempts.append(
                    AuthAttempt(
                        index=index,
                        username=credential.username,
                        password=credential.password,
                        tier=credential.tier,
                        outcome="error",
                        detail=detail,
                    )
                )
                ctx.warn(
                    f"FTP login attempt {index} ({credential.username}) failed: {detail}"
                )
                stop_reason = "unexpected error"
                break
            finally:
                try:
                    ftp.close()
                except OSError:
                    pass

            if index < len(candidates) and ctx.auth.delay > 0:
                time.sleep(ctx.auth.delay)

        log_text = self._format_attempt_log(
            host, service, ctx, candidates, attempts, welcome, stop_reason
        )
        auth_artifact = ctx.save_artifact("ftp-auth.txt", log_text)

        findings: list[Finding] = []
        if success is not None:
            findings.append(
                self._success_finding(
                    host,
                    service,
                    success,
                    success_detail,
                    auth_artifact,
                )
            )
        findings.extend(listing_findings)
        return findings, welcome, auth_artifact

    def _format_attempt_log(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        candidates: list[Credential],
        attempts: list[AuthAttempt],
        welcome: str | None,
        stop_reason: str,
    ) -> str:
        succeeded = any(attempt.outcome == "success" for attempt in attempts)
        lines = [
            "# Racon FTP authentication log",
            f"# target: {host.address}:{service.port}/{service.protocol}",
            f"# auth tier: {ctx.auth.tier.value}",
            f"# max attempts per service: {ctx.auth.max_attempts}",
            f"# attempt delay: {ctx.auth.delay:g}s",
            f"# candidates queued (after cap): {len(candidates)}",
            f"# attempts made: {len(attempts)}",
            f"# success: {'yes' if succeeded else 'no'}",
            f"# stop reason: {stop_reason}",
        ]
        if welcome:
            lines.append(f"# welcome: {welcome}")
        lines.append("---")
        if not attempts:
            lines.append("(no attempts)")
        for attempt in attempts:
            lines.append(
                f"attempt {attempt.index}: user={attempt.username} "
                f"password={_password_label(attempt.password)} "
                f"tier={attempt.tier.value} result={attempt.outcome} "
                f"detail={attempt.detail}"
            )
        return "\n".join(lines) + "\n"

    def _success_finding(
        self,
        host: Host,
        service: Service,
        credential: Credential,
        detail: str,
        artifact: str,
    ) -> Finding:
        anonymous = credential.username.lower() == "anonymous"
        password_label = _password_label(credential.password)
        if anonymous:
            title = "Anonymous FTP login allowed"
            next_steps = list(_ANON_NEXT_STEPS)
        else:
            title = f"Valid FTP credentials: {credential.username} / {password_label}"
            next_steps = list(_WEAK_CREDENTIAL_NEXT_STEPS)
        excerpt = _one_line(
            f"FTP login succeeded: user={credential.username} "
            f"password={password_label} - {detail}"
        )
        return Finding(
            id=f"ftp-login:{credential.username.casefold()}",
            host=host.address,
            port=service.port,
            protocol=service.protocol,
            service=service.name or "ftp",
            title=title,
            category=Category.AUTH,
            severity=Severity.HIGH,
            confidence=Confidence.CONFIRMED,
            evidence=[
                Evidence(
                    source="ftp-login",
                    excerpt=banner_excerpt(excerpt),
                    artifact=artifact,
                )
            ],
            next_steps=next_steps,
        )

    # ------------------------------------------------------------- listing

    def _capture_listing(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        ftp: ftplib.FTP,
    ) -> list[Finding]:
        command = "LIST"
        lines: list[str] = []
        try:
            ftp.retrlines("LIST", lines.append)
        except (ftplib.Error, OSError, EOFError, UnicodeError):
            command = "NLST (LIST failed)"
            try:
                lines = [str(name) for name in ftp.nlst()]
            except (ftplib.Error, OSError, EOFError, UnicodeError) as exc:
                ctx.warn(
                    "FTP login succeeded but the root listing failed: "
                    f"{_one_line(str(exc))}"
                )
                return []

        raw_listing = "\n".join(lines).strip("\n")
        display = raw_listing if raw_listing else "(empty root listing)"
        artifact_text = "\n".join(
            [
                "# Racon FTP root listing",
                f"# target: {host.address}:{service.port}/{service.protocol}",
                f"# command: {command}",
                "---",
                display,
                "",
            ]
        )
        artifact = ctx.save_artifact("ftp-listing.txt", artifact_text)
        return [
            Finding(
                id="ftp-root-listing",
                host=host.address,
                port=service.port,
                protocol=service.protocol,
                service=service.name or "ftp",
                title="FTP root directory listing captured",
                category=Category.INFO,
                severity=Severity.INFO,
                confidence=Confidence.CONFIRMED,
                evidence=[
                    Evidence(
                        source="ftp-listing",
                        excerpt=banner_excerpt(display),
                        artifact=artifact,
                    )
                ],
                next_steps=list(_LISTING_NEXT_STEPS),
            )
        ]

    # ------------------------------------------------------ common directories

    def _enumerate_directories(
        self,
        host: Host,
        service: Service,
        ctx: CheckContext,
        ftp: ftplib.FTP,
    ) -> list[Finding]:
        """Check common directory names relative to the login directory."""
        candidates = list(
            dict.fromkeys(
                name.strip()
                for name in self._dir_wordlist
                if name and name.strip()
            )
        )
        if not candidates:
            return []
        try:
            base = ftp.pwd()
        except (ftplib.Error, OSError, EOFError, UnicodeError) as exc:
            ctx.warn(
                "FTP directory enumeration skipped: cannot read the current "
                f"directory: {_one_line(str(exc))}"
            )
            return []

        found: list[tuple[str, list[str], str | None]] = []
        misses: list[tuple[str, str]] = []
        error_note: str | None = None

        for name in candidates:
            try:
                ftp.cwd(name)
            except ftplib.error_perm as exc:
                misses.append((name, _one_line(str(exc)) or "not found or denied"))
                continue
            except (ftplib.Error, OSError, EOFError, UnicodeError) as exc:
                error_note = _one_line(str(exc)) or type(exc).__name__
                ctx.warn(
                    f"FTP directory enumeration stopped at {name!r}: {error_note}"
                )
                break

            listing_lines: list[str] = []
            listing_error: str | None = None
            try:
                ftp.retrlines("LIST", listing_lines.append)
            except (ftplib.Error, UnicodeError):
                try:
                    listing_lines = [str(item) for item in ftp.nlst()]
                except (ftplib.Error, OSError, EOFError, UnicodeError) as exc:
                    listing_error = _one_line(str(exc))
                    listing_lines = []
            except (OSError, EOFError) as exc:
                listing_error = _one_line(str(exc))
                listing_lines = []
            found.append((name, listing_lines, listing_error))

            try:
                ftp.cwd(base)
            except (ftplib.Error, OSError, EOFError, UnicodeError) as exc:
                error_note = _one_line(str(exc)) or type(exc).__name__
                ctx.warn(
                    "FTP directory enumeration stopped: could not return to "
                    f"the base directory: {error_note}"
                )
                break

        log_lines = [
            "# Racon FTP directory enumeration log",
            f"# target: {host.address}:{service.port}/{service.protocol}",
            f"# base directory: {base}",
            f"# wordlist entries: {len(candidates)}",
            f"# directories found: {len(found)}",
            f"# entries not found or denied: {len(misses)}",
        ]
        if error_note is not None:
            log_lines.append(f"# stopped early: {error_note}")
        log_lines.append("---")
        for name, listing_lines, listing_error in found:
            log_lines.append(f"[+] {name}")
            if listing_error:
                log_lines.append(f"    (listing unavailable: {listing_error})")
            elif listing_lines:
                log_lines.extend(f"    {line}" for line in listing_lines)
            else:
                log_lines.append("    (empty directory listing)")
        for name, detail in misses:
            log_lines.append(f"[-] {name} - {detail}")

        artifact = ctx.save_artifact(
            "ftp-dirs.txt", "\n".join(log_lines) + "\n"
        )

        findings: list[Finding] = []
        for name, listing_lines, listing_error in found:
            listing_text = "\n".join(listing_lines).strip("\n")
            if listing_text:
                excerpt = banner_excerpt(listing_text)
            elif listing_error:
                excerpt = f"(directory found; listing failed: {listing_error})"
            else:
                excerpt = "(directory found; empty listing)"
            findings.append(
                Finding(
                    id=f"ftp-dir:{name.casefold()}",
                    host=host.address,
                    port=service.port,
                    protocol=service.protocol,
                    service=service.name or "ftp",
                    title=f"FTP directory found: {name}",
                    category=Category.EXPOSURE,
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    evidence=[
                        Evidence(
                            source="ftp-dir-enum",
                            excerpt=excerpt,
                            artifact=artifact,
                        )
                    ],
                    next_steps=["Inspect this directory's contents manually."],
                )
            )
        return findings
