#!/usr/bin/env python3
"""muse-rex-bridge: a small, safe bridge from an AI assistant to Rex.

Rex (by Superlogical) is a terminal/multiplexer whose sessions keep running
on a Rex server. This prototype wraps the official ``rex`` CLI so an
assistant such as Muse can:

* check that Rex is reachable (``doctor``),
* list sessions (``sessions``),
* read a terminal pane's screen (``capture``),
* watch a pane until the agent is done, waiting, or errored (``watch``),
* type into a terminal *only with explicit approval* (``send --yes``),
  recording each attempt in a local hash-only audit log (``audit``), and
* call the Rex server API as JSON (``api``).

Design notes
------------
* Python 3 standard library only; no third-party dependencies.
* All subprocess execution goes through an injectable ``runner`` callable,
  so the client is unit-testable and reusable as the backend of a future
  Muse custom connector / skill.
* ``--mock`` mode (or ``MUSE_REX_MOCK=1``) returns canned, realistic data
  without a ``rex`` binary, so the whole CLI can be demoed before a real
  Rex server is reachable.

Security model
--------------
A Rex server trusts callers by connection: anything that can reach the
server can do anything the server can, including starting programs. This
bridge therefore expects the server to be reached only over SSH
(``ssh://user@host``) or Tailscale (``https://rex.<tailnet>.ts.net``).
It refuses plain-HTTP server addresses, which would require Rex's
``--allow-anonymous`` mode and grant full access to anyone who can reach
the port. Sending input to a terminal additionally requires an explicit
``--yes`` flag on every invocation.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Callable, Iterator, Optional, Sequence, Union

__version__ = "0.10.0"

# Rex api_revision this bridge was verified against (Rex 1.0.1,
# checked live 2026-12-17). doctor warns -- never hard-fails -- on
# a different revision: a Rex update must not brick the bridge,
# but a changed CLI/JSON shape is the first thing to suspect if
# commands start misbehaving.
TESTED_API_REVISION = 31

# Rex CLI exit codes (from the official Rex docs).
EXIT_CODE_MEANINGS = {
    0: "ok",
    1: "command failed",
    2: "invalid CLI usage",
    3: "target not found or ambiguous",
    4: "server unreachable",
    130: "interrupted",
}


@dataclass
class RunResult:
    """Result of running one external command."""

    returncode: int
    stdout: str = ""
    stderr: str = ""


# A runner takes an argv list and returns a RunResult. Tests inject fakes;
# production uses subprocess_runner below.
Runner = Callable[[Sequence[str]], RunResult]


def subprocess_runner(
    argv: Sequence[str], timeout: int = 30
) -> RunResult:
    """Run *argv* with subprocess, capturing output as text.

    The default 30s suits rex CLI probes; setup --apply passes a much
    longer timeout because winget installs routinely take minutes
    (clean-room CI caught a 30s timeout killing the Tailscale install
    and stopping the whole plan).
    """
    try:
        proc = subprocess.run(
            list(argv),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdin=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return RunResult(127, "", "executable not found")
    except OSError as exc:
        return RunResult(126, "", f"could not execute rex binary: {exc.strerror or exc}")
    except subprocess.TimeoutExpired:
        return RunResult(124, "", f"timed out after {timeout}s")
    return RunResult(proc.returncode, proc.stdout, proc.stderr)


class RexError(Exception):
    """A rex CLI invocation failed; carries the mapped exit code."""

    def __init__(self, message: str, exit_code: Optional[int] = None):
        super().__init__(message)
        self.exit_code = exit_code

    @property
    def meaning(self) -> str:
        if self.exit_code is None:
            return "error"
        return EXIT_CODE_MEANINGS.get(self.exit_code, f"exit code {self.exit_code}")


class ApprovalRequired(RexError):
    """Raised when a guarded action is attempted without explicit approval."""


# Distinct CLI exit code for a send that may have reached the pane, so
# scripts/assistants can tell "fix the cause and retry" apart from
# "capture the pane first; a blind retry could type/execute twice".
EXIT_PARTIAL_DELIVERY = 5


class DeliveryState(str, Enum):
    """How far a two-step send (type text, then press Enter) got.

    A backend reporting a nonzero exit is taken to mean that step was
    not applied. A timeout (exit 124 from ``subprocess_runner``) means
    the step may or may not have been applied, so it is never reported
    as a plain failure: the state is UNCERTAIN and the caller must
    look at the pane before doing anything else. There is no
    exactly-once guarantee here; the transports cannot provide one.
    """

    NOT_DELIVERED = "not_delivered"
    TEXT_DELIVERED = "text_delivered"
    UNCERTAIN = "uncertain"
    DELIVERED = "delivered"


class DeliveryError(RexError):
    """A send failed part-way; ``state`` says how far it got.

    ``exit_code`` is EXIT_PARTIAL_DELIVERY for TEXT_DELIVERED /
    UNCERTAIN (something may be sitting in, or may have executed in,
    the pane) and the backend's own code for NOT_DELIVERED.
    ``backend_exit_code`` always preserves the underlying code.
    """

    def __init__(self, message: str, state: DeliveryState,
                 backend_exit_code: Optional[int] = None):
        self.state = state
        self.backend_exit_code = backend_exit_code
        exit_code = (backend_exit_code
                     if state is DeliveryState.NOT_DELIVERED
                     else EXIT_PARTIAL_DELIVERY)
        super().__init__(message, exit_code=exit_code)


# ---------------------------------------------------------------------------
# Approval audit log
# ---------------------------------------------------------------------------
#
# Every real CLI `send` attempt (not mock, not --no-audit; library
# clients only when they opt in) appends one JSON line to a local
# append-only log, including sends refused for missing --yes: the
# refusals are what prove the gate was exercised. Entries carry a
# SHA-256 hash and length of the exact text, never the raw text and
# never pane content, so a secret typed into a pane is not copied to
# disk in plain form. The
# hash lets the owner verify later that a specific text is (or is not)
# the one that was sent, without the log itself becoming a secret store.
#
# Ordering / crash semantics, stated honestly: for an approved send the
# log is checked writable BEFORE anything is typed (fail-closed: no
# record possible, no typing), and the single outcome entry is written
# AFTER the delivery attempt. A crash or kill between typing and that
# append therefore leaves no entry for a send that may have happened;
# there is no write-ahead "attempted" line in v1. If the outcome append
# itself fails after delivery, the send is reported as an audit failure
# (exit 6) naming the delivery outcome, never as plain success.
#
# Concurrent appends are serialized with an OS lock on a sidecar file
# (<log>.lock), never on the log itself: Windows byte-range locks are
# mandatory, so locking the log would deny `muse-rex audit` readers
# while a writer holds it (and vice versa). Writers lock the sidecar;
# readers take no lock and can at worst skip a still-in-flight final
# line as corrupt. The sidecar file remaining on disk means nothing --
# the lock is held by the OS per open handle and released on close or
# process death, so a leftover .lock file is not a stale lock.

# Distinct CLI exit code for audit-log failure: an approved send refused
# because the log is unwritable (nothing typed), or a delivery whose
# outcome entry could not be written. Distinct from 5 (partial/uncertain
# delivery) so scripts can tell "fix the log path" from "capture pane".
EXIT_AUDIT_LOG = 6

AUDIT_LOG_ENV_VAR = "MUSE_REX_AUDIT_LOG"

_AUDIT_OUTCOMES = {
    DeliveryState.DELIVERED: "delivered",
    DeliveryState.TEXT_DELIVERED: "partial",
    DeliveryState.UNCERTAIN: "uncertain",
    DeliveryState.NOT_DELIVERED: "not_delivered",
}


class AuditError(RexError):
    """The audit log could not be written; see EXIT_AUDIT_LOG."""

    def __init__(self, message: str):
        super().__init__(message, exit_code=EXIT_AUDIT_LOG)


def default_audit_log_path() -> Path:
    """Audit log path: $MUSE_REX_AUDIT_LOG or ~/.muse-rex/audit.jsonl."""
    override = os.environ.get(AUDIT_LOG_ENV_VAR, "").strip()
    if override:
        return Path(override).expanduser()
    try:
        home = Path.home()
    except RuntimeError as exc:
        # No HOME/USERPROFILE (seen on Windows with a stripped env):
        # fail closed with the audit exit code, not a traceback.
        raise AuditError(
            "could not determine home directory for the audit log; "
            f"set {AUDIT_LOG_ENV_VAR} to an explicit path") from exc
    return home / ".muse-rex" / "audit.jsonl"


def _audit_entry(*, target: str, backend: str, outcome: str,
                 approved: bool, text: str) -> dict:
    return {
        "ts": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "target": target,
        "backend": backend,
        "outcome": outcome,
        "approved": approved,
        "text_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "text_len": len(text),
    }


def _ensure_audit_parent(path: Path) -> None:
    parent = path.parent
    created = not parent.exists()
    parent.mkdir(parents=True, exist_ok=True)
    if created:
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass  # best effort; Windows ACLs are not POSIX modes


# How long an append waits for the sidecar lock before giving up.
# Appends are one small write + fsync, so contention clears in
# milliseconds; 30s only trips on a wedged holder, and the timeout
# surfaces through the same fail-closed paths as any append failure.
_AUDIT_LOCK_TIMEOUT_SECONDS = 30.0


def _audit_lock_path(path: Path) -> Path:
    return path.with_name(path.name + ".lock")


@contextmanager
def _audit_lock(path: Path) -> Iterator[None]:
    """Hold the sidecar lock serializing appends to ``path``.

    Non-blocking lock + bounded retry on both platforms: plain
    blocking msvcrt LK_LOCK times out internally under contention
    (Errno 36, entries lost), and a blocking flock could wait forever
    on a wedged holder. Raises OSError (TimeoutError on deadline);
    callers decide policy.
    """
    _ensure_audit_parent(path)
    fd = os.open(_audit_lock_path(path),
                 os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
    try:
        deadline = time.monotonic() + _AUDIT_LOCK_TIMEOUT_SECONDS
        while True:
            try:
                if os.name == "nt":
                    import msvcrt
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise TimeoutError(
                        f"timed out waiting for audit log lock "
                        f"{_audit_lock_path(path)}")
                # Small pid-jittered sleep so waiters don't thunder.
                time.sleep(0.005 + (os.getpid() % 7) * 0.002)
        try:
            yield
        finally:
            try:
                if os.name == "nt":
                    import msvcrt
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass  # close below releases the lock regardless
    finally:
        os.close(fd)


def _preflight_audit_log(path: Path) -> None:
    """Prove the log is appendable before anything is typed.

    Checks exactly what _append_audit needs -- log openable for
    append and sidecar lock file creatable -- without taking the
    lock: contention is transient and the append itself retries, so
    preflight must not block (or fail) on another writer's momentary
    hold. A lock timeout at append time still fails closed via
    _append_audit_outcome.
    """
    try:
        _ensure_audit_parent(path)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND
                     | getattr(os, "O_BINARY", 0), 0o600)
        os.close(fd)
        fd = os.open(_audit_lock_path(path),
                     os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0),
                     0o600)
        os.close(fd)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass  # best effort, as above
    except OSError as exc:
        raise AuditError(
            f"refusing to send: audit log {path} is not writable "
            f"({exc.strerror or exc}); nothing was typed. Fix the path "
            f"or permissions, point {AUDIT_LOG_ENV_VAR} elsewhere, or "
            "re-run with --no-audit to send without an audit record."
        ) from exc


def _append_audit(path: Path, entry: dict) -> None:
    """Append one JSON line under the sidecar lock.

    Windows text-mode append does not make seek-to-end + write atomic
    across processes, so unlocked concurrent appends silently lose
    entries there; the lock serializes writers. Raises OSError
    (including lock TimeoutError); callers decide policy.
    """
    data = (json.dumps(entry) + "\n").encode("utf-8")
    with _audit_lock(path):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND
                     | getattr(os, "O_BINARY", 0), 0o600)
        try:
            while data:
                data = data[os.write(fd, data):]
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass  # best effort, as above


def _append_audit_outcome(path: Path, entry: dict,
                          original: Optional[BaseException] = None) -> None:
    """Append an outcome entry, converting failure to AuditError.

    The delivery already happened (or may have), so the error names the
    outcome and preserves the original delivery message instead of
    reporting plain success or losing the do-not-retry guidance.
    """
    try:
        _append_audit(path, entry)
    except OSError as exc:
        message = (
            f"audit log write failed after send "
            f"(outcome: {entry['outcome']}): {path} "
            f"({exc.strerror or exc}). The send itself was not undone; "
            "capture the pane to see the current state before retrying "
            "anything.")
        if original is not None:
            message += f"\nOriginal result: {original}"
        raise AuditError(message) from exc


def _audited_send(*, backend: str, target: str, text: str, approved: bool,
                  audit_log: Optional[Union[str, Path]], mock: bool,
                  deliver: Callable[[], DeliveryState]) -> DeliveryState:
    """Run one send attempt under the audit policy (see section header).

    ``audit_log=None`` (library use without opting in, CLI --no-audit)
    and mock mode never touch the log.
    """
    if mock or audit_log is None:
        return deliver()
    path = Path(audit_log).expanduser()
    if not approved:
        # The guard refuses before anything runs. Record the refusal
        # best-effort: an unwritable log must not mask or replace the
        # refusal itself.
        try:
            return deliver()
        except ApprovalRequired:
            try:
                _append_audit(path, _audit_entry(
                    target=target, backend=backend, outcome="refused",
                    approved=False, text=text))
            except OSError:
                pass
            raise
    _preflight_audit_log(path)  # fail-closed: raises before typing
    try:
        state = deliver()
    except DeliveryError as exc:
        _append_audit_outcome(path, _audit_entry(
            target=target, backend=backend,
            outcome=_AUDIT_OUTCOMES[exc.state], approved=True, text=text),
            original=exc)
        raise
    except RexError as exc:
        # Approved attempt that failed before delivery (validation,
        # unknown/ambiguous session, backend unreachable on resolve).
        _append_audit_outcome(path, _audit_entry(
            target=target, backend=backend, outcome="error",
            approved=True, text=text), original=exc)
        raise
    _append_audit_outcome(path, _audit_entry(
        target=target, backend=backend, outcome="delivered",
        approved=True, text=text))
    return state


_AUDIT_KNOWN_OUTCOMES = frozenset(_AUDIT_OUTCOMES.values()) | {
    "refused", "error"}


def _is_audit_entry(entry: object) -> bool:
    """True only for entry-shaped objects with correctly typed fields.

    The log is a local file anyone with write access can edit, so the
    reader must not trust it: a wrong-typed field (e.g. text_len as
    an object) is a corrupt line, not a traceback, and an unknown
    outcome is not something this version wrote.
    """
    if not isinstance(entry, dict):
        return False
    if not all(isinstance(entry.get(key), str) for key in
               ("ts", "target", "backend", "outcome", "text_sha256")):
        return False
    if entry["outcome"] not in _AUDIT_KNOWN_OUTCOMES:
        return False
    text_len = entry.get("text_len")
    # bool is an int subclass; True is not a length.
    if not isinstance(text_len, int) or isinstance(text_len, bool) \
            or text_len < 0:
        return False
    if "approved" in entry and not isinstance(entry["approved"], bool):
        return False
    return True


def read_audit_log(path: Path,
                   limit: Optional[int] = None) -> tuple[list[dict], int]:
    """Return (entries, corrupt_line_count); missing log is ([], 0).

    Corrupt lines (unparseable, or not a correctly typed entry) are
    skipped and counted, never fatal: one bad line must not hide the
    rest of the trail. ``limit`` keeps the most recent N, in order.
    """
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except FileNotFoundError:
        return [], 0
    except OSError as exc:
        raise RexError(
            f"could not read audit log {path}: {exc.strerror or exc}"
        ) from exc
    entries: list[dict] = []
    corrupt = 0
    for line in lines:
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            corrupt += 1
            continue
        if not _is_audit_entry(entry):
            corrupt += 1
            continue
        entries.append(entry)
    if limit is not None:
        entries = entries[-limit:] if limit > 0 else []
    return entries, corrupt


def _is_anonymous_http(server: Optional[str]) -> bool:
    """True for plain-HTTP server addresses (never safe for Rex)."""
    return bool(server) and server.lower().startswith("http://")


_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_TARGET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@/-]*$")
_METHOD_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")
# API methods known read-only. Everything else is treated as mutating and
# requires explicit approval: the api passthrough must not bypass the
# send guard (a mutating method can type into / spawn terminals).
READ_ONLY_METHODS = frozenset({"server.version", "session.view", "session.list"})
MAX_SEND_BYTES = 32768
MAX_CAPTURE_BYTES = 262144
MAX_CAPTURE_TAIL_LINES = 10000
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\\\)|\x1b[@-Z\\-_]|\x1b.")


def _validate_target(value: str, what: str) -> str:
    """Reject flag-like / control-char targets (argument injection)."""
    if not value or not value.strip():
        raise RexError(f"{what} needs a session/block id or label")
    if value.startswith("-") or _CONTROL_RE.search(value) or not _TARGET_RE.match(value):
        raise RexError(f"invalid {what} target: {value!r}")
    return value


def _validate_server(server: Optional[str]) -> None:
    if server is None:
        return
    if _is_anonymous_http(server):
        raise RexError(
            "refusing plain-HTTP Rex server address: Rex trusts callers "
            "by connection, and anonymous HTTP would give full access "
            "to anyone who can reach it. Use SSH (ssh://user@host) or "
            "Tailscale (https://rex.<tailnet>.ts.net) instead.")
    if _CONTROL_RE.search(server) or any(c.isspace() for c in server) or server.startswith("-"):
        raise RexError(f"invalid server selector: {server!r}")
    if "://" in server:
        scheme, rest = server.split("://", 1)
        if scheme not in {"ssh", "https", "unix"}:
            raise RexError(f"refusing server scheme {scheme!r}: use ssh://, https:// (Tailscale), or a host label")
        if scheme == "https" and not rest.split("/")[0].endswith(".ts.net"):
            raise RexError("refusing non-Tailscale https server: Rex has no built-in auth; use https://rex.<tailnet>.ts.net or ssh://")
        if "@" in rest and scheme == "https":
            raise RexError("refusing credentials embedded in server URL")
    elif not _TARGET_RE.match(server):
        raise RexError(f"invalid server selector: {server!r}")


def _validate_send(session: str, text: str, window: Optional[int], *,
                   approved: bool, multiline: bool) -> None:
    """Shared send guard for both backends; refuses before anything runs.

    Approval is checked first so an unapproved send executes nothing,
    whatever else is wrong with the request.
    """
    if not approved:
        raise ApprovalRequired(
            "refusing to send input without explicit approval: "
            "re-run with --yes once the user has approved this exact text"
        )
    _validate_target(session, "send")
    if window is not None and (
            isinstance(window, bool) or not isinstance(window, int)
            or not 0 <= window <= 999):
        raise RexError("window must be between 0 and 999")
    if not text.strip():
        raise RexError("refusing to send empty text (a bare Enter approves whatever prompt is waiting)")
    if text.lstrip().startswith("-"):
        raise RexError("refusing flag-like send text (could be parsed as backend flags, not typed)")
    if "\n" in text.strip() and not multiline:
        raise RexError("refusing multiline send without multiline=True/--multiline: each line executes separately")
    if len(text.encode("utf-8", "replace")) > MAX_SEND_BYTES:
        raise RexError(f"refusing to send more than {MAX_SEND_BYTES} bytes at once")
    if _CONTROL_RE.search(text):
        raise RexError(
            "refusing to send terminal control characters (ESC/Ctrl-*) "
            "in text; they can trigger terminal actions beyond typing")


def _redact_send_text(message: str, text: str) -> str:
    """Strip the sent text out of a backend error, if it echoed it back.

    Backend argv is already redacted in ``_run``; this covers a backend
    that repeats the typed text in its own stderr, which may contain
    secrets.
    """
    for candidate in {text, text.rstrip("\n")}:
        if candidate:
            message = message.replace(candidate, "<redacted>")
    return message


def _delivery_error(state: DeliveryState, step: str, cause: RexError,
                    text: str) -> DeliveryError:
    detail = _redact_send_text(str(cause), text)
    if state is DeliveryState.NOT_DELIVERED:
        message = (
            f"send not delivered: {detail}\n"
            "The backend reported failure on the text step, so nothing "
            "was typed. Fix the cause, then it is safe to retry.")
    elif state is DeliveryState.TEXT_DELIVERED:
        message = (
            f"send partially delivered (text typed, Enter not confirmed): "
            f"{detail}\n"
            "Do not resend the text. Capture the pane first; if the text "
            "is waiting unexecuted, press Enter manually to run it or "
            "clear the line to discard it.")
    elif step == "text":
        message = (
            f"send delivery uncertain: timed out while typing the text: "
            f"{detail}\n"
            "The text may or may not have reached the pane, so this is "
            "not a plain failure. Do not blind-retry or resend. Capture "
            "the pane first and act on what is actually there.")
    else:
        message = (
            f"send delivery uncertain: timed out while pressing Enter: "
            f"{detail}\n"
            "The text was typed and Enter may or may not have executed "
            "it, so this is not a plain failure. Do not resend the text "
            "or press Enter again blindly. Capture the pane first and "
            "act on what is actually there.")
    return DeliveryError(message, state, backend_exit_code=cause.exit_code)


def _deliver(text: str, type_text: Callable[[], object],
             press_enter: Callable[[], object]) -> DeliveryState:
    """Run the two send steps, classifying any failure by delivery state.

    Timeout (124) on either step is UNCERTAIN: the step may have been
    applied before the runner gave up, so no retry is ever suggested.
    Any other backend-reported failure is taken to mean that step was
    not applied (see DeliveryState).
    """
    try:
        type_text()
    except RexError as exc:
        state = (DeliveryState.UNCERTAIN if exc.exit_code == 124
                 else DeliveryState.NOT_DELIVERED)
        raise _delivery_error(state, "text", exc, text) from exc
    try:
        press_enter()
    except RexError as exc:
        state = (DeliveryState.UNCERTAIN if exc.exit_code == 124
                 else DeliveryState.TEXT_DELIVERED)
        raise _delivery_error(state, "enter", exc, text) from exc
    return DeliveryState.DELIVERED


# ---------------------------------------------------------------------------
# Mock data / runner
# ---------------------------------------------------------------------------

MOCK_SESSIONS = {
    "sessions": [
        {"session_id": "session:11111111-1111-4111-8111-111111111111", "label": "pandas-fix"},
        {"session_id": "session:22222222-2222-4222-8222-222222222222", "label": "ski-dashboard"},
        {"session_id": "session:33333333-3333-4333-8333-333333333333", "label": "data-exploration"},
    ]
}

MOCK_SCREENS = {
    "block:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa": (
        "$ python -m pytest tests/test_value_counts.py -q\n"
        "............................                                     [100%]\n"
        "28 passed in 4.12s\n"
        "agent: fix verified; ready for review when you are.\n"
    ),
}

_DEFAULT_MOCK_SCREEN = (
    "$ jupyter lab --no-browser\n"
    "agent: exploring the dataset; waiting on your direction.\n"
)

# Successive session captures in mock mode evolve, so `watch` is
# demoable end-to-end: working -> still working -> waiting on input.
# The first screen is the long-standing MOCK_SCREENS content, so a
# single mock `capture` behaves exactly as before.
MOCK_WATCH_SCREENS = (
    next(iter(MOCK_SCREENS.values())),
    "$ python -m pytest -q\n"
    "agent: running the full suite...\n",
    "$ python -m pytest -q\n"
    "312 passed in 41.07s\n"
    "agent: all green. Push the branch and open a PR? [y/n]\n",
)


def _mock_watch_screen(step: int) -> str:
    return MOCK_WATCH_SCREENS[min(step, len(MOCK_WATCH_SCREENS) - 1)]


def tail_lines(text: str, n: int) -> str:
    """Return the last *n* lines of *text*, shape preserved.

    A trailing newline terminates the final line rather than adding
    an empty one, so ``tail_lines("a\\nb\\n", 1)`` is ``"b\\n"``.
    Fewer than *n* lines returns *text* unchanged. *n* must be a
    positive int: ``lines[-0:]`` would return the whole text and
    negative counts slice unexpectedly, so guard here rather than
    relying on every caller validating first.
    """
    if isinstance(n, bool) or not isinstance(n, int) or n < 1:
        raise ValueError(f"tail_lines n must be a positive int, got {n!r}")
    if not text:
        return text
    # Split on \n only: str.splitlines also breaks on \f, \v and
    # unicode separators, which can occur inside a screen line.
    parts = text.split("\n")
    lines = [part + "\n" for part in parts[:-1]]
    if parts[-1]:
        lines.append(parts[-1])
    if n >= len(lines):
        return text
    return "".join(lines[-n:])


def _validate_tail(tail: Optional[int]) -> Optional[int]:
    if tail is None:
        return None
    # bool is an int subclass; True is not a line count.
    if (isinstance(tail, bool) or not isinstance(tail, int)
            or not 1 <= tail <= MAX_CAPTURE_TAIL_LINES):
        raise RexError(
            f"--tail must be an integer between 1 and "
            f"{MAX_CAPTURE_TAIL_LINES}", exit_code=2)
    return tail


def _tail_and_cap(text: str, tail: Optional[int]) -> str:
    # Slice before capping: _cap keeps the first bytes, so capping a
    # huge screen first would truncate away the newest lines -- the
    # exact lines a tail (and a supervisor) cares about.
    if tail is not None:
        text = tail_lines(text, tail)
    return _cap(text)


def _cap(text: str) -> str:
    raw = text.encode("utf-8", "replace")
    if len(raw) <= MAX_CAPTURE_BYTES:
        return text
    return raw[:MAX_CAPTURE_BYTES].decode("utf-8", "replace") + (
        f"\n[truncated at {MAX_CAPTURE_BYTES} bytes by muse-rex-bridge]\n")


def sanitize_terminal(text: str) -> str:
    """Strip ANSI/OSC escapes so pane content/labels cannot inject
    terminal actions (OSC 52 clipboard, hyperlinks, title spoofing)
    into the viewer's terminal."""
    return _CONTROL_RE.sub("", _ANSI_RE.sub("", text.replace("\t", "    ")))


class MockRunner:
    """Runner that returns canned Rex output without a rex binary.

    It recognises the same argv shapes RexClient builds, so mock mode
    exercises the real parsing/formatting code paths.
    """

    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self._session_captures = 0

    def __call__(self, argv: Sequence[str]) -> RunResult:
        args = list(argv)
        self.calls.append(args)
        # Strip the binary and any global "-S <server>" selector.
        rest = args[1:]
        if rest[:1] == ["-S"]:
            rest = rest[2:]
        if not rest:
            return RunResult(2, "", "mock: no command given")

        cmd, tail = rest[0], rest[1:]
        if cmd == "ls":
            return RunResult(0, json.dumps(MOCK_SESSIONS), "")
        if cmd == "capture":
            if "-s" in tail:
                session = tail[tail.index("-s") + 1]
                labels = {s["label"] for s in MOCK_SESSIONS["sessions"]}
                ids = {s["session_id"] for s in MOCK_SESSIONS["sessions"]}
                if session in labels or session in ids:
                    screen = _mock_watch_screen(self._session_captures)
                    self._session_captures += 1
                    return RunResult(0, screen, "")
                return RunResult(2, "", f'session "{session}" not found')
            block = tail[tail.index("-b") + 1] if "-b" in tail else ""
            return RunResult(0, MOCK_SCREENS.get(block, _DEFAULT_MOCK_SCREEN), "")
        if cmd in ("send", "send-key"):
            return RunResult(0, "", "")
        if cmd == "api" and tail[:1] == ["call"]:
            return self._api(tail[1:])
        return RunResult(2, "", f"mock: unsupported command: {' '.join(rest)}")

    @staticmethod
    def _api(tail: list[str]) -> RunResult:
        # tail may start with "-s <session>".
        if tail[:1] == ["-s"]:
            tail = tail[2:]
        if not tail:
            return RunResult(2, "", "mock: api call needs a method")
        method = tail[0]
        if method == "server.version":
            return RunResult(0, json.dumps({
                    "rex_version": "0.0.0-mock",
                    "platform": "mock",
                    "commit": "mock",
                    "built_at": "1970-01-01T00:00:00Z",
                    "dirty": False,
                    "api_revision": 31,
                    "mock": True,
                }), "")
        if method == "session.view":
            block_id = next(iter(MOCK_SCREENS))
            return RunResult(
                0,
                json.dumps(
                    {
                        "mock": True,
                        "revision": 1,
                        "session_id": MOCK_SESSIONS["sessions"][0]["session_id"],
                        "label": MOCK_SESSIONS["sessions"][0]["label"],
                        "active_window_id": "window:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                        "windows": [
                            {
                                "window_id": "window:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                                "label": "agent",
                                "focused_block_id": block_id,
                                "layers": [
                                    {
                                        "layer_id": "layer:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                                        "kind": "tiled",
                                        "bounds": [0, 0, 1, 1],
                                        "layout": {"rect": [0, 0, 1, 1],
                                                   "block_id": block_id},
                                        "blocks": [
                                            {
                                                "block_id": block_id,
                                                "label": "shell",
                                                "creator_name": "com.superlogical.terminal",
                                                "flavor": "com.superlogical.terminal.shell",
                                            }
                                        ],
                                    }
                                ],
                            }
                        ],
                    }
                ),
                "",
            )
        return RunResult(0, json.dumps({"mock": True, "method": method, "result": "ok"}), "")


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------


@dataclass
class RexClient:
    """Thin, testable wrapper around the ``rex`` CLI.

    Parameters
    ----------
    rex_bin:
        Path or name of the rex binary (default ``"rex"``, overridable via
        the ``REX_BIN`` environment variable at the CLI layer).
    server:
        Optional server selector passed as ``rex -S <server>``: a host
        label from ``rex hosts``, an ``ssh://user@host`` address, or a
        Tailscale ``https://rex.<tailnet>.ts.net`` address. Plain
        ``http://`` addresses are refused (see module docstring).
    runner:
        Callable executing argv lists; defaults to subprocess. Inject a
        fake in tests, or :class:`MockRunner` for demos.
    mock:
        When true, binary-presence checks are skipped and output is
        labelled as mock data. Pair with ``MockRunner``.
    audit_log:
        Path of the hash-only approval audit log for ``send`` attempts
        (see the audit-log section). ``None`` disables auditing, which
        is the library default; the CLI passes
        :func:`default_audit_log_path` unless ``--mock``/``--no-audit``.
        Mock mode never writes to the log even when a path is set.
    """

    rex_bin: str = "rex"
    server: Optional[str] = None
    runner: Runner = field(default=subprocess_runner)
    mock: bool = False
    audit_log: Optional[Union[str, Path]] = None

    def __post_init__(self) -> None:
        _validate_server(self.server)
        if not self.rex_bin or _CONTROL_RE.search(self.rex_bin):
            raise RexError("invalid rex binary path")

    # -- plumbing -----------------------------------------------------------

    def _argv(self, *args: str) -> list[str]:
        argv = [self.rex_bin]
        if self.server:
            argv += ["-S", self.server]
        argv += list(args)
        return argv

    def _run(self, *args: str) -> RunResult:
        result = self.runner(self._argv(*args))
        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip()
            meaning = EXIT_CODE_MEANINGS.get(
                result.returncode, f"exit code {result.returncode}"
            )
            # Never echo send text / api payloads into errors or logs:
            # they may contain secrets typed into a terminal.
            safe = [args[0]] + ["<redacted>" if a not in {
                "-s", "-b", "-w", "--json", "call"} and i > 0 else a
                for i, a in enumerate(args[1:], 1)] if args and args[0] in {"send", "api"} else list(args)
            message = f"rex {' '.join(safe)} failed ({meaning})"
            if detail:
                message += f": {detail}"
            # send/send-key timeouts are classified by _deliver into a
            # DeliveryState with its own recovery message; warning here
            # too would double-report. api has no such wrapper.
            if result.returncode == 124 and args and args[0] == "api":
                message += ("\nWARNING: delivery unknown — input may have "
                            "reached the terminal before the timeout. "
                            "Capture the pane before retrying; do not blind-retry.")
            if result.returncode == 4:
                message += (
                    "\nHint: check the Rex server is running and reachable "
                    "over SSH (rex -S ssh://user@host ls) or Tailscale "
                    "(https://rex.<tailnet>.ts.net). Never expose it over "
                    "plain HTTP."
                )
            raise RexError(message, exit_code=result.returncode)
        return result

    def binary_found(self) -> bool:
        if self.mock:
            return True
        if os.path.sep in self.rex_bin:
            return os.path.isfile(self.rex_bin) and os.access(self.rex_bin, os.X_OK)
        return shutil.which(self.rex_bin) is not None

    # -- commands -----------------------------------------------------------

    def doctor(self) -> dict:
        """Check the rex binary and, if possible, the server version."""
        report: dict = {
            "ok": False,
            "mock": self.mock,
            "rex_bin": self.rex_bin,
            "binary_found": self.binary_found(),
            "server": self.server or "(local default)",
            "version": None,
            "error": None,
            "warning": None,
            "hints": [],
        }
        if not report["binary_found"]:
            report["error"] = (
                f"rex binary not found: {self.rex_bin!r}. Install Rex "
                "(https://www.superlogical.com/rex/docs/installation) or "
                "point --rex-bin / REX_BIN at it. Try --mock for a demo "
                "without Rex installed."
            )
            return report
        try:
            version = self.api("server.version")
        except RexError as exc:
            report["error"] = str(exc)
            if exc.exit_code == 4:
                report["hints"] = [
                    "Is the Rex server running on the target machine?",
                    "SSH route: --server ssh://user@host (recommended).",
                    "Tailscale route: start the server with "
                    "`rex server start --tailscale`, then use "
                    "--server https://rex.<tailnet>.ts.net.",
                    "Never use plain HTTP / --allow-anonymous: it grants "
                    "full server access to anyone who can reach the port.",
                ]
            return report
        if isinstance(version, dict):
            report["version"] = version.get(
                "rex_version", version.get("version"))
            rev = version.get("api_revision")
            if (report["version"] is None
                    or not isinstance(rev, int)
                    or isinstance(rev, bool)):
                report["error"] = "unexpected server.version shape (not a Rex server?)"
                return report
            report["api_revision"] = rev
            if rev > TESTED_API_REVISION:
                report["warning"] = (
                    f"Rex api_revision {rev} is newer than the revision "
                    f"this bridge was tested against "
                    f"({TESTED_API_REVISION}); if commands misbehave, "
                    "check for a muse-rex-bridge update")
            elif rev < TESTED_API_REVISION:
                report["warning"] = (
                    f"Rex api_revision {rev} is older than the revision "
                    f"this bridge was tested against "
                    f"({TESTED_API_REVISION}); if commands misbehave, "
                    "update Rex")
        else:
            report["version"] = version
        report["ok"] = True
        return report

    def sessions(self) -> list[dict]:
        """List Rex sessions as dicts with at least session_id and label."""
        result = self._run("ls", "--json")
        try:
            payload = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise RexError(f"could not parse `rex ls --json` output: {exc}") from exc
        sessions = payload.get("sessions") if isinstance(payload, dict) else None
        if not isinstance(sessions, list) or not all(
                isinstance(s, dict)
                and isinstance(s.get("session_id"), str)
                and isinstance(s.get("label", ""), str) for s in sessions):
            raise RexError("unexpected `rex ls --json` shape: missing 'sessions' list")
        return sessions

    def _resolve_session(self, target: str) -> Optional[dict]:
        """Exact session match; raises on duplicate-label ambiguity."""
        matches = [s for s in self.sessions()
                   if target in (s.get("label"), s.get("session_id"))]
        if len(matches) > 1:
            raise RexError(
                f"ambiguous session target {target!r}: {len(matches)} sessions match; use a session id")
        return matches[0] if matches else None

    def capture(self, target: str,
                tail: Optional[int] = None) -> str:
        """Return the current screen text for a session or terminal block.

        ``sessions`` lists session labels/ids, so capture accepts those
        directly (resolved via ``rex capture -s``); anything else is
        treated as a block id/label (``rex capture -b``). Verified live
        against Rex 1.0.1: ``-b <session-label>`` fails with
        "block target not found", while ``-s <session-label>`` prints
        the session's focused terminal.

        ``tail`` keeps only the last N lines of the screen (sliced
        before the size cap, so the newest lines survive). A screen
        is not scrollback: lines already scrolled off cannot be
        recovered by tailing.
        """
        tail = _validate_tail(tail)
        _validate_target(target, "capture")
        if target.startswith("block:"):
            return _tail_and_cap(
                self._run("capture", "-b", target).stdout, tail)
        session = self._resolve_session(target)
        if session is not None:
            # Pass immutable id, not label: labels can duplicate/rename
            # between ls and capture (TOCTOU / wrong-pane).
            return _tail_and_cap(
                self._run("capture", "-s", session["session_id"]).stdout,
                tail)
        return _tail_and_cap(
            self._run("capture", "-b", target).stdout, tail)

    def send(self, session: str, text: str, window: Optional[int] = None,
             *, approved: bool = False,
             multiline: bool = False) -> DeliveryState:
        """Type *text* into a session's terminal and press Enter.

        Guarded: without ``approved=True`` (the CLI's ``--yes`` flag) this
        refuses before running anything. An assistant must get the user's
        explicit approval before sending input to their agents.

        Returns DeliveryState.DELIVERED when both steps succeed. Any
        failure raises DeliveryError carrying how far delivery got
        (see DeliveryState); partial/uncertain delivery must never be
        blind-retried. When ``audit_log`` is set, the attempt (including
        an approval refusal) is recorded hash-only, fail-closed.
        """
        return _audited_send(
            backend="rex", target=session, text=text, approved=approved,
            audit_log=self.audit_log, mock=self.mock,
            deliver=lambda: self._send_once(
                session, text, window, approved=approved,
                multiline=multiline))

    def _send_once(self, session: str, text: str,
                   window: Optional[int] = None, *,
                   approved: bool = False,
                   multiline: bool = False) -> DeliveryState:
        _validate_send(session, text, window,
                       approved=approved, multiline=multiline)
        # Verify the exact target exists before typing into anything:
        # a typo'd/ambiguous label must never land in the wrong pane.
        resolved = self._resolve_session(session)
        if resolved is None:
            raise RexError(f"session not found: {session!r} (see `sessions`)")
        session = resolved["session_id"]
        # `rex send` types TEXT exactly, with no newline added (verified
        # against Rex 1.0.1, 2026-12-12). Appending "\n" executes on
        # Unix shells but PowerShell/PSReadLine treats a bare LF as a
        # line-continuation (">>" prompt, command never runs — found
        # live on Windows 2026-12-12). Correct primitive on every
        # platform: send text without trailing newline, then press
        # Enter via `rex send-key enter`.
        args = ["send", "-s", session]
        if window is not None:
            args += ["-w", str(window)]
        args.append(text.rstrip("\n"))
        key_args = ["send-key", "-s", session]
        if window is not None:
            key_args += ["-w", str(window)]
        key_args.append("enter")
        return _deliver(text,
                        lambda: self._run(*args),
                        lambda: self._run(*key_args))

    def api(self, method: str, json_args: Optional[str] = None,
            session: Optional[str] = None, *, approved: bool = False):
        """Call a Rex server API method; returns parsed JSON when possible.

        ``json_args`` is validated locally first, so malformed JSON never
        reaches the rex binary.
        """
        if not _METHOD_RE.match(method or ""):
            raise RexError("api needs a method name, e.g. server.version")
        if method not in READ_ONLY_METHODS and not approved:
            raise ApprovalRequired(
                f"refusing mutating/unknown api method {method!r} without "
                "explicit approval: re-run with --yes once approved. "
                f"Read-only methods: {', '.join(sorted(READ_ONLY_METHODS))}")
        if session:
            _validate_target(session, "api")
        args = ["api", "call"]
        if session:
            args += ["-s", session]
        args.append(method)
        if json_args is not None:
            try:
                json.loads(json_args)
            except json.JSONDecodeError as exc:
                raise RexError(f"invalid JSON arguments: {exc}") from exc
            args.append(json_args)
        result = self._run(*args)
        out = result.stdout.strip()
        if not out:
            return None
        try:
            return json.loads(out)
        except json.JSONDecodeError:
            return out



# ---------------------------------------------------------------------------
# tmux backend (same guarded interface, different multiplexer)
# ---------------------------------------------------------------------------

class TmuxClient:
    """Guarded tmux backend: sessions/capture/send with identical safety.

    Rex is the flagship backend, but most devs live in tmux (servers,
    SSH, WSL). Same rules apply: send needs approval, target must
    resolve exactly, control chars/multiline/empty/flag-like refused,
    capture capped. tmux targets are session names; capture uses
    capture-pane -p, send uses send-keys -l (literal, no key-name
    interpretation) followed by Enter.
    """

    def __init__(self, tmux_bin: str = "tmux", runner: Runner = subprocess_runner,
                 mock: bool = False,
                 audit_log: Optional[Union[str, Path]] = None):
        self.tmux_bin = tmux_bin
        self.runner = runner
        self.mock = mock
        # Same audit policy as RexClient.audit_log; None disables.
        self.audit_log = audit_log
        self._mock_captures = 0

    def _run(self, *args: str) -> RunResult:
        result = self.runner([self.tmux_bin, *args])
        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip()
            # Redact send payloads from errors, same as Rex backend.
            safe = args[0] if args else "tmux"
            raise RexError(f"tmux {safe} failed: {detail}" if detail else f"tmux {safe} failed",
                           exit_code=result.returncode)
        return result

    def doctor(self) -> dict:
        found = self.mock or shutil.which(self.tmux_bin) is not None or (
            os.path.sep in self.tmux_bin and os.access(self.tmux_bin, os.X_OK))
        version = None
        ok = False
        if found and not self.mock:
            try:
                version = self._run("-V").stdout.strip()
                ok = True
            except RexError:
                pass
        return {"ok": ok or self.mock, "mock": self.mock, "backend": "tmux",
                "rex_bin": self.tmux_bin, "binary_found": found,
                "server": "(local tmux server)", "version": version or ("mock" if self.mock else None),
                "error": None if (ok or self.mock) else "tmux not found/reachable",
                "warning": None,
                "hints": []}

    def sessions(self) -> list[dict]:
        if self.mock:
            return MOCK_SESSIONS["sessions"]
        out = self._run("list-sessions", "-F", "#{session_name}").stdout
        return [{"session_id": name, "label": name}
                for name in out.splitlines() if name.strip()]

    def capture(self, target: str,
                tail: Optional[int] = None) -> str:
        tail = _validate_tail(tail)
        _validate_target(target, "capture")
        names = [s["label"] for s in self.sessions()]
        if target not in names:
            raise RexError(f"session not found: {target!r} (see `sessions`)")
        if self.mock:
            screen = _mock_watch_screen(self._mock_captures)
            self._mock_captures += 1
            # No tail: return the fixture byte-identical, as before
            # --tail existed. Capping here would make that guarantee
            # depend on fixture size instead of structure.
            if tail is None:
                return screen
            return _tail_and_cap(screen, tail)
        return _tail_and_cap(
            self._run("capture-pane", "-p", "-t", target).stdout, tail)

    def send(self, session: str, text: str,
             window: Optional[int] = None, *, approved: bool = False,
             multiline: bool = False) -> DeliveryState:
        """Type *text* into a tmux session and press Enter.

        Same guard and delivery-state semantics as RexClient.send:
        returns DeliveryState.DELIVERED, or raises DeliveryError
        carrying how far delivery got. Audited hash-only when
        ``audit_log`` is set, fail-closed.
        """
        return _audited_send(
            backend="tmux", target=session, text=text, approved=approved,
            audit_log=self.audit_log, mock=self.mock,
            deliver=lambda: self._send_once(
                session, text, window, approved=approved,
                multiline=multiline))

    def _send_once(self, session: str, text: str,
                   window: Optional[int] = None, *,
                   approved: bool = False,
                   multiline: bool = False) -> DeliveryState:
        _validate_send(session, text, window,
                       approved=approved, multiline=multiline)
        if session not in [s["label"] for s in self.sessions()]:
            raise RexError(f"session not found: {session!r} (see `sessions`)")
        if self.mock:
            return DeliveryState.DELIVERED
        target = session if window is None else f"{session}:{window}"
        return _deliver(
            text,
            lambda: self._run("send-keys", "-t", target, "-l",
                              text.rstrip("\n")),
            lambda: self._run("send-keys", "-t", target, "Enter"))


# ---------------------------------------------------------------------------
# watch: poll a pane until the agent needs you (or finishes)
# ---------------------------------------------------------------------------

# Exit codes for `watch`, distinct per terminal state so scripts and
# assistants can branch without parsing text. (2 also means CLI usage
# error elsewhere, per argparse convention; the final output line /
# JSON "state" field disambiguates.)
WATCH_EXIT_CODES = {"done": 0, "waiting": 2, "error": 3, "timeout": 4}

# Conservative prompt patterns, matched only against the last few
# non-empty lines: a prompt the agent is blocked on sits at the
# bottom of the screen, while "[y/n]" quoted in scrollback or docs
# must not trigger a false "waiting".
_WAITING_RES = tuple(re.compile(p, re.IGNORECASE) for p in (
    r"\[(?:y/n|yes/no)\]\s*:?\s*$",
    r"\((?:y/n|yes/no)\)\s*:?\s*$",
    r"press enter to (?:continue|confirm)",
    r"\bdo you want to (?:proceed|continue|allow|approve)\b.*\?\s*$",
    r"\b(?:approve|allow|confirm|proceed)\b.*\?\s*$",
    r"\?\s*>\s*$",          # trailing question prompt: "Fix it? >"
    r"^[^?]{1,120}\?\s*$",   # last line is a short question
))

# Numbered selection menus ("Do you want to make this edit?" followed
# by "❯ 1. Yes / 2. ... / 3. No"). One line per option, an optional
# cursor glyph before the number. Only a menu that is the final block
# on screen, with 2+ options numbered 1..n and the cursor on exactly
# one of them, counts: a plain numbered list (no cursor) or a menu
# with output after it is not the agent blocked on input.
_MENU_OPTION_RE = re.compile(r"^\s*([❯›>▸▶➜→])?\s*(\d{1,2})[.)]\s+\S")


def _is_selection_menu(lines: list[str]) -> bool:
    options = []
    for line in reversed(lines):
        match = _MENU_OPTION_RE.match(line)
        if not match:
            break
        options.append(match)
    options.reverse()
    numbers = [int(m.group(2)) for m in options]
    cursors = sum(1 for m in options if m.group(1))
    return (len(options) >= 2 and numbers == list(range(1, len(options) + 1))
            and cursors == 1)


# Error patterns, matched against the last lines only for the same
# reason: an old traceback in scrollback that the agent already fixed
# should not report "error" forever. The final lines are the agent's
# current state.
_ERROR_RES = tuple(re.compile(p) for p in (
    r"Traceback \(most recent call last\)",
    r"^\s*(?:fatal|panic|ERROR|Error|error):",
    r"\bFAILED\b",
    r"\b[1-9]\d* failed\b",
    r"\bcommand not found\b",
    r"\bPermission denied\b",
))


def classify_screen(screen: str) -> str:
    """Classify a pane screen as "waiting", "error", or "running".

    Deliberately conservative pattern matching on the tail of the
    sanitized screen — this is a doorbell, not understanding. "done"
    is not decided here: a quiet screen may mean finished *or*
    thinking, so :func:`watch_pane` infers it from unchanged output
    over consecutive polls. Waiting is checked before error: a pane
    asking "tests failed, fix them? [y/n]" needs the human either
    way, and "waiting" is the actionable state.
    """
    lines = [ln.rstrip() for ln in sanitize_terminal(screen).splitlines()
             if ln.strip()]
    tail = lines[-5:]
    if tail and any(rx.search(tail[-1]) for rx in _WAITING_RES):
        return "waiting"
    if _is_selection_menu(lines[-10:]):
        return "waiting"
    if any(rx.search(ln) for ln in lines[-10:] for rx in _ERROR_RES):
        return "error"
    return "running"


def watch_pane(capture: Callable[[], str], target: str, *,
               interval: float = 5.0, timeout: float = 3600.0,
               idle_polls: int = 3,
               sleep: Callable[[float], None] = time.sleep,
               clock: Callable[[], float] = time.monotonic) -> dict:
    """Poll *capture* until the pane is done, waiting, or errored.

    Read-only: reuses the caller's capture path (and therefore its
    target verification, cap, and sanitization), so no approval is
    needed. Terminal states:

    * ``waiting`` — a prompt pattern on the last line (see
      :func:`classify_screen`); returned as soon as seen.
    * ``error`` — an error pattern in the last lines; returned as
      soon as seen.
    * ``done`` — output byte-identical for *idle_polls* consecutive
      polls after first sight (default 3 x 5s = ~15s of quiet).
      This is inference, not proof: a long silent compile also
      looks done. Raise --idle-polls for quiet-but-working agents.
    * ``timeout`` — *timeout* seconds elapsed (default 3600;
      0 disables). Checked after each poll.

    A capture failure (session closed, server unreachable) propagates
    as RexError rather than being reported as a state: the watcher
    can no longer see the pane, and guessing would be dishonest.
    KeyboardInterrupt likewise propagates; the CLI maps it to 130.
    """
    if interval <= 0:
        raise RexError("--interval must be positive", exit_code=2)
    if timeout < 0:
        raise RexError("--timeout must be >= 0 (0 disables it)",
                       exit_code=2)
    if idle_polls < 1:
        raise RexError("--idle-polls must be >= 1", exit_code=2)
    start = clock()
    polls = 0
    previous: Optional[str] = None
    unchanged = 0
    while True:
        screen = sanitize_terminal(capture())
        polls += 1
        state = classify_screen(screen)
        if state in ("waiting", "error"):
            break
        if screen == previous:
            unchanged += 1
            if unchanged >= idle_polls:
                state = "done"
                break
        else:
            unchanged = 0
            previous = screen
        if timeout and clock() - start >= timeout:
            state = "timeout"
            break
        sleep(interval)
    lines = [ln.strip() for ln in screen.splitlines() if ln.strip()]
    return {
        "state": state,
        "target": target,
        "polls": polls,
        "elapsed_seconds": round(clock() - start, 3),
        "last_line": lines[-1][:200] if lines else "",
    }



def windows_setup_guide(host: str = "<your-pc>", user: str = "<you>") -> str:
    """PowerShell onboarding for reaching a Windows PC + Rex over SSH.

    The unmet need this addresses: Rex's Windows client is alpha and
    home PCs sit behind NAT, so "let my assistant work in my PowerShell"
    fails at setup, not at the bridge. This prints the exact, minimal,
    key-only path: Tailscale for reachability, OpenSSH Server for
    access, Rex server for sessions. No passwords, no port forwarding,
    no plain HTTP.
    """
    return f"""muse-rex setup — Windows PC over SSH/Tailscale
================================================

0. Open ELEVATED PowerShell first (Win+X -> Terminal (Admin)).
   Verify — must print True, or nothing below will install:
     ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

1. Install Tailscale (reachability without port forwarding):
     winget install -e --id Tailscale.Tailscale --accept-source-agreements --accept-package-agreements
   Sign in, reopen PowerShell (PATH refresh), note the address:
     tailscale ip -4        # or: & "C:\\Program Files\\Tailscale\\tailscale.exe" ip -4

2. Enable OpenSSH Server (key-only login for your assistant):
     Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
     Start-Service sshd
     Set-Service -Name sshd -StartupType Automatic
     Get-Service sshd       # must show Running; if the service does
                            # not exist, step 0/2 did not really run

3. Allow SSH through Windows Firewall (Tailscale interface included):
     New-NetFirewallRule -Name "OpenSSH-Server-In-TCP" -DisplayName "OpenSSH Server (sshd)" -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22

4. Add your assistant's PUBLIC key (never share a private key/password).
   GOTCHA: for ADMINISTRATOR accounts Windows sshd ignores
   ~\\.ssh\\authorized_keys and reads only this file:
     Add-Content C:\\ProgramData\\ssh\\administrators_authorized_keys "<public key line>"
     icacls C:\\ProgramData\\ssh\\administrators_authorized_keys /inheritance:r /grant "Administrators:F" /grant "SYSTEM:F"
     Restart-Service sshd
   For a non-admin account instead:
     mkdir $env:USERPROFILE\\.ssh -Force
     Add-Content $env:USERPROFILE\\.ssh\\authorized_keys "<public key line>"

5. Install the Rex server (public today; Windows client is alpha).
   Rex is not on winget (verified 2026-12-12); use the installer
   from https://www.superlogical.com/rex/docs/installation, then:
     rex server start

6. From the assistant side, point muse-rex at the PC:
     export REX_SERVER="ssh://{user}@{host}"   # tailnet name or 100.x IP
     muse-rex doctor
     muse-rex sessions

Safety: Tailscale + SSH keys only. Do NOT port-forward SSH/Rex to the
internet, do NOT enable password login for this, and never expose Rex
over plain HTTP — a Rex server trusts callers by connection.
"""


@dataclass
class SetupCheck:
    """One read-only setup diagnostic: PASS, WARN, FAIL, or SKIP."""

    name: str
    status: str
    detail: str
    fix: str = ""
    code: str = ""  # stable id the setup planner keys on


# One PowerShell probe for the Windows-only stack. It reports service,
# firewall, and authorized_keys *sizes* only -- never key contents.
_WINDOWS_PROBE = (
    "$sshd = Get-Service sshd -ErrorAction SilentlyContinue; "
    "$rule = Get-NetFirewallRule -Name OpenSSH-Server-In-TCP "
    "-ErrorAction SilentlyContinue; "
    "[pscustomobject]@{ "
    "sshd_status = if ($sshd) { $sshd.Status.ToString() } else { 'missing' }; "
    "sshd_start = if ($sshd) { $sshd.StartType.ToString() } else { 'missing' }; "
    "firewall = if ($rule) { $rule.Enabled.ToString() } else { 'missing' }; "
    "admin_key_bytes = if (Test-Path "
    "C:\\ProgramData\\ssh\\administrators_authorized_keys) "
    "{ (Get-Item C:\\ProgramData\\ssh\\administrators_authorized_keys).Length } "
    "else { -1 }; "
    "user_key_bytes = if (Test-Path $env:USERPROFILE\\.ssh\\authorized_keys) "
    "{ (Get-Item $env:USERPROFILE\\.ssh\\authorized_keys).Length } "
    "else { -1 } } | ConvertTo-Json -Compress"
)


def run_setup_checks(
    runner: Runner,
    *,
    which: Callable[[str], Optional[str]] = shutil.which,
    exists: Callable[[str], bool] = os.path.exists,
    platform_name: Optional[str] = None,
    doctor: Optional[dict] = None,
    session_count: Optional[int] = None,
    mock: bool = False,
) -> list[SetupCheck]:
    """Diagnose this PC's muse-rex setup. Read-only; changes nothing.

    Every external probe goes through the injectable *runner* / *which* /
    *exists* callables so the checklist is unit-testable without a real
    Windows PC. Details never include key contents or tailnet addresses.
    """
    checks: list[SetupCheck] = []
    platform_name = sys.platform if platform_name is None else platform_name
    is_windows = platform_name.startswith("win")

    if mock:
        checks.append(SetupCheck(
            "host stack", "SKIP", "mock mode: no host probes run"))
    elif not is_windows:
        checks.append(SetupCheck(
            "platform", "SKIP",
            f"{platform_name}: host checks target a Windows PC",
            "run `muse-rex setup --check` on the Windows PC itself"))
    else:
        checks.append(SetupCheck("platform", "PASS", "Windows"))

        tailscale = which("tailscale") or (
            r"C:\Program Files\Tailscale\tailscale.exe"
            if exists(r"C:\Program Files\Tailscale\tailscale.exe") else None)
        if not tailscale:
            checks.append(SetupCheck(
                "tailscale", "FAIL", "not installed",
                "winget install -e --id Tailscale.Tailscale, then sign in",
                code="tailscale_missing"))
        else:
            result = runner([tailscale, "ip", "-4"])
            if result.returncode == 0 and result.stdout.strip().startswith("100."):
                checks.append(SetupCheck(
                    "tailscale", "PASS", "installed, tailnet address assigned"))
            else:
                checks.append(SetupCheck(
                    "tailscale", "FAIL",
                    "installed but no tailnet address (signed in?)",
                    "open Tailscale, sign in, and approve this device",
                    code="tailscale_signed_out"))

        probe = runner([which("powershell") or "powershell",
                        "-NoProfile", "-Command", _WINDOWS_PROBE])
        try:
            facts = json.loads(probe.stdout) if probe.returncode == 0 else None
        except ValueError:
            facts = None
        if not isinstance(facts, dict):
            checks.append(SetupCheck(
                "windows services", "FAIL",
                "PowerShell probe failed; sshd/firewall/keys unknown",
                "run `muse-rex setup` and follow steps 2-4",
                code="windows_probe_failed"))
        else:
            status = str(facts.get("sshd_status", "missing"))
            start = str(facts.get("sshd_start", "missing"))
            if status == "Running" and start == "Automatic":
                checks.append(SetupCheck(
                    "openssh server", "PASS", "sshd running, starts automatically"))
            elif status == "Running":
                checks.append(SetupCheck(
                    "openssh server", "WARN",
                    f"sshd running but startup is {start}, not Automatic",
                    "Set-Service sshd -StartupType Automatic (elevated)",
                    code="sshd_not_automatic"))
            else:
                checks.append(SetupCheck(
                    "openssh server", "FAIL", f"sshd is {status}",
                    "install/start OpenSSH Server: `muse-rex setup` step 2 "
                    "(elevated PowerShell)", code="sshd_missing"))

            if str(facts.get("firewall")) == "True":
                checks.append(SetupCheck(
                    "firewall", "PASS", "OpenSSH-Server-In-TCP rule enabled"))
            else:
                checks.append(SetupCheck(
                    "firewall", "FAIL", "SSH inbound rule missing or disabled",
                    "add the OpenSSH-Server-In-TCP rule: "
                    "`muse-rex setup` step 3 (elevated)",
                    code="firewall_missing"))

            admin_bytes = facts.get("admin_key_bytes", -1)
            user_bytes = facts.get("user_key_bytes", -1)
            if isinstance(admin_bytes, int) and admin_bytes > 0:
                checks.append(SetupCheck(
                    "authorized_keys", "PASS",
                    "key present in administrators_authorized_keys "
                    "(contents not shown)"))
            elif isinstance(user_bytes, int) and user_bytes > 0:
                checks.append(SetupCheck(
                    "authorized_keys", "PASS",
                    "key present in ~/.ssh/authorized_keys "
                    "(contents not shown); note administrator accounts "
                    "must use administrators_authorized_keys instead"))
            else:
                checks.append(SetupCheck(
                    "authorized_keys", "FAIL", "no SSH public key installed",
                    "add your assistant's public key: `muse-rex setup` "
                    "step 4 (admin accounts use "
                    "administrators_authorized_keys + icacls)",
                    code="authorized_keys_missing"))

    if not mock:
        if which("muse-rex"):
            checks.append(SetupCheck(
                "muse-rex on PATH", "PASS", "runs by name in this terminal"))
        else:
            checks.append(SetupCheck(
                "muse-rex on PATH", "WARN",
                "not found on PATH for this process",
                "reopen the terminal; if still missing, install with "
                "pipx so PATH is handled for you", code="path_missing"))

    if doctor is None:
        checks.append(SetupCheck("rex server", "SKIP", "not probed"))
    elif doctor.get("ok"):
        version = doctor.get("version")
        checks.append(SetupCheck(
            "rex server", "PASS",
            "reachable" + (f", version {version}" if version else "")))
    else:
        checks.append(SetupCheck(
            "rex server", "FAIL",
            str(doctor.get("error") or "unreachable").split(". ")[0],
            "run `muse-rex doctor` for hints; is the Rex server started?",
            code=("rex_unreachable" if doctor.get("binary_found")
                  else "rex_binary_missing")))

    if session_count is None:
        checks.append(SetupCheck("rex sessions", "SKIP", "not probed"))
    elif session_count > 0:
        checks.append(SetupCheck(
            "rex sessions", "PASS", f"{session_count} session(s) available"))
    else:
        checks.append(SetupCheck(
            "rex sessions", "WARN", "server reachable but no sessions",
            "create a session in Rex, then re-run this check",
            code="no_sessions"))

    return checks


def format_setup_checks(checks: Sequence[SetupCheck]) -> str:
    """Human-readable PASS/WARN/FAIL/SKIP checklist with fixes."""
    lines = ["muse-rex setup --check (read-only; nothing was changed)"]
    for check in checks:
        lines.append(f"  [{check.status}] {check.name} - {check.detail}")
        if check.fix and check.status != "PASS":
            lines.append(f"         fix: {check.fix}")
    counts = {status: sum(1 for c in checks if c.status == status)
              for status in ("PASS", "WARN", "FAIL", "SKIP")}
    lines.append(
        "  summary: " + ", ".join(
            f"{count} {status.lower()}" for status, count in counts.items()
            if count))
    if counts["FAIL"]:
        lines.append("  next: fix the FAIL items above, then re-run "
                     "`muse-rex setup --check`.")
    elif counts["WARN"]:
        lines.append("  next: usable now; clear the WARN items when ready.")
    else:
        lines.append("  next: setup looks complete - try "
                     "`muse-rex sessions`.")
    return "\n".join(lines)


@dataclass
class SetupAction:
    """One planned setup fix. ``manual`` steps need a human (sign-in,
    pasting a public key); the rest are commands a future --apply can
    run after explicit consent. Nothing here executes anything."""

    code: str
    description: str
    command: str = ""
    needs_admin: bool = False
    manual: bool = False


# Stable check code -> planned fix. Commands mirror the setup guide
# exactly, so the dry-run plan and the guide can never drift apart in
# substance. Placeholders like <public key line> are deliberate: a real
# --apply must ask for that input, never invent or embed it.
_SETUP_ACTIONS: dict[str, SetupAction] = {
    "tailscale_missing": SetupAction(
        "tailscale_missing",
        "Install Tailscale, then sign in and approve this device",
        "winget install -e --id Tailscale.Tailscale --silent "
        "--accept-source-agreements --accept-package-agreements",
        needs_admin=True),
    "tailscale_signed_out": SetupAction(
        "tailscale_signed_out",
        "Open Tailscale, sign in, and approve this device",
        manual=True),
    "windows_probe_failed": SetupAction(
        "windows_probe_failed",
        "Re-run the check from an elevated PowerShell; if it still "
        "fails, follow `muse-rex setup` steps 2-4 manually",
        manual=True),
    "sshd_not_automatic": SetupAction(
        "sshd_not_automatic",
        "Make the OpenSSH server start automatically",
        "Set-Service sshd -StartupType Automatic",
        needs_admin=True),
    "sshd_missing": SetupAction(
        "sshd_missing",
        "Install and start the OpenSSH server (key-only login)",
        "Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0; "
        "Start-Service sshd; Set-Service sshd -StartupType Automatic",
        needs_admin=True),
    "firewall_missing": SetupAction(
        "firewall_missing",
        "Allow inbound SSH through Windows Firewall",
        # Enable-or-create: New-NetFirewallRule fails if a disabled
        # rule with this name already exists (clean-room CI sabotage
        # step proved the disabled-rule case is real).
        "if (Get-NetFirewallRule -Name OpenSSH-Server-In-TCP "
        "-ErrorAction SilentlyContinue) "
        "{ Enable-NetFirewallRule -Name OpenSSH-Server-In-TCP } "
        'else { New-NetFirewallRule -Name "OpenSSH-Server-In-TCP" '
        '-DisplayName "OpenSSH Server (sshd)" -Enabled True '
        "-Direction Inbound -Protocol TCP -Action Allow "
        "-LocalPort 22 }",
        needs_admin=True),
    "authorized_keys_missing": SetupAction(
        "authorized_keys_missing",
        "Add your assistant's PUBLIC key (admin accounts use "
        "administrators_authorized_keys; never share a private key)",
        'Add-Content C:\\ProgramData\\ssh\\administrators_authorized_keys '
        '"<public key line>"; '
        "icacls C:\\ProgramData\\ssh\\administrators_authorized_keys "
        '/inheritance:r /grant "Administrators:F" /grant "SYSTEM:F"; '
        "Restart-Service sshd",
        needs_admin=True, manual=True),
    "path_missing": SetupAction(
        "path_missing",
        "Reopen the terminal so PATH refreshes; if muse-rex is still "
        "not found, reinstall with pipx so PATH is handled for you",
        "pipx install muse-rex-bridge",
        manual=True),
    # Rex is not published on winget (clean-room CI verified
    # 2026-12-12: "No package found"), so this stays manual until
    # Superlogical ships a package-manager install.
    "rex_binary_missing": SetupAction(
        "rex_binary_missing",
        "Install the Rex server from "
        "https://www.superlogical.com/rex/docs/installation, then "
        "run `rex server start`",
        manual=True),
    # Server start and session creation are CLI-automatable (macOS
    # live-Rex CI proved `rex server start` + `rex new <label>` on
    # 2026-12-12), so they are executable plan actions, not manual.
    "rex_unreachable": SetupAction(
        "rex_unreachable",
        "Start the Rex server",
        "rex server start"),
    "no_sessions": SetupAction(
        "no_sessions",
        "Create a Rex session named 'muse'",
        "rex new muse"),
}


def build_setup_plan(
    checks: Sequence[SetupCheck], public_key: Optional[str] = None
) -> list[SetupAction]:
    """Plan fixes for every FAIL/WARN check, in checklist order.

    PASS and SKIP checks need no action. An unrecognised code still
    produces a manual action carrying the check's fix text, so a new
    diagnostic can never silently drop out of the plan. When a
    validated *public_key* is supplied, installing it stops being a
    manual step and becomes an executable admin action.
    """
    plan: list[SetupAction] = []
    for check in checks:
        if check.status not in ("FAIL", "WARN"):
            continue
        action = _SETUP_ACTIONS.get(check.code)
        if action is None:
            action = SetupAction(
                check.code or check.name,
                check.fix or f"resolve: {check.name} - {check.detail}",
                manual=True)
        if action.code == "authorized_keys_missing" and public_key:
            action = SetupAction(
                action.code,
                "Install your assistant's public key in "
                "administrators_authorized_keys",
                "Add-Content "
                "C:\\ProgramData\\ssh\\administrators_authorized_keys "
                f"'{public_key}'; "
                "icacls C:\\ProgramData\\ssh\\administrators_authorized_keys "
                '/inheritance:r /grant "Administrators:F" '
                '/grant "SYSTEM:F"; Restart-Service sshd',
                needs_admin=True, manual=False)
        plan.append(action)
    return plan


def format_setup_plan(
    checks: Sequence[SetupCheck], plan: Sequence[SetupAction],
    dry_run: bool = True,
) -> str:
    """Human-readable fix plan. Executes nothing."""
    lines = ["muse-rex setup --apply --dry-run "
             "(plan only; nothing was changed)" if dry_run
             else "muse-rex setup --apply"]
    lines.append(format_setup_checks(checks))
    lines.append("")
    if not plan:
        lines.append("  plan: no actions needed - setup already passes.")
        return "\n".join(lines)
    admin = sum(1 for a in plan if a.needs_admin)
    manual = sum(1 for a in plan if a.manual)
    lines.append(f"  plan: {len(plan)} action(s)"
                 + (f", {admin} needing an elevated PowerShell" if admin else "")
                 + (f", {manual} needing you personally" if manual else ""))
    for index, action in enumerate(plan, 1):
        tags = "".join([
            " [admin]" if action.needs_admin else "",
            " [manual]" if action.manual else "",
        ])
        lines.append(f"  {index}. {action.description}{tags}")
        if action.command:
            lines.append(f"       {action.command}")
    if dry_run:
        lines.append("  next: run `muse-rex setup --apply` to execute "
                     "the non-manual steps after one consent prompt "
                     "(add --public-key '<key>' to include key "
                     "installation).")
    return "\n".join(lines)


_PUBLIC_KEY_RE = re.compile(
    r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|"
    r"ecdsa-sha2-nistp521) ([A-Za-z0-9+/]+={0,3})( .*)?$")


def validate_public_key(key: str) -> str:
    """Normalise an SSH *public* key line to ``type base64``.

    The comment is dropped and the charset is strictly validated, so
    the result is safe to embed in the planned PowerShell command.
    Anything else -- including a private key -- is refused.
    """
    match = _PUBLIC_KEY_RE.match(key.strip())
    if not match:
        raise ValueError(
            "not a recognised SSH public key line "
            "(expected e.g. 'ssh-ed25519 AAAA...'); never paste a "
            "private key")
    return f"{match.group(1)} {match.group(2)}"


def is_elevated(platform_name: Optional[str] = None) -> bool:
    """True if this process can run admin actions (Windows UAC)."""
    platform_name = sys.platform if platform_name is None else platform_name
    if not platform_name.startswith("win"):
        return True  # host admin actions only exist on Windows
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def elevation_command(program_args: Sequence[str]) -> str:
    """PowerShell command relaunching this CLI elevated (one UAC click)."""
    inner = " ".join(
        _ps_quote(arg) if any(c in arg for c in " '\"") else arg
        for arg in program_args)
    return (f"Start-Process powershell -Verb RunAs -ArgumentList "
            f"'-NoProfile','-Command',{_ps_quote(inner)}")


def apply_setup_plan(
    plan: Sequence[SetupAction],
    runner: Runner,
    *,
    assume_yes: bool = False,
    input_fn: Callable[[str], str] = input,
    print_fn: Callable[[str], None] = print,
    elevated: bool = True,
    relaunch: Optional[Callable[[], None]] = None,
    powershell: str = "powershell",
    show_manual: bool = True,
) -> dict:
    """Execute the non-manual plan actions after one consent prompt.

    Manual steps are printed, never executed. If admin actions were
    approved but this terminal is not elevated, nothing runs: either
    *relaunch* restarts the CLI elevated (one UAC click) or the user
    is told to rerun elevated -- never a partial apply. Execution
    stops at the first failure.
    """
    executable = [a for a in plan if not a.manual]
    manual = [a for a in plan if a.manual]
    result: dict = {"executed": [], "skipped_manual": [a.code for a in manual],
                    "failed": None, "declined": False,
                    "relaunched": False, "needs_elevation": False}
    if manual and show_manual:
        print_fn("  manual steps (yours to do):")
        for action in manual:
            print_fn(f"    - {action.description}")
    if not executable:
        print_fn("  nothing to apply automatically.")
        return result
    if not assume_yes:
        answer = input_fn(
            f"Apply {len(executable)} action(s) listed above? [y/N] ")
        if answer.strip().lower() not in ("y", "yes"):
            print_fn("  declined; nothing was changed.")
            result["declined"] = True
            return result
    if any(a.needs_admin for a in executable) and not elevated:
        if relaunch is not None:
            print_fn("  admin actions need elevation; approve the "
                     "Windows UAC prompt to continue in an elevated "
                     "window...")
            relaunch()
            result["relaunched"] = True
        else:
            print_fn("  admin actions need an elevated PowerShell; "
                     "nothing was changed. Rerun there.")
            result["needs_elevation"] = True
        return result
    for action in executable:
        print_fn(f"  applying: {action.description}")
        outcome = runner([powershell, "-NoProfile", "-Command",
                          action.command])
        if outcome.returncode != 0:
            detail = (outcome.stderr or outcome.stdout or "").strip()
            print_fn(f"  FAILED: {action.code}"
                     + (f" - {detail.splitlines()[-1]}" if detail else ""))
            print_fn("  stopped; remaining actions were not run.")
            result["failed"] = action.code
            return result
        result["executed"].append(action.code)
    print_fn(f"  applied {len(result['executed'])} action(s).")
    return result


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="muse-rex",
        description="Bridge from Muse (or any assistant) to a Rex server "
                    "via the official rex CLI. See README.md for the "
                    "security model before pointing this at a real server.",
    )
    parser.add_argument("--version", action="version",
                        version=f"muse-rex-bridge {__version__}")
    parser.add_argument(
        "--rex-bin",
        default=os.environ.get("REX_BIN", "rex"),
        help="path/name of the rex binary (env: REX_BIN, default: rex)",
    )
    parser.add_argument(
        "--server",
        default=os.environ.get("REX_SERVER"),
        help="Rex server selector: host label, ssh://user@host, or "
             "https://rex.<tailnet>.ts.net (env: REX_SERVER). "
             "Plain http:// is refused.",
    )
    parser.add_argument(
        "--mock",
        action="store_true",
        default=_env_flag("MUSE_REX_MOCK"),
        help="demo mode: canned data, no rex binary needed "
             "(env: MUSE_REX_MOCK=1)",
    )
    parser.add_argument(
        "--backend", choices=["rex", "tmux"], default=os.environ.get("MUSE_REX_BACKEND", "rex"),
        help="multiplexer backend (env: MUSE_REX_BACKEND, default: rex)")
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit machine-readable JSON where supported",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("doctor", help="check rex binary + server reachability/version")
    sub.add_parser("sessions", help="list Rex sessions")

    p_capture = sub.add_parser("capture", help="print a session or terminal block's screen")
    p_capture.add_argument("block", help="session label/id (from `sessions`) or block id/label")
    p_capture.add_argument(
        "--tail", type=int, default=None, metavar="N",
        help=f"print only the last N lines of the screen "
             f"(1-{MAX_CAPTURE_TAIL_LINES}); a screen is not "
             f"scrollback, so scrolled-off lines are not recovered")

    p_watch = sub.add_parser(
        "watch",
        help="poll a pane until done/waiting/error/timeout "
             "(read-only; exit 0/2/3/4)")
    p_watch.add_argument("target",
                         help="session label/id (from `sessions`) or block id/label")
    p_watch.add_argument("--interval", type=float, default=5.0,
                         help="seconds between captures (default: 5)")
    p_watch.add_argument("--timeout", type=float, default=3600.0,
                         help="give up after this many seconds "
                              "(default: 3600; 0 disables)")
    p_watch.add_argument("--idle-polls", type=int, default=3,
                         help="unchanged polls before reporting done "
                              "(default: 3)")

    p_send = sub.add_parser(
        "send", help="type text into a session (requires --yes approval)")
    p_send.add_argument("session", help="session id or label")
    p_send.add_argument("text", nargs="*", help="text to type")
    p_send.add_argument("--from-file", metavar="PATH", default=None,
                        help="read exact text from a UTF-8 file instead "
                             "of the command line ('-' for stdin); "
                             "avoids shell quoting mangling double "
                             "quotes and $ variables")
    p_send.add_argument("--window", type=int, default=None,
                        help="window (tab) number within the session")
    p_send.add_argument("--yes", action="store_true",
                        help="explicit approval to send this input")
    p_send.add_argument("--multiline", action="store_true",
                        help="allow multiline text (each line executes)")
    p_send.add_argument("--no-audit", action="store_true",
                        help="send without writing the hash-only audit "
                             "log entry (default: fail-closed auditing "
                             "to ~/.muse-rex/audit.jsonl, env: "
                             "MUSE_REX_AUDIT_LOG)")

    p_audit = sub.add_parser(
        "audit", help="show the approval audit log (hash-only send record)")
    p_audit.add_argument("--limit", type=int, default=20,
                         help="most recent N entries (default: 20)")
    # Also accept --json after the subcommand, not only globally before
    # it; SUPPRESS keeps the global value when not repeated here.
    p_audit.add_argument("--json", action="store_true",
                         default=argparse.SUPPRESS,
                         help="emit machine-readable JSON")

    p_api = sub.add_parser("api", help="call a Rex server API method")
    p_api.add_argument("method", help="e.g. server.version, session.view")
    p_api.add_argument("json_args", nargs="?", default=None,
                       help="optional JSON arguments, validated locally")
    p_api.add_argument("--session", default=None,
                       help="target session id or label")
    p_api.add_argument("--yes", action="store_true",
                       help="explicit approval for mutating/unknown methods")

    p_setup = sub.add_parser(
        "setup", help="print Windows PC onboarding (Tailscale + OpenSSH + Rex)")
    p_setup.add_argument("--host", default="<your-pc>",
                         help="PC tailnet name/IP to put in the guide")
    p_setup.add_argument("--user", default="<you>",
                         help="Windows username to put in the guide")
    p_setup.add_argument("--check", action="store_true",
                         help="diagnose this PC's setup (read-only) "
                              "instead of printing the guide")
    p_setup.add_argument("--apply", action="store_true",
                         help="execute the setup fix plan after one "
                              "consent prompt (manual steps are only "
                              "printed, never executed)")
    p_setup.add_argument("--dry-run", action="store_true",
                         help="with --apply: print the exact fix plan "
                              "without changing anything")
    p_setup.add_argument("--yes", action="store_true",
                         help="with --apply: skip the consent prompt "
                              "(interlock, not proof of approval)")
    p_setup.add_argument("--public-key", default=None,
                         help="assistant SSH public key line to install "
                              "in authorized_keys during --apply")

    return parser


def _print_doctor(report: dict, as_json: bool) -> None:
    if as_json:
        print(json.dumps(report, indent=2))
        return
    mode = " (mock mode)" if report["mock"] else ""
    print(f"muse-rex-bridge doctor{mode}")
    print(f"  rex binary : {report['rex_bin']} "
          f"({'found' if report['binary_found'] else 'NOT FOUND'})")
    print(f"  server     : {report['server']}")
    if report["version"] is not None:
        print(f"  version    : {report['version']}")
    if report["ok"]:
        print("  status     : OK — Rex server reachable")
    else:
        print(f"  status     : NOT READY — {report['error']}")
        for hint in report["hints"]:
            print(f"  hint       : {hint}")
    if report.get("warning"):
        print(f"  warning    : {report['warning']}")


def _print_sessions(sessions: list[dict], as_json: bool, mock: bool) -> None:
    if as_json:
        print(json.dumps({"sessions": sessions}, indent=2))
        return
    if mock:
        print("(mock data — no Rex server contacted)")
    if not sessions:
        print("No Rex sessions.")
        return
    print(f"{len(sessions)} Rex session(s):")
    for s in sessions:
        label = sanitize_terminal(s.get("label") or "(unlabelled)")
        print(f"  {label:<24} {s.get('session_id', '?')}")


def _print_audit(entries: list[dict], corrupt: int, path: Path,
                 as_json: bool, mock: bool) -> None:
    if as_json:
        print(json.dumps(
            {"path": str(path), "mock": mock, "entries": entries,
             "corrupt_lines": corrupt}, indent=2))
        return
    if mock:
        print("(mock mode -- the real audit log is not read or written)")
        return
    # Every printed field is sanitized, not just target: the log is
    # editable by anyone with file access, and this repo treats
    # terminal output as untrusted (ANSI/OSC injection).
    shown_path = sanitize_terminal(str(path))
    if not entries:
        print(f"No audit entries yet (log: {shown_path}).")
    else:
        print(f"{'time (UTC)':<22} {'target':<20} {'backend':<8} "
              f"{'outcome':<14} {'len':>6}  sha256")
        for entry in entries:
            print(f"{sanitize_terminal(str(entry['ts'])):<22} "
                  f"{sanitize_terminal(str(entry['target'])):<20} "
                  f"{sanitize_terminal(str(entry['backend'])):<8} "
                  f"{sanitize_terminal(str(entry['outcome'])):<14} "
                  f"{entry['text_len']:>6}  "
                  f"{sanitize_terminal(str(entry['text_sha256'])[:12])}...")
    if corrupt:
        print(f"({corrupt} corrupt line(s) skipped in {shown_path})",
              file=sys.stderr)


def _harden_stdio() -> None:
    """Pane text is unicode; Windows cp1252 stdout crashes on it.

    UTF-8 (not errors="replace" alone) so captured text is preserved
    exactly instead of silently mangled. Guarded for replaced or
    closed streams under tests/embedding.
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass


def main(argv: Optional[Sequence[str]] = None) -> int:
    _harden_stdio()
    args = build_parser().parse_args(argv)
    runner: Runner = MockRunner() if args.mock else subprocess_runner
    if args.mock:
        print("(mock mode — no Rex server contacted; nothing is really sent)",
              file=sys.stderr)
    try:
        # Auditing is on for real CLI sends, fail-closed; mock mode and
        # --no-audit are the only ways a send writes no entry. Resolve
        # the path lazily, only for send: where home resolution fails,
        # unrelated commands (doctor/sessions/capture/setup/...) must
        # not break over a log they never touch.
        audit_log = (default_audit_log_path()
                     if args.command == "send" and not args.mock
                     and not getattr(args, "no_audit", False) else None)
        client = (TmuxClient(runner=runner, mock=args.mock,
                             audit_log=audit_log)
                  if args.backend == "tmux" else RexClient(
                      rex_bin=args.rex_bin, server=args.server,
                      runner=runner, mock=args.mock, audit_log=audit_log))
        if args.command == "setup":
            if args.check and args.apply:
                print("error: --check and --apply are mutually exclusive",
                      file=sys.stderr)
                return 2
            if args.dry_run and not args.apply:
                print("error: --dry-run only makes sense with --apply",
                      file=sys.stderr)
                return 2
            if args.json and args.apply and not args.dry_run \
                    and not args.yes:
                print("error: --json with --apply needs --yes "
                      "(no consent prompt in JSON mode)",
                      file=sys.stderr)
                return 2
            public_key = None
            if args.public_key:
                try:
                    public_key = validate_public_key(args.public_key)
                except ValueError as exc:
                    print(f"error: --public-key: {exc}", file=sys.stderr)
                    return 2
            if not args.check and not args.apply:
                print(windows_setup_guide(args.host, args.user))
                return 0
            def gather_checks() -> list[SetupCheck]:
                doctor = client.doctor()
                try:
                    count: Optional[int] = len(client.sessions())
                except RexError:
                    count = None
                return run_setup_checks(
                    runner, doctor=doctor, session_count=count,
                    mock=args.mock)

            checks = gather_checks()
            if args.apply:
                plan = build_setup_plan(checks, public_key=public_key)
                if args.dry_run:
                    if args.json:
                        print(json.dumps(
                            {"dry_run": True,
                             "checks": [asdict(c) for c in checks],
                             "actions": [asdict(a) for a in plan]},
                            indent=2))
                    else:
                        print(format_setup_plan(checks, plan))
                    return 1 if any(c.status == "FAIL"
                                    for c in checks) else 0
                if not args.json:
                    print(format_setup_plan(checks, plan, dry_run=False))
                # Two passes max: starting the Rex server can reveal
                # a no-sessions state that was unknowable at first
                # plan time (session count was SKIP). The second
                # pass re-plans from fresh checks and prompts again
                # unless --yes, so consent always covers the exact
                # actions shown.

                def relaunch() -> None:
                    argv0 = sys.argv[0]
                    program = ([sys.executable, os.path.abspath(argv0)]
                               if argv0.endswith(".py") else [argv0])
                    program += sys.argv[1:]
                    if "--yes" not in program:
                        program.append("--yes")
                    runner([shutil.which("powershell") or "powershell",
                            "-NoProfile", "-Command",
                            elevation_command(program)])

                action_runner: Runner = (
                    runner if args.mock else
                    lambda argv: subprocess_runner(argv, timeout=900))
                results = []
                for pass_number in (1, 2):
                    if pass_number == 2:
                        plan = build_setup_plan(
                            checks, public_key=public_key)
                        if not any(not a.manual for a in plan):
                            break
                        if not args.json:
                            print(format_setup_plan(
                                checks, plan, dry_run=False))

                    result = apply_setup_plan(
                        plan, action_runner, assume_yes=args.yes,
                        print_fn=(lambda _msg: None) if args.json else print,
                        elevated=True if args.mock else is_elevated(),
                        relaunch=None if args.mock else relaunch,
                        powershell=shutil.which("powershell") or "powershell",
                        show_manual=(pass_number == 1))
                    results.append(result)
                    if result["executed"]:
                        checks = gather_checks()
                    if (result["failed"] or result["declined"]
                            or result["relaunched"]
                            or result["needs_elevation"]
                            or not result["executed"]):
                        break
                result = results[-1]
                if args.json:
                    print(json.dumps(
                        {"dry_run": False, "result": result,
                         "results": results,
                         "checks": [asdict(c) for c in checks],
                         "actions": [asdict(a) for a in plan]}, indent=2))
                elif any(r["executed"] for r in results):
                    print(format_setup_checks(checks))
                if result["failed"] or result["needs_elevation"]:
                    return 1
                return 1 if any(c.status == "FAIL"
                                for c in checks) else 0
            if args.json:
                print(json.dumps(
                    {"checks": [asdict(c) for c in checks]}, indent=2))
            else:
                print(format_setup_checks(checks))
            return 1 if any(c.status == "FAIL" for c in checks) else 0
        if args.command == "audit":
            if args.limit < 1:
                print("error: --limit must be >= 1", file=sys.stderr)
                return 2
            # Mock audit never reads the real log, so it must not
            # resolve (or fail on) the real path either; the literal
            # below is display-only in mock output.
            path = (Path("~/.muse-rex/audit.jsonl") if args.mock
                    else default_audit_log_path())
            entries, corrupt = (([], 0) if args.mock else
                                read_audit_log(path, limit=args.limit))
            _print_audit(entries, corrupt, path, args.json, args.mock)
            return 0
        if args.command == "doctor":
            report = client.doctor()
            _print_doctor(report, args.json)
            return 0 if report["ok"] else 1
        if args.command == "sessions":
            _print_sessions(client.sessions(), args.json, args.mock)
            return 0
        if args.command == "capture":
            screen = client.capture(args.block, tail=args.tail)
            if args.json:
                print(json.dumps(
                    {"block": args.block, "tail": args.tail,
                     "screen": screen}, indent=2))
            else:
                screen = sanitize_terminal(screen)
                sys.stdout.write(screen if screen.endswith("\n") else screen + "\n")
            return 0
        if args.command == "watch":
            if not args.json:
                print(f"watching {args.target!r} every "
                      f"{args.interval:g}s (Ctrl-C to stop)...",
                      file=sys.stderr)
            try:
                result = watch_pane(
                    lambda: client.capture(args.target), args.target,
                    interval=args.interval, timeout=args.timeout,
                    idle_polls=args.idle_polls)
            except KeyboardInterrupt:
                print("watch interrupted", file=sys.stderr)
                return 130
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                print(f"state={result['state']} target={args.target} "
                      f"polls={result['polls']} "
                      f"elapsed={result['elapsed_seconds']:g}s")
                if result["last_line"]:
                    print(f"  last line: {result['last_line']}")
            return WATCH_EXIT_CODES[result["state"]]
        if args.command == "send":
            if bool(args.text) == bool(args.from_file):
                print("error: send needs exactly one of text or "
                      "--from-file", file=sys.stderr)
                return 2
            if args.from_file:
                try:
                    # utf-8-sig strips a BOM (PowerShell 5.1 writes
                    # one with -Encoding utf8) and is identical
                    # otherwise; stdin is decoded explicitly so a
                    # cp1252 locale cannot mangle non-ASCII.
                    raw = (sys.stdin.buffer.read().decode("utf-8-sig")
                           if args.from_file == "-"
                           else Path(args.from_file).read_text(
                               encoding="utf-8-sig"))
                except (OSError, UnicodeDecodeError) as exc:
                    print(f"error: --from-file: {exc}", file=sys.stderr)
                    return 2
                # One trailing newline is the file terminator, not
                # part of the command; interior newlines still need
                # --multiline via the normal send validation.
                text = raw[:-1] if raw.endswith("\n") else raw
                if text.endswith("\r"):
                    text = text[:-1]
            else:
                text = " ".join(args.text)
            client.send(args.session, text, window=args.window, approved=args.yes, multiline=args.multiline)
            print(f"sent to session {args.session!r}"
                  + (" (mock)" if args.mock else ""))
            return 0
        if args.command == "api":
            result = client.api(args.method, args.json_args, session=args.session, approved=args.yes)
            if result is None:
                print("(no output)")
            elif isinstance(result, (dict, list)):
                print(json.dumps(result, indent=2))
            else:
                print(result)
            return 0
    except ApprovalRequired as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except DeliveryError as exc:
        # Partial/uncertain delivery exits EXIT_PARTIAL_DELIVERY (5) so
        # scripts do not blind-retry; not-delivered keeps the backend
        # code. DeliveryError.exit_code already encodes that split.
        print(f"error: {exc}", file=sys.stderr)
        return exc.exit_code if exc.exit_code else EXIT_PARTIAL_DELIVERY
    except RexError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return exc.exit_code if exc.exit_code else 1
    return 2  # pragma: no cover - argparse enforces a subcommand


if __name__ == "__main__":
    raise SystemExit(main())
