#!/usr/bin/env python3
"""KeePassXC browser-protocol client for the Omarchy bar widget.

Talks the same socket protocol as `keepassxc-browser`, which means the master
password never passes through this code: KeePassXC keeps the database, decides
whether a request is allowed, and can revoke this client at any time from
Settings > Browser Integration. Everything here needs is a running, unlocked
KeePassXC with browser integration enabled.

Secrets are deliberately short-lived. `search` returns titles, usernames and
UUIDs but never a password; `copy` re-fetches the entry, hands the value to
`wl-copy --sensitive` (so Omarchy's clipboard history skips it), and schedules
a clear. Nothing is cached on disk except the association keypair identity,
which is a public key plus the name KeePassXC knows this client by.

Every command prints one JSON object on stdout and exits 0 on success, 1 on a
handled failure, 2 on an unexpected one.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import keepassxc_nacl as nacl

VERSION = 1
CLIENT_NAME = "Omarchy"
SOCKET_NAME = "org.keepassxc.KeePassXC.BrowserServer"
ENTRY_PATH_SCHEME = "keepassxc://by-path/"

STATUS_TIMEOUT = 4.0
ACTION_TIMEOUT = 60.0
ASSOCIATE_TIMEOUT = 180.0
# How long `watch` blocks waiting for KeePassXC to push a state change before
# asking on its own, and how long it waits before reconnecting after a drop.
WATCH_POLL_SECONDS = 3.0
WATCH_RETRY_SECONDS = 5.0

DEFAULT_CLIPBOARD_CLEAR_SECONDS = 25
MAX_RECENT = 8
# A URL that matches half the vault would otherwise hand the panel a list it
# has to hold, lay out, and scroll. Nobody picks a login out of row 51.
MAX_ENTRIES = 50
MAX_READ_BYTES = 4 * 1024 * 1024

# KeePassXC's BrowserAction error codes. Only the ones this client can actually
# provoke are named; anything else falls through to the message KeePassXC sent.
# 8 and 15 were confirmed against KeePassXC 2.7.12 rather than taken from the
# header, because an off-by-one here turns "no matching entry" into a scary
# "association failed" in the panel.
ERROR_DATABASE_NOT_OPENED = 1
ERROR_ACTION_DENIED = 6
ERROR_ASSOCIATION_FAILED = 8
ERROR_KEY_CHANGE_FAILED = 9
ERROR_ENCRYPTION_KEY_UNRECOGNIZED = 10
ERROR_NO_URL_PROVIDED = 14
ERROR_NO_LOGINS_FOUND = 15
ERROR_ACCESS_TO_ALL_ENTRIES_DENIED = 19


class BridgeError(RuntimeError):
    """A failure worth reporting to the widget verbatim."""

    def __init__(self, message: str, state: str = "error", code: int = 0) -> None:
        super().__init__(message)
        self.state = state
        self.code = code


@dataclass(frozen=True)
class Association:
    """The identity KeePassXC stores for this client, per database."""

    name: str
    id_key: str  # base64 public key, as sent in `associate`

    def as_key(self) -> dict[str, str]:
        return {"id": self.name, "key": self.id_key}


# --- storage ---------------------------------------------------------------


def state_dir() -> Path:
    root = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(root) / "omarchy" / "keepassxc"


def state_path() -> Path:
    return state_dir() / "associations.json"


def recent_path() -> Path:
    return state_dir() / "recent.json"


def load_recent(path: Path) -> list[str]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    terms = raw.get("terms") if isinstance(raw, dict) else None
    if not isinstance(terms, list):
        return []
    return [term for term in terms if isinstance(term, str) and term][:MAX_RECENT]


def save_recent(path: Path, terms: list[str]) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump({"version": VERSION, "terms": terms[:MAX_RECENT]}, handle, separators=(",", ":"))
        handle.write("\n")
    os.replace(temporary, path)


def remember_term(term: str) -> None:
    """Keep the sites a user actually looks up, so the panel can offer them.

    Only the search term is stored — a host name the user typed. No entry
    title, username, or database content ever reaches this file.
    """
    path = recent_path()
    terms = [value for value in load_recent(path) if value != term]
    save_recent(path, [term] + terms)


def forget_terms(term: str, forget_all: bool) -> list[str]:
    path = recent_path()
    remaining = [] if forget_all else [value for value in load_recent(path) if value != term]
    save_recent(path, remaining)
    return remaining


def load_associations(path: Path) -> dict[str, Association]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    entries = raw.get("associations") if isinstance(raw, dict) else None
    if not isinstance(entries, dict):
        return {}

    result: dict[str, Association] = {}
    for database_hash, value in entries.items():
        if not isinstance(value, dict):
            continue
        name, id_key = value.get("id"), value.get("idKey")
        if isinstance(name, str) and isinstance(id_key, str) and name and id_key:
            result[str(database_hash)] = Association(name, id_key)
    return result


def save_associations(path: Path, associations: dict[str, Association]) -> None:
    payload = {
        "version": VERSION,
        "associations": {
            database_hash: {"id": value.name, "idKey": value.id_key}
            for database_hash, value in associations.items()
        },
    }
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Write-then-rename so a crash can never leave a half-written file that
    # would silently drop an association and re-prompt the user.
    temporary = path.with_suffix(".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, separators=(",", ":"))
        handle.write("\n")
    os.replace(temporary, path)


# --- transport -------------------------------------------------------------


def socket_candidates() -> list[Path]:
    directories = []
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if runtime:
        directories += [Path(runtime) / "app" / "org.keepassxc.KeePassXC", Path(runtime)]
    directories.append(Path(os.environ.get("TMPDIR", "/tmp")))
    return [directory / SOCKET_NAME for directory in directories]


def find_socket() -> Path | None:
    for candidate in socket_candidates():
        if candidate.exists():
            return candidate
    return None


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(value: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as error:
        raise BridgeError(f"KeePassXC sent malformed base64: {error}") from error


class Connection:
    """One request/response session with KeePassXC's browser socket."""

    def __init__(self, timeout: float = STATUS_TIMEOUT) -> None:
        path = find_socket()
        if path is None:
            raise BridgeError(
                "KeePassXC is not running, or browser integration is disabled",
                state="stopped",
            )

        self._buffer = b""
        self._secret, self._public = nacl.generate_keypair()
        self._client_id = b64(os.urandom(nacl.NONCE_SIZE))
        self._server_public = b""
        self._version = ""

        self._socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._socket.settimeout(timeout)
        try:
            self._socket.connect(str(path))
        except OSError as error:
            self._socket.close()
            # A socket file left behind by a crashed KeePassXC looks identical
            # to a live one until the connect fails, so report it as stopped
            # rather than as a broken bridge.
            raise BridgeError(
                "KeePassXC is not running, or browser integration is disabled",
                state="stopped",
            ) from error

        self._exchange_keys()

    # -- lifecycle

    def __enter__(self) -> "Connection":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        try:
            self._socket.close()
        except OSError:
            pass

    @property
    def app_version(self) -> str:
        return self._version

    def set_timeout(self, timeout: float) -> None:
        self._socket.settimeout(timeout)

    # -- framing

    def _send(self, message: dict[str, Any]) -> None:
        try:
            self._socket.sendall(json.dumps(message, separators=(",", ":")).encode("utf-8"))
        except OSError as error:
            raise BridgeError(f"Could not talk to KeePassXC: {error}") from error

    def _receive(self, expected_action: str) -> dict[str, Any]:
        """Read the next reply for `expected_action`.

        KeePassXC also pushes unsolicited `database-locked` / `database-unlocked`
        notifications down the same socket, so anything that is not the reply we
        asked for is skipped rather than mistaken for one.
        """
        decoder = json.JSONDecoder()
        deadline = time.monotonic() + (self._socket.gettimeout() or STATUS_TIMEOUT)
        while True:
            text = self._buffer.decode("utf-8", errors="ignore").lstrip()
            if text:
                try:
                    value, offset = decoder.raw_decode(text)
                except ValueError:
                    value = None
                if value is not None:
                    self._buffer = text[offset:].encode("utf-8")
                    if isinstance(value, dict) and value.get("action") == expected_action:
                        return value
                    continue

            if time.monotonic() > deadline:
                raise BridgeError("KeePassXC did not answer in time", state="timeout")
            try:
                chunk = self._socket.recv(65536)
            except socket.timeout as error:
                raise BridgeError("KeePassXC did not answer in time", state="timeout") from error
            except OSError as error:
                raise BridgeError(f"Could not talk to KeePassXC: {error}") from error
            if not chunk:
                raise BridgeError("KeePassXC closed the connection", state="stopped")
            if len(self._buffer) + len(chunk) > MAX_READ_BYTES:
                raise BridgeError("KeePassXC sent an implausibly large reply")
            self._buffer += chunk

    # -- protocol

    def _exchange_keys(self) -> None:
        action = "change-public-keys"
        self._send({
            "action": action,
            "publicKey": b64(self._public),
            "nonce": b64(os.urandom(nacl.NONCE_SIZE)),
            "clientID": self._client_id,
        })
        reply = self._receive(action)
        raise_for_error(reply)

        server_public = reply.get("publicKey")
        if not isinstance(server_public, str) or not server_public:
            raise BridgeError("KeePassXC refused the key exchange")
        self._server_public = unb64(server_public)
        if len(self._server_public) != nacl.KEY_SIZE:
            raise BridgeError("KeePassXC sent an unusable public key")
        self._version = str(reply.get("version", ""))

    def request(self, action: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """Send one encrypted request and return the decrypted reply body."""
        inner = {"action": action, **(payload or {})}
        nonce = os.urandom(nacl.NONCE_SIZE)
        sealed = nacl.box(
            json.dumps(inner, separators=(",", ":")).encode("utf-8"),
            nonce,
            self._server_public,
            self._secret,
        )
        self._send({
            "action": action,
            "message": b64(sealed),
            "nonce": b64(nonce),
            "clientID": self._client_id,
        })

        reply = self._receive(action)
        raise_for_error(reply)

        message, reply_nonce = reply.get("message"), reply.get("nonce")
        if not isinstance(message, str) or not isinstance(reply_nonce, str):
            raise BridgeError(f"KeePassXC sent an unreadable reply to {action}")
        try:
            plain = nacl.box_open(unb64(message), unb64(reply_nonce), self._server_public, self._secret)
        except ValueError as error:
            raise BridgeError(f"Could not decrypt the reply to {action}: {error}") from error

        try:
            body = json.loads(plain.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as error:
            raise BridgeError(f"KeePassXC sent malformed JSON for {action}") from error
        if not isinstance(body, dict):
            raise BridgeError(f"KeePassXC sent an unexpected reply to {action}")
        raise_for_error(body)
        return body

    @property
    def public_key_b64(self) -> str:
        return b64(self._public)

    def wait_for_push(self, timeout: float) -> bool:
        """Block until KeePassXC pushes something, or `timeout` elapses.

        KeePassXC announces `database-locked` / `database-unlocked` on the same
        socket, which is what makes the bar icon flip the moment the vault
        does. The return value only says whether something arrived — the
        caller re-reads the state either way, so a missed or unknown
        notification costs latency, never correctness.
        """
        self._socket.settimeout(timeout)
        try:
            chunk = self._socket.recv(65536)
        except socket.timeout:
            return False
        except OSError as error:
            raise BridgeError(f"Could not talk to KeePassXC: {error}") from error
        if not chunk:
            raise BridgeError("KeePassXC closed the connection", state="stopped")
        self._buffer += chunk[:MAX_READ_BYTES]
        return True


def raise_for_error(message: dict[str, Any]) -> None:
    if "errorCode" not in message and message.get("success") not in ("false", False):
        return
    try:
        code = int(message.get("errorCode", 0))
    except (TypeError, ValueError):
        code = 0

    text = str(message.get("error", "")).strip()
    if code == ERROR_DATABASE_NOT_OPENED:
        raise BridgeError("The database is locked", state="locked", code=code)
    if code in (ERROR_ASSOCIATION_FAILED, ERROR_ENCRYPTION_KEY_UNRECOGNIZED):
        raise BridgeError("KeePassXC does not know this client yet", state="unassociated", code=code)
    if code in (ERROR_ACTION_DENIED, ERROR_ACCESS_TO_ALL_ENTRIES_DENIED):
        raise BridgeError("KeePassXC denied the request", state="denied", code=code)
    if code == ERROR_NO_URL_PROVIDED:
        raise BridgeError("No search term given", state="error", code=code)
    if code == ERROR_NO_LOGINS_FOUND:
        raise BridgeError("No matching entries", state="empty", code=code)
    if not text and code == 0 and "errorCode" not in message:
        raise BridgeError("KeePassXC reported a failure")
    raise BridgeError(text or f"KeePassXC error {code}", code=code)


# --- session ---------------------------------------------------------------


class Session:
    """A connection plus the association that authorizes requests on it."""

    def __init__(self, timeout: float = STATUS_TIMEOUT) -> None:
        self.connection = Connection(timeout)
        self.path = state_path()
        self.associations = load_associations(self.path)
        self._database_hash: str | None = None
        self._verified = False

    def __enter__(self) -> "Session":
        return self

    def __exit__(self, *_: object) -> None:
        self.connection.close()

    def database_hash(self) -> str:
        if self._database_hash is None:
            body = self.connection.request("get-databasehash")
            self._database_hash = str(body.get("hash", ""))
        return self._database_hash

    def association(self) -> Association | None:
        return self.associations.get(self.database_hash())

    def require_association(self) -> Association:
        association = self.association()
        if association is None:
            raise BridgeError(
                "Not connected to this database yet — run Connect first",
                state="unassociated",
            )
        return association

    def verify(self) -> bool:
        """Ask KeePassXC whether it still accepts our stored association."""
        association = self.association()
        if association is None:
            return False
        try:
            self.connection.request("test-associate", association.as_key())
            self._verified = True
            return True
        except BridgeError as error:
            if error.state in ("unassociated", "denied"):
                return False
            raise

    def ensure_associated(self) -> Association:
        """Prove the association on *this* connection before asking for entries.

        KeePassXC tracks association per open socket, not per stored key: a
        connection that has not sent `test-associate` gets error 8 from
        `get-logins` even though the key in the database is perfectly good.
        Verified against 2.7.12 — without this, every search fails as
        "association failed" and the panel blames a connection that is fine.
        """
        association = self.require_association()
        if not self._verified:
            self.connection.request("test-associate", association.as_key())
            self._verified = True
        return association

    def associate(self) -> Association:
        """Ask KeePassXC to store a new identity for this client.

        KeePassXC opens its own dialog here; the name the user confirms is what
        comes back and what Settings > Browser Integration lists afterwards.
        """
        self.connection.set_timeout(ASSOCIATE_TIMEOUT)
        _, id_public = nacl.generate_keypair()
        body = self.connection.request(
            "associate",
            {"key": self.connection.public_key_b64, "idKey": b64(id_public)},
        )
        name = str(body.get("id", "")).strip() or CLIENT_NAME
        association = Association(name, b64(id_public))
        self.associations[self.database_hash()] = association
        save_associations(self.path, self.associations)
        self._verified = True
        return association

    def snapshot(self) -> dict[str, Any]:
        """Current vault state, re-read rather than remembered.

        The database hash changes across a lock/unlock cycle and across a
        switch to another database, so nothing here may come from the cache
        `database_hash()` keeps for a single command.
        """
        self.connection.set_timeout(STATUS_TIMEOUT)
        try:
            body = self.connection.request("get-databasehash")
        except BridgeError as error:
            if error.state != "locked":
                raise
            self._database_hash = None
            self._verified = False
            return {"ok": True, "state": "locked", "appVersion": self.connection.app_version,
                    "associated": None, "recent": load_recent(recent_path())}

        database_hash = str(body.get("hash", ""))
        if database_hash != self._database_hash:
            self._database_hash = database_hash
            self._verified = False
        association = self.associations.get(database_hash)
        associated = (self._verified or self.verify()) if association else False
        return {
            "ok": True,
            "state": "unlocked",
            "appVersion": self.connection.app_version,
            "associated": associated,
            "associationName": association.name if association and associated else "",
            "databaseHash": database_hash,
            "recent": load_recent(recent_path()),
        }

    def logins(self, url: str) -> list[dict[str, Any]]:
        association = self.ensure_associated()
        self.connection.set_timeout(ACTION_TIMEOUT)
        try:
            body = self.connection.request(
                "get-logins",
                {
                    "id": association.name,
                    "url": url,
                    "submitUrl": url,
                    "keys": [association.as_key()],
                },
            )
        except BridgeError as error:
            if error.state == "empty":
                return []
            raise
        entries = body.get("entries")
        return [entry for entry in entries if isinstance(entry, dict)] if isinstance(entries, list) else []

    def find(self, term: str) -> list[dict[str, Any]]:
        """Every way KeePassXC lets a client name an entry, merged.

        A term without a scheme is looked up twice: as a site, and as an entry
        path. The second is the only handle on entries that carry no URL —
        KeePassXC matches `keepassxc://by-path/` against `Group/Title`
        exactly, and matches nothing at all against a title on its own.
        """
        found: dict[str, dict[str, Any]] = {}
        for url in lookup_urls(term):
            for entry in self.logins(url):
                found.setdefault(str(entry.get("uuid", "")), entry)
        return list(found.values())

    def totp(self, uuid: str) -> str:
        self.connection.set_timeout(ACTION_TIMEOUT)
        body = self.connection.request("get-totp", {"uuid": uuid})
        return str(body.get("totp", ""))


# --- helpers ---------------------------------------------------------------


def normalize_url(term: str) -> str:
    """Turn what a user types in the bar into something KeePassXC can match.

    KeePassXC matches entries by URL, so a bare `github.com` has to become a
    URL before it can find anything. Anything that already carries a scheme is
    left alone, including custom ones such as `ssh://`.
    """
    value = term.strip()
    if not value:
        raise BridgeError("No search term given")
    if "://" in value:
        return value
    return "https://" + value.lstrip("/")


def lookup_urls(term: str) -> list[str]:
    """The URLs one typed term should be tried as."""
    value = term.strip()
    if not value:
        raise BridgeError("No search term given")
    if "://" in value:
        return [value]
    return ["https://" + value.lstrip("/"), ENTRY_PATH_SCHEME + value.strip("/")]


def entry_summary(entry: dict[str, Any]) -> dict[str, Any]:
    """Strip an entry down to what the widget may see: never the password."""
    return {
        "uuid": str(entry.get("uuid", "")),
        "title": str(entry.get("name", "")),
        "login": str(entry.get("login", "")),
        "group": str(entry.get("group", "")),
        "expired": str(entry.get("expired", "")).lower() == "true",
        "hasTotp": bool(str(entry.get("totp", ""))),
        "hasPassword": bool(str(entry.get("password", ""))),
    }


def pick_entry(entries: list[dict[str, Any]], uuid: str) -> dict[str, Any]:
    for entry in entries:
        if str(entry.get("uuid", "")) == uuid:
            return entry
    raise BridgeError("That entry is no longer in the database", state="empty")


def supports_sensitive_clipboard() -> bool:
    """Whether the installed wl-clipboard can mark a copy as sensitive."""
    try:
        result = subprocess.run(["wl-copy", "--help"], capture_output=True, check=False, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return False
    return b"--sensitive" in result.stdout + result.stderr


def copy_to_clipboard(secret: str, clear_after: int) -> bool:
    """Put `secret` on the clipboard, marked sensitive. Returns that mark.

    `wl-copy --sensitive` advertises `x-kde-passwordManagerHint`, which is what
    Omarchy's clipboard-history watcher checks before recording a copy. Without
    it every copied password would be written to
    `~/.local/state/omarchy/clipboard-history.json` in plain text. Support is
    probed rather than assumed: wl-clipboard older than 2.2 has no such flag,
    and copying is still the useful thing to do there — the caller reports the
    weaker guarantee instead of failing.

    Output is discarded rather than captured because `wl-copy` forks a daemon
    that owns the selection until it changes; that daemon inherits the pipes,
    so capturing its output would block this process for as long as the copy
    lives.
    """
    if shutil.which("wl-copy") is None:
        raise BridgeError("wl-copy is not installed (package wl-clipboard)")

    sensitive = supports_sensitive_clipboard()
    command = ["wl-copy", "--trim-newline"] + (["--sensitive"] if sensitive else [])
    result = subprocess.run(
        command,
        input=secret.encode("utf-8"),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
        timeout=10,
    )
    if result.returncode != 0:
        raise BridgeError("wl-copy could not take the value")

    if clear_after > 0:
        schedule_clipboard_clear(secret, clear_after)
    return sensitive


def schedule_clipboard_clear(secret: str, delay: int) -> None:
    """Clear the clipboard after `delay` seconds, unless it moved on.

    Forking keeps the secret in memory instead of handing it to another
    process's argv, where `/proc` would expose it for the whole countdown.
    """
    try:
        if os.fork() != 0:
            return
    except OSError:
        return

    try:
        os.setsid()
        with open(os.devnull, "rb+", buffering=0) as null:
            for stream in (sys.stdin, sys.stdout, sys.stderr):
                try:
                    os.dup2(null.fileno(), stream.fileno())
                except (OSError, ValueError):
                    pass
        time.sleep(delay)
        current = subprocess.run(
            ["wl-paste", "--no-newline"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False
        )
        # Only clear what we put there. Anything the user copied since is
        # theirs, and wiping it would be a worse surprise than a stale secret.
        if current.returncode == 0 and current.stdout.decode("utf-8", "replace") == secret:
            subprocess.run(
                ["wl-copy", "--clear"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False
            )
    except BaseException:  # noqa: BLE001 - a forked child must never unwind into the parent's code
        pass
    finally:
        os._exit(0)


def resolve_database(explicit: str, plugin_dir: Path) -> str:
    """Database path from the widget setting, else the legacy `config` file."""
    value = explicit.strip()
    if not value:
        config = plugin_dir / "config"
        if config.exists():
            for line in config.read_text(encoding="utf-8").splitlines():
                key, separator, raw = line.partition("=")
                if separator and key.strip() == "database_path":
                    value = raw.strip()
    if value.startswith("~/"):
        value = str(Path.home() / value[2:])
    return value


# --- commands --------------------------------------------------------------


def command_status(args: argparse.Namespace) -> dict[str, Any]:
    """Report what the bar icon needs: running, locked, connected."""
    try:
        with Session(STATUS_TIMEOUT) as session:
            version = session.connection.app_version
            try:
                database_hash = session.database_hash()
            except BridgeError as error:
                if error.state != "locked":
                    raise
                # A locked database answers nothing else, so association state
                # is genuinely unknown here rather than false.
                return {
                    "ok": True,
                    "state": "locked",
                    "appVersion": version,
                    "associated": None,
                    "databaseHash": "",
                    "recent": load_recent(recent_path()),
                }

            association = session.associations.get(database_hash)
            associated = session.verify() if association else False
            return {
                "ok": True,
                "state": "unlocked",
                "appVersion": version,
                "associated": associated,
                "associationName": association.name if association and associated else "",
                "databaseHash": database_hash,
                "recent": load_recent(recent_path()),
            }
    except BridgeError as error:
        if error.state in ("stopped", "locked"):
            return {
                "ok": True,
                "state": error.state,
                "appVersion": "",
                "associated": None,
                "recent": load_recent(recent_path()),
            }
        raise


def command_associate(_: argparse.Namespace) -> dict[str, Any]:
    with Session(STATUS_TIMEOUT) as session:
        if session.verify():
            association = session.require_association()
            return {"ok": True, "state": "unlocked", "associated": True, "associationName": association.name}
        association = session.associate()
        return {"ok": True, "state": "unlocked", "associated": True, "associationName": association.name}


def command_search(args: argparse.Namespace) -> dict[str, Any]:
    url = normalize_url(args.term)
    with Session(STATUS_TIMEOUT) as session:
        entries = session.find(args.term)
        if args.remember and entries:
            remember_term(args.term.strip())
        return {
            "ok": True,
            "state": "unlocked",
            "url": url,
            "truncated": len(entries) > MAX_ENTRIES,
            "entries": [entry_summary(entry) for entry in entries[:MAX_ENTRIES]],
        }


def command_copy(args: argparse.Namespace) -> dict[str, Any]:
    """Copy one field of one entry, without ever printing it."""
    with Session(STATUS_TIMEOUT) as session:
        entry = pick_entry(session.find(args.term), args.uuid)

        if args.field == "username":
            value = str(entry.get("login", ""))
        elif args.field == "password":
            value = str(entry.get("password", ""))
        else:
            value = str(entry.get("totp", "")) or session.totp(args.uuid)

        if not value:
            raise BridgeError(f"This entry has no {args.field}", state="empty")

        sensitive = copy_to_clipboard(value, args.clear_after)
        return {
            "ok": True,
            "state": "unlocked",
            "field": args.field,
            "title": str(entry.get("name", "")),
            "clearAfter": args.clear_after,
            "sensitive": sensitive,
        }


def emit(payload: dict[str, Any]) -> None:
    """Write one state line, or give up if nobody is reading any more."""
    try:
        print(json.dumps({"version": VERSION, **payload}, separators=(",", ":")), flush=True)
    except (BrokenPipeError, ValueError) as error:
        raise SystemExit(0) from error


def watch_forever(interval: float) -> int:
    """Print a JSON line whenever the vault state changes, until killed.

    This is the one long-lived piece of the plugin, and it stays that way for a
    reason: polling the state from a fresh process is a 22 MB interpreter start
    every few seconds, while one socket parked in `recv` is idle memory and
    reacts the instant KeePassXC locks or unlocks. It holds no vault data — a
    hash, a connection name, and a public key.
    """
    previous: str | None = None

    def publish(payload: dict[str, Any]) -> str:
        # Only changes are worth a line; the panel redraws on every one.
        signature = json.dumps(
            [payload.get("state"), payload.get("associated"), payload.get("associationName")],
            sort_keys=True,
        )
        emit(payload)
        return signature

    while True:
        try:
            with Session(STATUS_TIMEOUT) as session:
                state = session.snapshot()
                previous = publish(state)
                while True:
                    session.connection.wait_for_push(interval)
                    state = session.snapshot()
                    signature = json.dumps(
                        [state.get("state"), state.get("associated"), state.get("associationName")],
                        sort_keys=True,
                    )
                    if signature != previous:
                        previous = publish(state)
        except BridgeError as error:
            payload = {"ok": True, "state": error.state, "appVersion": "", "associated": None,
                       "recent": load_recent(recent_path())}
            if error.state not in ("stopped", "locked"):
                payload = {"ok": False, "state": error.state, "error": str(error)}
            signature = json.dumps([payload.get("state"), payload.get("associated"), None], sort_keys=True)
            if signature != previous:
                previous = publish(payload)
        except OSError as error:
            emit({"ok": False, "state": "error", "error": str(error)})
        time.sleep(WATCH_RETRY_SECONDS)


def command_forget(args: argparse.Namespace) -> dict[str, Any]:
    return {"ok": True, "recent": forget_terms(args.term.strip(), args.all)}


def command_lock(_: argparse.Namespace) -> dict[str, Any]:
    with Session(STATUS_TIMEOUT) as session:
        session.connection.request("lock-database")
        return {"ok": True, "state": "locked"}


def command_autotype(args: argparse.Namespace) -> dict[str, Any]:
    """Ask KeePassXC to type into whichever window has focus.

    The panel has to be closed and focus back on the target window before this
    fires, which is what `--delay` buys; the widget closes itself first.
    """
    term = args.term.strip()
    if not term:
        raise BridgeError("No search term given")
    if args.delay > 0:
        time.sleep(min(args.delay, 5.0))
    with Session(ACTION_TIMEOUT) as session:
        session.ensure_associated()
        session.connection.request("request-autotype", {"search": term})
        return {"ok": True, "state": "unlocked", "search": term}


def command_generate(args: argparse.Namespace) -> dict[str, Any]:
    """Generate a password with keepassxc-cli and copy it.

    Deliberately local: generating needs no database, so this keeps working
    while KeePassXC is locked or not even running.
    """
    if shutil.which("keepassxc-cli") is None:
        raise BridgeError("keepassxc-cli is not installed")

    command = ["keepassxc-cli", "generate", "--length", str(args.length), "--lower", "--upper", "--numeric"]
    if args.special:
        command.append("--special")
    if args.exclude_similar:
        command.append("--exclude-similar")

    result = subprocess.run(command, capture_output=True, check=False, timeout=10)
    password = result.stdout.decode("utf-8", "replace").strip()
    if result.returncode != 0 or not password:
        message = result.stderr.decode("utf-8", "replace").strip()
        raise BridgeError(message or "keepassxc-cli could not generate a password")

    sensitive = copy_to_clipboard(password, args.clear_after)
    return {
        "ok": True,
        "length": len(password),
        "clearAfter": args.clear_after,
        "sensitive": sensitive,
    }


def command_open(args: argparse.Namespace) -> dict[str, Any]:
    """Launch KeePassXC, or focus the window if it is already up."""
    plugin_dir = Path(__file__).resolve().parent
    database = resolve_database(args.database, plugin_dir)
    if database and not Path(database).is_file():
        raise BridgeError(f"Configured database not found: {database}")

    launcher = shutil.which("omarchy-launch-or-focus")
    if launcher is None:
        raise BridgeError("omarchy-launch-or-focus is not available")

    if database:
        command = "uwsm-app -- keepassxc " + shell_quote(database)
    else:
        command = "uwsm-app -- keepassxc"
    subprocess.Popen(
        [launcher, "KeePassXC", command],
        start_new_session=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return {"ok": True, "database": database}


def shell_quote(value: str) -> str:
    return "'" + value.replace("'", "'\\''") + "'"


# --- entry point -----------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="KeePassXC browser-protocol bridge for Omarchy")
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("status", help="Report running/locked/connected state")

    watch = subparsers.add_parser("watch", help="Stream one JSON line per state change until killed")
    watch.add_argument("--interval", type=float, default=WATCH_POLL_SECONDS)
    subparsers.add_parser("associate", help="Register this client with the open database")
    subparsers.add_parser("lock", help="Lock the open database")

    search = subparsers.add_parser("search", help="List entries matching a URL or host")
    search.add_argument("term")
    search.add_argument("--remember", action="store_true", help="Add the term to the recent-search list")

    forget = subparsers.add_parser("forget", help="Drop one or all remembered search terms")
    forget.add_argument("term", nargs="?", default="")
    forget.add_argument("--all", action="store_true")

    copy = subparsers.add_parser("copy", help="Copy one field of one entry to the clipboard")
    copy.add_argument("term")
    copy.add_argument("--uuid", required=True)
    copy.add_argument("--field", choices=("password", "username", "totp"), default="password")
    copy.add_argument("--clear-after", type=int, default=DEFAULT_CLIPBOARD_CLEAR_SECONDS)

    autotype = subparsers.add_parser("autotype", help="Ask KeePassXC to type into the focused window")
    autotype.add_argument("term")
    autotype.add_argument("--delay", type=float, default=0.25)

    generate = subparsers.add_parser("generate", help="Generate a password and copy it")
    generate.add_argument("--length", type=int, default=20)
    generate.add_argument("--special", action="store_true")
    generate.add_argument("--exclude-similar", action="store_true")
    generate.add_argument("--clear-after", type=int, default=DEFAULT_CLIPBOARD_CLEAR_SECONDS)

    launch = subparsers.add_parser("open", help="Launch or focus the KeePassXC window")
    launch.add_argument("--database", default="")

    return parser


COMMANDS = {
    "status": command_status,
    "associate": command_associate,
    "search": command_search,
    "forget": command_forget,
    "copy": command_copy,
    "lock": command_lock,
    "autotype": command_autotype,
    "generate": command_generate,
    "open": command_open,
}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "watch":
        # Streams many lines instead of returning one payload, so it never
        # reaches the single-answer path below.
        return watch_forever(max(0.5, min(args.interval, 60.0)))
    try:
        payload = {"version": VERSION, **COMMANDS[args.command](args)}
        exit_code = 0
    except BridgeError as error:
        payload = {"version": VERSION, "ok": False, "state": error.state, "error": str(error)}
        exit_code = 1
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        payload = {"version": VERSION, "ok": False, "state": "error", "error": str(error)}
        exit_code = 2

    print(json.dumps(payload, separators=(",", ":")))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
