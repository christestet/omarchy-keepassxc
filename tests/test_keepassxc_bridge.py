"""Bridge tests, including a stand-in KeePassXC that speaks the real protocol."""

import base64
import json
import os
import socket
import stat
import tempfile
import threading
import unittest
from pathlib import Path

import keepassxc_bridge as bridge
import keepassxc_nacl as nacl


class FakeKeePassXC:
    """A unix socket that answers like KeePassXC's browser integration.

    Encrypts and decrypts for real, so the test covers the handshake, the
    nonce handling, and the JSON framing rather than a mock of them.
    """

    def __init__(self, replies, notifications=(), require_test_associate=True):
        self.replies = dict(replies)
        self.notifications = list(notifications)
        self.require_test_associate = require_test_associate
        self.associated = False
        self.requests = []
        self.directory = tempfile.TemporaryDirectory()
        self.path = Path(self.directory.name) / bridge.SOCKET_NAME
        self.secret, self.public = nacl.generate_keypair()
        self.client_public = b""

        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(str(self.path))
        self.server.listen(1)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def close(self):
        try:
            self.server.close()
        finally:
            self.directory.cleanup()

    def _serve(self):
        try:
            connection, _ = self.server.accept()
        except OSError:
            return
        with connection:
            buffer = b""
            decoder = json.JSONDecoder()
            while True:
                try:
                    chunk = connection.recv(65536)
                except OSError:
                    return
                if not chunk:
                    return
                buffer += chunk
                while buffer:
                    try:
                        message, offset = decoder.raw_decode(buffer.decode("utf-8"))
                    except ValueError:
                        break
                    buffer = buffer.decode("utf-8")[offset:].lstrip().encode("utf-8")
                    for reply in self._answer(message):
                        connection.sendall(json.dumps(reply).encode("utf-8"))

    def _answer(self, message):
        action = message.get("action")
        if action == "change-public-keys":
            self.client_public = base64.b64decode(message["publicKey"])
            return [{
                "action": action,
                "version": "2.7.12",
                "publicKey": base64.b64encode(self.public).decode(),
                "success": "true",
                "nonce": message["nonce"],
            }]

        nonce = base64.b64decode(message["nonce"])
        plain = nacl.box_open(
            base64.b64decode(message["message"]), nonce, self.client_public, self.secret
        )
        self.requests.append(json.loads(plain))

        # KeePassXC tracks association per connection: get-logins answers with
        # error 8 until test-associate has succeeded on this very socket.
        if action == "test-associate":
            self.associated = True
        if action == "get-logins" and self.require_test_associate and not self.associated:
            return [{"action": action, "errorCode": "8", "error": "KeePassXC association failed, try again"}]

        reply = self.replies.get(action, {"success": "true"})
        if "errorCode" in reply:
            return [{"action": action, **reply}]

        # KeePassXC answers on the request nonce incremented by one.
        reply_nonce = (int.from_bytes(nonce, "big") + 1).to_bytes(nacl.NONCE_SIZE, "big")
        sealed = nacl.box(
            json.dumps(reply).encode("utf-8"), reply_nonce, self.client_public, self.secret
        )
        pushed = [{"action": name, "nonce": base64.b64encode(os.urandom(24)).decode()}
                  for name in self.notifications]
        return pushed + [{
            "action": action,
            "message": base64.b64encode(sealed).decode(),
            "nonce": base64.b64encode(reply_nonce).decode(),
        }]


class SocketCase(unittest.TestCase):
    """Base for tests that need a stand-in KeePassXC on a temporary socket."""

    def setUp(self):
        self.previous = os.environ.get("XDG_RUNTIME_DIR")

    def tearDown(self):
        if self.previous is None:
            os.environ.pop("XDG_RUNTIME_DIR", None)
        else:
            os.environ["XDG_RUNTIME_DIR"] = self.previous

    def start(self, replies, notifications=()):
        server = FakeKeePassXC(replies, notifications)
        self.addCleanup(server.close)
        os.environ["XDG_RUNTIME_DIR"] = str(server.path.parent)
        return server


class ProtocolTest(SocketCase):
    def test_handshake_reports_the_app_version(self):
        self.start({})
        with bridge.Connection() as connection:
            self.assertEqual(connection.app_version, "2.7.12")

    def test_request_round_trips_through_encryption(self):
        server = self.start({"get-databasehash": {"success": "true", "hash": "abc123"}})
        with bridge.Connection() as connection:
            body = connection.request("get-databasehash")
        self.assertEqual(body["hash"], "abc123")
        self.assertEqual(server.requests[0], {"action": "get-databasehash"})

    def test_request_carries_its_payload(self):
        server = self.start({"get-totp": {"success": "true", "totp": "123456"}})
        with bridge.Connection() as connection:
            body = connection.request("get-totp", {"uuid": "u-1"})
        self.assertEqual(body["totp"], "123456")
        self.assertEqual(server.requests[0]["uuid"], "u-1")

    def test_unsolicited_notifications_are_skipped(self):
        # KeePassXC pushes database-locked down the same socket; it must not be
        # mistaken for the reply we are waiting on.
        self.start(
            {"get-databasehash": {"success": "true", "hash": "abc123"}},
            notifications=("database-locked", "database-unlocked"),
        )
        with bridge.Connection() as connection:
            self.assertEqual(connection.request("get-databasehash")["hash"], "abc123")

    def test_locked_database_becomes_a_locked_error(self):
        self.start({"get-databasehash": {"errorCode": "1", "error": "Database not opened"}})
        with bridge.Connection() as connection:
            with self.assertRaises(bridge.BridgeError) as raised:
                connection.request("get-databasehash")
        self.assertEqual(raised.exception.state, "locked")

    def test_unknown_key_becomes_an_unassociated_error(self):
        self.start({"test-associate": {"errorCode": "8", "error": "KeePassXC association failed"}})
        with bridge.Connection() as connection:
            with self.assertRaises(bridge.BridgeError) as raised:
                connection.request("test-associate", {"id": "x", "key": "y"})
        self.assertEqual(raised.exception.state, "unassociated")

    def test_missing_socket_reports_stopped(self):
        with tempfile.TemporaryDirectory() as empty:
            os.environ["XDG_RUNTIME_DIR"] = empty
            os.environ["TMPDIR"] = empty
            with self.assertRaises(bridge.BridgeError) as raised:
                bridge.Connection()
        self.assertEqual(raised.exception.state, "stopped")


class SessionTest(SocketCase):
    def test_search_returns_entries_without_passwords(self):
        self.start({
            "get-databasehash": {"success": "true", "hash": "db1"},
            "get-logins": {
                "success": "true",
                "count": 1,
                "entries": [{
                    "name": "GitHub",
                    "login": "chris",
                    "password": "hunter2",
                    "uuid": "u-1",
                    "group": "Dev",
                    "totp": "123456",
                }],
            },
        })
        with tempfile.TemporaryDirectory() as home:
            os.environ["XDG_STATE_HOME"] = home
            path = bridge.state_path()
            bridge.save_associations(path, {"db1": bridge.Association("Omarchy", "key")})
            with bridge.Session() as session:
                entries = session.logins("https://github.com")

        summaries = [bridge.entry_summary(entry) for entry in entries]
        self.assertEqual(summaries[0]["title"], "GitHub")
        self.assertEqual(summaries[0]["login"], "chris")
        self.assertTrue(summaries[0]["hasTotp"])
        self.assertNotIn("password", summaries[0])
        self.assertNotIn("hunter2", json.dumps(summaries))

    def test_no_logins_found_is_an_empty_list_not_an_error(self):
        self.start({
            "get-databasehash": {"success": "true", "hash": "db1"},
            "get-logins": {"errorCode": "15", "error": "No logins found"},
        })
        with tempfile.TemporaryDirectory() as home:
            os.environ["XDG_STATE_HOME"] = home
            bridge.save_associations(
                bridge.state_path(), {"db1": bridge.Association("Omarchy", "key")}
            )
            with bridge.Session() as session:
                self.assertEqual(session.logins("https://nothing.example"), [])

    def test_searching_without_an_association_fails_loudly(self):
        self.start({"get-databasehash": {"success": "true", "hash": "db1"}})
        with tempfile.TemporaryDirectory() as home:
            os.environ["XDG_STATE_HOME"] = home
            with bridge.Session() as session:
                with self.assertRaises(bridge.BridgeError) as raised:
                    session.logins("https://github.com")
        self.assertEqual(raised.exception.state, "unassociated")

    def test_associate_stores_the_name_keepassxc_returned(self):
        self.start({
            "get-databasehash": {"success": "true", "hash": "db1"},
            "associate": {"success": "true", "id": "Omarchy bar", "hash": "db1"},
        })
        with tempfile.TemporaryDirectory() as home:
            os.environ["XDG_STATE_HOME"] = home
            with bridge.Session() as session:
                association = session.associate()
            stored = bridge.load_associations(bridge.state_path())

        self.assertEqual(association.name, "Omarchy bar")
        self.assertEqual(stored["db1"].name, "Omarchy bar")
        self.assertEqual(len(base64.b64decode(stored["db1"].id_key)), nacl.KEY_SIZE)


class LookupTest(SocketCase):
    """The rules KeePassXC 2.7.12 actually enforces, pinned down."""

    def associated_session(self, extra_replies):
        replies = {"get-databasehash": {"success": "true", "hash": "db1"}}
        replies.update(extra_replies)
        server = self.start(replies)
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        os.environ["XDG_STATE_HOME"] = home.name
        bridge.save_associations(bridge.state_path(), {"db1": bridge.Association("Omarchy", "key")})
        return server

    def test_search_proves_the_association_on_this_connection(self):
        # Without test-associate first, KeePassXC rejects get-logins outright,
        # which used to surface as "not connected" on a perfectly good setup.
        server = self.associated_session(
            {"get-logins": {"success": "true", "count": 0, "entries": []}}
        )
        with bridge.Session() as session:
            session.find("example.com")
        actions = [request["action"] for request in server.requests]
        self.assertIn("test-associate", actions)
        self.assertLess(actions.index("test-associate"), actions.index("get-logins"))

    def test_association_is_proven_once_per_connection(self):
        server = self.associated_session(
            {"get-logins": {"success": "true", "count": 0, "entries": []}}
        )
        with bridge.Session() as session:
            session.find("example.com")
            session.find("other.com")
        actions = [request["action"] for request in server.requests]
        self.assertEqual(actions.count("test-associate"), 1)

    def test_a_bare_term_is_looked_up_as_site_and_as_entry_path(self):
        # Entries without a URL are reachable only through by-path; KeePassXC
        # never matches a title.
        server = self.associated_session(
            {"get-logins": {"success": "true", "count": 0, "entries": []}}
        )
        with bridge.Session() as session:
            session.find("Servers/NAS")
        urls = [request["url"] for request in server.requests if request["action"] == "get-logins"]
        self.assertEqual(urls, ["https://Servers/NAS", "keepassxc://by-path/Servers/NAS"])

    def test_an_explicit_url_is_used_verbatim(self):
        server = self.associated_session(
            {"get-logins": {"success": "true", "count": 0, "entries": []}}
        )
        with bridge.Session() as session:
            session.find("ssh://box.lan")
        urls = [request["url"] for request in server.requests if request["action"] == "get-logins"]
        self.assertEqual(urls, ["ssh://box.lan"])

    def test_results_from_both_lookups_are_merged_once(self):
        entry = {"name": "NAS", "login": "root", "uuid": "u-1", "password": "x"}
        server = self.associated_session(
            {"get-logins": {"success": "true", "count": 1, "entries": [entry]}}
        )
        with bridge.Session() as session:
            found = session.find("nas")
        self.assertEqual(len(found), 1)
        self.assertEqual(len([r for r in server.requests if r["action"] == "get-logins"]), 2)

    def test_snapshot_reports_locked_without_claiming_an_association(self):
        self.start({"get-databasehash": {"errorCode": "1", "error": "Database not opened"}})
        with tempfile.TemporaryDirectory() as home:
            os.environ["XDG_STATE_HOME"] = home
            with bridge.Session() as session:
                state = session.snapshot()
        self.assertEqual(state["state"], "locked")
        self.assertIsNone(state["associated"])

    def test_snapshot_forgets_the_association_when_the_database_changes(self):
        server = self.associated_session({})
        with bridge.Session() as session:
            self.assertTrue(session.snapshot()["associated"])
            server.replies["get-databasehash"] = {"success": "true", "hash": "db2"}
            self.assertFalse(session.snapshot()["associated"])


class StorageTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        os.environ["XDG_STATE_HOME"] = self.directory.name

    def test_associations_round_trip(self):
        path = bridge.state_path()
        bridge.save_associations(path, {"hash-1": bridge.Association("Omarchy", "a2V5")})
        loaded = bridge.load_associations(path)
        self.assertEqual(loaded["hash-1"], bridge.Association("Omarchy", "a2V5"))

    def test_associations_are_private_to_the_user(self):
        path = bridge.state_path()
        bridge.save_associations(path, {"hash-1": bridge.Association("Omarchy", "a2V5")})
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_unreadable_or_corrupt_state_is_not_fatal(self):
        path = bridge.state_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{not json", encoding="utf-8")
        self.assertEqual(bridge.load_associations(path), {})
        self.assertEqual(bridge.load_recent(path), [])

    def test_recent_terms_move_to_the_front_without_duplicating(self):
        bridge.remember_term("github.com")
        bridge.remember_term("gitlab.com")
        bridge.remember_term("github.com")
        self.assertEqual(bridge.load_recent(bridge.recent_path()), ["github.com", "gitlab.com"])

    def test_recent_terms_are_capped(self):
        for index in range(bridge.MAX_RECENT + 5):
            bridge.remember_term(f"host{index}.example")
        self.assertEqual(len(bridge.load_recent(bridge.recent_path())), bridge.MAX_RECENT)

    def test_forget_removes_one_or_all(self):
        bridge.remember_term("a.example")
        bridge.remember_term("b.example")
        self.assertEqual(bridge.forget_terms("a.example", False), ["b.example"])
        self.assertEqual(bridge.forget_terms("", True), [])


class HelperTest(unittest.TestCase):
    def test_normalize_url_adds_a_scheme(self):
        self.assertEqual(bridge.normalize_url("github.com"), "https://github.com")
        self.assertEqual(bridge.normalize_url("  github.com "), "https://github.com")

    def test_normalize_url_keeps_an_existing_scheme(self):
        self.assertEqual(bridge.normalize_url("http://box.lan"), "http://box.lan")
        self.assertEqual(bridge.normalize_url("ssh://box.lan"), "ssh://box.lan")

    def test_normalize_url_rejects_nothing_to_search_for(self):
        with self.assertRaises(bridge.BridgeError):
            bridge.normalize_url("   ")

    def test_entry_summary_marks_expiry_and_totp(self):
        summary = bridge.entry_summary({"name": "X", "uuid": "u", "expired": "true", "totp": ""})
        self.assertTrue(summary["expired"])
        self.assertFalse(summary["hasTotp"])

    def test_pick_entry_reports_a_vanished_entry(self):
        with self.assertRaises(bridge.BridgeError) as raised:
            bridge.pick_entry([{"uuid": "a"}], "b")
        self.assertEqual(raised.exception.state, "empty")

    def test_socket_candidates_prefer_the_app_directory(self):
        os.environ["XDG_RUNTIME_DIR"] = "/run/user/1000"
        candidates = bridge.socket_candidates()
        self.assertEqual(
            candidates[0],
            Path("/run/user/1000/app/org.keepassxc.KeePassXC") / bridge.SOCKET_NAME,
        )
        self.assertEqual(candidates[1], Path("/run/user/1000") / bridge.SOCKET_NAME)

    def test_resolve_database_expands_home(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(
                bridge.resolve_database("~/vault.kdbx", Path(directory)),
                str(Path.home() / "vault.kdbx"),
            )

    def test_resolve_database_falls_back_to_the_legacy_config_file(self):
        with tempfile.TemporaryDirectory() as directory:
            plugin = Path(directory)
            (plugin / "config").write_text("# comment\ndatabase_path=/tmp/x.kdbx\n", encoding="utf-8")
            self.assertEqual(bridge.resolve_database("", plugin), "/tmp/x.kdbx")

    def test_resolve_database_prefers_the_widget_setting(self):
        with tempfile.TemporaryDirectory() as directory:
            plugin = Path(directory)
            (plugin / "config").write_text("database_path=/tmp/old.kdbx\n", encoding="utf-8")
            self.assertEqual(bridge.resolve_database("/tmp/new.kdbx", plugin), "/tmp/new.kdbx")

    def test_shell_quote_survives_a_quote_in_the_path(self):
        self.assertEqual(bridge.shell_quote("/tmp/it's.kdbx"), "'/tmp/it'\\''s.kdbx'")


if __name__ == "__main__":
    unittest.main()
