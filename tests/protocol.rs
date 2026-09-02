//! Protocol and session behavior, against a stand-in KeePassXC.

mod fake_keepassxc;

use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use omarchy_keepassxc::protocol::{Connection, STATUS_TIMEOUT};
use omarchy_keepassxc::session::Session;
use omarchy_keepassxc::state::{self, Association};
use serde_json::{Value, json};

use fake_keepassxc::FakeKeePassXC;

/// The bridge reads XDG_RUNTIME_DIR and XDG_STATE_HOME from the environment,
/// which is per-process — so tests that point them at a fixture take turns.
fn environment() -> MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(())).lock().unwrap_or_else(|error| error.into_inner())
}

struct Fixture {
    _guard: MutexGuard<'static, ()>,
    server: FakeKeePassXC,
    _state: tempfile::TempDir,
}

impl Fixture {
    fn new(replies: Value) -> Self {
        Self::with_options(replies, Vec::new(), true)
    }

    fn with_options(replies: Value, notifications: Vec<String>, require: bool) -> Self {
        let guard = environment();
        let server = FakeKeePassXC::with_options(replies, notifications, require);
        server.export();
        let state_home = tempfile::Builder::new()
            .prefix("kpxc-state")
            .tempdir_in("/tmp")
            .expect("state dir");
        unsafe { std::env::set_var("XDG_STATE_HOME", state_home.path()) };
        Self { _guard: guard, server, _state: state_home }
    }

    /// A fixture whose database is already connected, the way a user who has
    /// pressed Connect once would find it.
    fn connected(mut replies: Value) -> Self {
        replies["get-databasehash"] = json!({ "success": "true", "hash": "db1" });
        let fixture = Self::new(replies);
        state::save_associations(
            &state::associations_path(),
            &[("db1".to_string(), Association { id: "Omarchy".into(), id_key: "key".into() })]
                .into_iter()
                .collect(),
        )
        .expect("store association");
        fixture
    }

    fn session(&self) -> Session {
        Session::open(STATUS_TIMEOUT).expect("session")
    }
}

#[test]
fn handshake_reports_the_app_version() {
    let _fixture = Fixture::new(json!({}));
    let connection = Connection::open(STATUS_TIMEOUT).expect("connect");
    assert_eq!(connection.app_version(), "2.7.12");
}

#[test]
fn a_request_round_trips_through_encryption() {
    let fixture = Fixture::new(json!({ "get-totp": { "success": "true", "totp": "123456" } }));
    let mut connection = Connection::open(STATUS_TIMEOUT).expect("connect");
    let body = connection.request("get-totp", json!({ "uuid": "u-1" })).expect("request");
    assert_eq!(body["totp"], "123456");
    assert_eq!(fixture.server.requests.lock().unwrap()[0]["uuid"], "u-1");
}

#[test]
fn unsolicited_notifications_are_skipped() {
    // KeePassXC pushes database-locked down the same socket; it must not be
    // mistaken for the reply we are waiting on.
    let _fixture = Fixture::with_options(
        json!({ "get-databasehash": { "success": "true", "hash": "abc" } }),
        vec!["database-locked".into(), "database-unlocked".into()],
        true,
    );
    let mut connection = Connection::open(STATUS_TIMEOUT).expect("connect");
    let body = connection.request("get-databasehash", json!({})).expect("request");
    assert_eq!(body["hash"], "abc");
}

#[test]
fn a_locked_database_becomes_a_locked_error() {
    let _fixture = Fixture::new(
        json!({ "get-databasehash": { "errorCode": "1", "error": "Database not opened" } }),
    );
    let mut connection = Connection::open(STATUS_TIMEOUT).expect("connect");
    let error = connection.request("get-databasehash", json!({})).expect_err("locked");
    assert_eq!(error.state, "locked");
}

#[test]
fn an_unknown_key_becomes_an_unassociated_error() {
    let _fixture = Fixture::new(
        json!({ "test-associate": { "errorCode": "8", "error": "KeePassXC association failed" } }),
    );
    let mut connection = Connection::open(STATUS_TIMEOUT).expect("connect");
    let error = connection
        .request("test-associate", json!({ "id": "x", "key": "y" }))
        .expect_err("unassociated");
    assert_eq!(error.state, "unassociated");
}

#[test]
fn a_missing_socket_reports_stopped() {
    let _guard = environment();
    let empty = tempfile::Builder::new()
        .prefix("kpxc-empty")
        .tempdir_in("/tmp")
        .expect("empty dir");
    unsafe {
        std::env::set_var("XDG_RUNTIME_DIR", empty.path());
        // The last candidate the bridge tries is TMPDIR; point it somewhere
        // empty so a real KeePassXC on this machine cannot answer the test.
        std::env::set_var("TMPDIR", empty.path());
    }
    let error = match Connection::open(Duration::from_millis(500)) {
        Ok(_) => panic!("connected to a socket that does not exist"),
        Err(error) => error,
    };
    assert_eq!(error.state, "stopped");
    unsafe { std::env::set_var("TMPDIR", "/tmp") };
}

#[test]
fn a_search_proves_the_association_on_this_connection() {
    // Without test-associate first, KeePassXC rejects get-logins outright,
    // which used to surface as "not connected" on a perfectly good setup.
    let fixture =
        Fixture::connected(json!({ "get-logins": { "success": "true", "entries": [] } }));
    fixture.session().find("example.com").expect("search");

    let actions = fixture.server.actions();
    let associate = actions.iter().position(|action| action == "test-associate");
    let logins = actions.iter().position(|action| action == "get-logins");
    assert!(associate.is_some() && logins.is_some());
    assert!(associate < logins);
}

#[test]
fn the_association_is_proven_once_per_connection() {
    let fixture =
        Fixture::connected(json!({ "get-logins": { "success": "true", "entries": [] } }));
    let mut session = fixture.session();
    session.find("example.com").expect("first search");
    session.find("other.com").expect("second search");
    assert_eq!(
        fixture.server.actions().iter().filter(|action| *action == "test-associate").count(),
        1
    );
}

#[test]
fn a_bare_term_is_looked_up_as_site_and_as_entry_path() {
    // Entries without a URL are reachable only through by-path; KeePassXC
    // never matches a title.
    let fixture =
        Fixture::connected(json!({ "get-logins": { "success": "true", "entries": [] } }));
    fixture.session().find("Servers/NAS").expect("search");
    assert_eq!(
        fixture.server.urls(),
        vec!["https://Servers/NAS", "keepassxc://by-path/Servers/NAS"]
    );
}

#[test]
fn an_explicit_url_is_used_verbatim() {
    let fixture =
        Fixture::connected(json!({ "get-logins": { "success": "true", "entries": [] } }));
    fixture.session().find("ssh://box.lan").expect("search");
    assert_eq!(fixture.server.urls(), vec!["ssh://box.lan"]);
}

#[test]
fn results_from_both_lookups_are_merged_once() {
    let entry = json!({ "name": "NAS", "login": "root", "uuid": "u-1", "password": "x" });
    let fixture =
        Fixture::connected(json!({ "get-logins": { "success": "true", "entries": [entry] } }));
    let found = fixture.session().find("nas").expect("search");
    assert_eq!(found.len(), 1);
    assert_eq!(fixture.server.urls().len(), 2);
}

#[test]
fn no_logins_found_is_an_empty_list_not_an_error() {
    let fixture = Fixture::connected(
        json!({ "get-logins": { "errorCode": "15", "error": "No logins found" } }),
    );
    assert!(fixture.session().find("nothing.example").expect("search").is_empty());
}

#[test]
fn searching_without_an_association_fails_loudly() {
    let fixture = Fixture::new(json!({ "get-databasehash": { "success": "true", "hash": "db1" } }));
    let error = fixture.session().find("example.com").expect_err("unassociated");
    assert_eq!(error.state, "unassociated");
}

#[test]
fn associate_stores_the_name_keepassxc_returned() {
    let fixture = Fixture::new(json!({
        "get-databasehash": { "success": "true", "hash": "db1" },
        "associate": { "success": "true", "id": "Omarchy bar", "hash": "db1" },
    }));
    let association = fixture.session().associate().expect("associate");
    assert_eq!(association.id, "Omarchy bar");

    let stored = state::load_associations(&state::associations_path());
    assert_eq!(stored["db1"].id, "Omarchy bar");
    assert_eq!(
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &stored["db1"].id_key)
            .expect("base64")
            .len(),
        32
    );
}

#[test]
fn a_snapshot_reports_locked_without_claiming_an_association() {
    let fixture = Fixture::new(
        json!({ "get-databasehash": { "errorCode": "1", "error": "Database not opened" } }),
    );
    let state = fixture.session().snapshot().expect("snapshot");
    assert_eq!(state["state"], "locked");
    assert_eq!(state["associated"], Value::Null);
}

#[test]
fn a_snapshot_forgets_the_association_when_the_database_changes() {
    let fixture = Fixture::connected(json!({}));
    let mut session = fixture.session();
    assert_eq!(session.snapshot().expect("first")["associated"], json!(true));

    fixture.server.set_reply("get-databasehash", json!({ "success": "true", "hash": "db2" }));
    assert_eq!(session.snapshot().expect("second")["associated"], json!(false));
}

#[test]
fn a_search_never_exposes_a_password() {
    let entry = json!({
        "name": "GitHub", "login": "chris", "password": "hunter2",
        "uuid": "u-1", "group": "Dev", "totp": "123456",
    });
    let fixture =
        Fixture::connected(json!({ "get-logins": { "success": "true", "entries": [entry] } }));
    let found = fixture.session().find("github.com").expect("search");
    let summaries: Vec<Value> =
        found.iter().map(omarchy_keepassxc::session::entry_summary).collect();

    assert_eq!(summaries[0]["title"], "GitHub");
    assert_eq!(summaries[0]["login"], "chris");
    assert_eq!(summaries[0]["hasTotp"], json!(true));
    assert!(summaries[0].get("password").is_none());
    assert!(!serde_json::to_string(&summaries).unwrap().contains("hunter2"));
}

// --- unlocking ------------------------------------------------------------

#[test]
fn an_unlock_request_carries_the_trigger_on_the_envelope() {
    // KeePassXC reads triggerUnlock off the *unencrypted* envelope, before it
    // decrypts anything — sending it inside the box would do nothing at all.
    let fixture = Fixture::new(
        json!({ "get-databasehash": { "errorCode": "1", "error": "Database not opened" } }),
    );
    let state = fixture.session().request_unlock().expect("unlock");
    assert_eq!(state["state"], "unlock-requested");
    assert!(fixture.server.triggered_unlock("get-databasehash"));
}

#[test]
fn an_unlock_request_against_an_open_database_reports_unlocked() {
    let fixture = Fixture::new(json!({ "get-databasehash": { "success": "true", "hash": "db1" } }));
    let state = fixture.session().request_unlock().expect("unlock");
    assert_eq!(state["state"], "unlocked");
    assert!(fixture.server.triggered_unlock("get-databasehash"));
}

#[test]
fn silence_while_the_dialog_is_up_is_not_a_failure() {
    // With its unlock dialog open KeePassXC answers nothing; waiting for a
    // reply that is not coming must not surface as a broken bridge.
    let fixture = Fixture::new(json!({ "get-databasehash": Value::Null }));
    let state = fixture.session().request_unlock().expect("unlock");
    assert_eq!(state["state"], "unlock-requested");
    assert_eq!(state["ok"], json!(true));
}

#[test]
fn a_copy_miss_on_the_term_is_retried_by_uuid() {
    // An index hit is listed under a term get-logins cannot repeat: the term
    // matched a title, and the protocol matches URLs and paths only. The copy
    // must fall back to the by-uuid handle instead of declaring the entry gone.
    let other = json!({ "name": "Other", "login": "root", "uuid": "u-1", "password": "x" });
    let fixture =
        Fixture::connected(json!({ "get-logins": { "success": "true", "entries": [other] } }));
    let mut session = fixture.session();
    let error = omarchy_keepassxc::ops::copy(&mut session, "nas", "u-2", "password", 0)
        .expect_err("the fake holds no u-2 anywhere");
    assert_eq!(error.state, "empty");
    assert_eq!(
        fixture.server.urls(),
        vec!["https://nas", "keepassxc://by-path/nas", "keepassxc://by-uuid/u-2"]
    );
}
