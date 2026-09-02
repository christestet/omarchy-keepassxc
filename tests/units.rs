//! Storage, argument parsing, and the small pure helpers.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use omarchy_keepassxc::cli::{Command, parse_arguments};
use omarchy_keepassxc::launch::{resolve_database, shell_quote};
use omarchy_keepassxc::secret::SecretBuffer;
use omarchy_keepassxc::session::{entry_summary, lookup_urls, normalize_url, pick_entry};
use omarchy_keepassxc::state::{self, Association, MAX_RECENT};
use serde_json::json;

fn arguments(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}

/// XDG_STATE_HOME is process-wide, so tests that redirect it take turns.
fn state_home() -> (MutexGuard<'static, ()>, tempfile::TempDir) {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    let guard = LOCK.get_or_init(|| Mutex::new(())).lock().unwrap_or_else(|e| e.into_inner());
    let directory = tempfile::Builder::new()
        .prefix("kpxc-state")
        .tempdir_in("/tmp")
        .expect("state dir");
    unsafe { std::env::set_var("XDG_STATE_HOME", directory.path()) };
    (guard, directory)
}

// --- storage --------------------------------------------------------------

#[test]
fn associations_round_trip() {
    let (_guard, _dir) = state_home();
    let association = Association { id: "Omarchy".into(), id_key: "a2V5".into() };
    let mut stored = BTreeMap::new();
    stored.insert("hash-1".to_string(), association.clone());

    state::save_associations(&state::associations_path(), &stored).expect("save");
    assert_eq!(state::load_associations(&state::associations_path())["hash-1"], association);
}

#[test]
fn associations_are_private_to_the_user() {
    let (_guard, _dir) = state_home();
    let mut stored = BTreeMap::new();
    stored.insert("h".to_string(), Association { id: "O".into(), id_key: "k".into() });
    state::save_associations(&state::associations_path(), &stored).expect("save");

    let mode = std::fs::metadata(state::associations_path()).expect("stat").permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn corrupt_state_is_not_fatal() {
    let (_guard, _dir) = state_home();
    let path = state::associations_path();
    std::fs::create_dir_all(path.parent().unwrap()).expect("mkdir");
    std::fs::write(&path, "{not json").expect("write");

    assert!(state::load_associations(&path).is_empty());
    assert!(state::load_recent(&path).is_empty());
}

#[test]
fn recent_terms_move_to_the_front_without_duplicating() {
    let (_guard, _dir) = state_home();
    state::remember_term("github.com").expect("remember");
    state::remember_term("gitlab.com").expect("remember");
    state::remember_term("github.com").expect("remember");
    assert_eq!(state::load_recent(&state::recent_path()), vec!["github.com", "gitlab.com"]);
}

#[test]
fn recent_terms_are_capped() {
    let (_guard, _dir) = state_home();
    for index in 0..MAX_RECENT + 5 {
        state::remember_term(&format!("host{index}.example")).expect("remember");
    }
    assert_eq!(state::load_recent(&state::recent_path()).len(), MAX_RECENT);
}

#[test]
fn forget_removes_one_or_all() {
    let (_guard, _dir) = state_home();
    state::remember_term("a.example").expect("remember");
    state::remember_term("b.example").expect("remember");
    assert_eq!(state::forget_terms("a.example", false).expect("forget"), vec!["b.example"]);
    assert!(state::forget_terms("", true).expect("forget all").is_empty());
}

// --- lookups --------------------------------------------------------------

#[test]
fn a_bare_term_becomes_a_site_and_a_path() {
    assert_eq!(
        lookup_urls("github.com").expect("urls"),
        vec!["https://github.com", "keepassxc://by-path/github.com"]
    );
}

#[test]
fn a_term_with_a_scheme_is_left_alone() {
    assert_eq!(lookup_urls("ssh://box.lan").expect("urls"), vec!["ssh://box.lan"]);
    assert_eq!(normalize_url("http://box.lan").expect("url"), "http://box.lan");
}

#[test]
fn an_empty_term_is_refused() {
    assert!(lookup_urls("   ").is_err());
}

#[test]
fn entry_summary_marks_expiry_and_totp() {
    let summary = entry_summary(&json!({ "name": "X", "uuid": "u", "expired": "true", "totp": "" }));
    assert_eq!(summary["expired"], json!(true));
    assert_eq!(summary["hasTotp"], json!(false));
}

#[test]
fn pick_entry_reports_a_vanished_entry() {
    let error = pick_entry(&[json!({ "uuid": "a" })], "b").expect_err("gone");
    assert_eq!(error.state, "empty");
}

// --- launch ---------------------------------------------------------------

#[test]
fn resolve_database_expands_home() {
    let expected = state::home_dir().join("vault.kdbx").to_string_lossy().into_owned();
    assert_eq!(resolve_database("~/vault.kdbx", None), expected);
}

#[test]
fn resolve_database_falls_back_to_the_legacy_config_file() {
    let plugin = tempfile::Builder::new().prefix("kpxc-plugin").tempdir_in("/tmp").expect("dir");
    std::fs::write(plugin.path().join("config"), "# comment\ndatabase_path=/tmp/x.kdbx\n")
        .expect("write");
    assert_eq!(resolve_database("", Some(plugin.path().to_path_buf())), "/tmp/x.kdbx");
}

#[test]
fn resolve_database_prefers_the_widget_setting() {
    let plugin = tempfile::Builder::new().prefix("kpxc-plugin").tempdir_in("/tmp").expect("dir");
    std::fs::write(plugin.path().join("config"), "database_path=/tmp/old.kdbx\n").expect("write");
    assert_eq!(resolve_database("/tmp/new.kdbx", Some(plugin.path().to_path_buf())), "/tmp/new.kdbx");
}

#[test]
fn shell_quote_survives_a_quote_in_the_path() {
    assert_eq!(shell_quote("/tmp/it's.kdbx"), "'/tmp/it'\\''s.kdbx'");
}

// --- secret buffer --------------------------------------------------------

#[test]
fn the_secret_buffer_drops_one_trailing_newline() {
    let mut buffer = SecretBuffer::new();
    buffer.read_from(&mut "hunter2\n".as_bytes()).expect("read");
    assert_eq!(buffer.as_bytes(), b"hunter2");
}

#[test]
fn the_secret_buffer_keeps_an_empty_read_empty() {
    let mut buffer = SecretBuffer::new();
    buffer.read_from(&mut "".as_bytes()).expect("read");
    assert!(buffer.is_empty());
}

#[test]
fn an_over_long_passphrase_is_refused_rather_than_truncated() {
    // Truncating would silently turn into a wrong password and look like a
    // typo to the user.
    let mut buffer = SecretBuffer::new();
    let long = "x".repeat(5000);
    assert!(buffer.read_from(&mut long.as_bytes()).is_err());
}

// --- argument parsing -----------------------------------------------------

#[test]
fn search_parses_its_term_and_flag() {
    assert_eq!(
        parse_arguments(&arguments(&["search", "github.com", "--remember"])).expect("parse"),
        Command::Search { term: "github.com".into(), remember: true }
    );
}

#[test]
fn copy_requires_a_uuid_and_defaults_to_the_password() {
    assert_eq!(
        parse_arguments(&arguments(&["copy", "github.com", "--uuid", "u-1"])).expect("parse"),
        Command::Copy {
            term: "github.com".into(),
            uuid: "u-1".into(),
            field: "password".into(),
            clear_after: 25,
        }
    );
    assert!(parse_arguments(&arguments(&["copy", "github.com"])).is_err());
}

#[test]
fn an_unknown_field_is_refused() {
    assert!(
        parse_arguments(&arguments(&["copy", "x", "--uuid", "u", "--field", "notes"])).is_err()
    );
}

#[test]
fn a_flag_value_is_never_mistaken_for_the_term() {
    assert_eq!(
        parse_arguments(&arguments(&["autotype", "--delay", "0.5", "box.lan"])).expect("parse"),
        Command::Autotype { term: "box.lan".into(), delay: 0.5 }
    );
}

#[test]
fn the_watch_interval_is_clamped() {
    let Command::Watch { interval } =
        parse_arguments(&arguments(&["watch", "--interval", "9999"])).expect("parse")
    else {
        panic!("expected watch")
    };
    assert_eq!(interval, Duration::from_secs(60));
}

#[test]
fn generate_clamps_its_length() {
    assert_eq!(
        parse_arguments(&arguments(&["generate", "--length", "4"])).expect("parse"),
        Command::Generate { length: 8, special: false, exclude_similar: false, clear_after: 25 }
    );
}

#[test]
fn vault_unlock_carries_its_database_path() {
    let Command::VaultUnlock { database, key_file, idle } =
        parse_arguments(&arguments(&["vault", "unlock", "--database", "~/vault.kdbx"]))
            .expect("parse")
    else {
        panic!("expected vault unlock")
    };
    // Expansion belongs to resolve_database, which the legacy config path also
    // goes through; the parser only carries the value.
    assert_eq!(database, "~/vault.kdbx");
    assert_eq!(resolve_database(&database, None), state::home_dir().join("vault.kdbx").to_string_lossy());
    assert_eq!(key_file, None);
    assert_eq!(idle, 300);
}

#[test]
fn an_unknown_command_is_refused() {
    assert!(parse_arguments(&arguments(&["frobnicate"])).is_err());
    assert!(parse_arguments(&[]).is_err());
}
