//! Storage, argument parsing, and the small pure helpers.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use omarchy_keepassxc::cli::{Command, parse_arguments};
use omarchy_keepassxc::launch::{resolve_database, shell_quote};
use omarchy_keepassxc::search::{self, Row, Source};
use omarchy_keepassxc::secret::SecretBuffer;
use omarchy_keepassxc::secrets_index;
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
fn an_over_long_secret_is_refused_rather_than_truncated() {
    // A truncated value would never match the clipboard, so the scheduled
    // clear would quietly do nothing.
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
fn the_serve_interval_is_clamped() {
    let Command::Serve { interval } =
        parse_arguments(&arguments(&["serve", "--interval", "9999"])).expect("parse")
    else {
        panic!("expected serve")
    };
    assert_eq!(interval, Duration::from_secs(60));
}

#[test]
fn watch_still_starts_the_daemon() {
    // The panel may not have reloaded yet when a new helper lands.
    assert_eq!(
        parse_arguments(&arguments(&["watch"])).expect("parse"),
        parse_arguments(&arguments(&["serve"])).expect("parse")
    );
}

#[test]
fn unlock_takes_no_arguments() {
    assert_eq!(parse_arguments(&arguments(&["unlock"])).expect("parse"), Command::Unlock);
}

#[test]
fn generate_clamps_its_length() {
    assert_eq!(
        parse_arguments(&arguments(&["generate", "--length", "4"])).expect("parse"),
        Command::Generate { length: 8, special: false, exclude_similar: false, clear_after: 25 }
    );
}

#[test]
fn the_master_password_commands_are_gone() {
    // The vault agent and its passphrase prompt were removed; unlocking is
    // KeePassXC's own dialog now, and nothing here may take a password again.
    assert!(parse_arguments(&arguments(&["vault", "unlock"])).is_err());
    assert!(parse_arguments(&arguments(&["vault", "search", "x"])).is_err());
}

#[test]
fn an_unknown_command_is_refused() {
    assert!(parse_arguments(&arguments(&["frobnicate"])).is_err());
    assert!(parse_arguments(&[]).is_err());
}

// --- ranking --------------------------------------------------------------

fn row(uuid: &str, title: &str, source: Source) -> Row {
    Row {
        uuid: uuid.into(),
        title: title.into(),
        login: String::new(),
        group: String::new(),
        url: String::new(),
        expired: false,
        has_totp: false,
        has_password: true,
        source,
    }
}

#[test]
fn ranking_puts_the_closest_title_first() {
    let rows = vec![
        row("u-1", "GitHub Enterprise", Source::Protocol),
        row("u-2", "Old GitHub", Source::Protocol),
        row("u-3", "GitHub", Source::Protocol),
    ];
    let (ranked, truncated) = search::rank("github", rows);
    assert_eq!(
        ranked.iter().map(|row| row.uuid.as_str()).collect::<Vec<_>>(),
        vec!["u-3", "u-1", "u-2"]
    );
    assert!(!truncated);
}

#[test]
fn a_login_or_group_hit_ranks_below_every_title_hit() {
    let mut by_login = row("u-1", "Mail", Source::Protocol);
    by_login.login = "chris@github.com".into();
    let mut by_group = row("u-2", "Backup", Source::Protocol);
    by_group.group = "GitHub".into();
    let (ranked, _) =
        search::rank("github", vec![by_login, by_group, row("u-3", "GitHub CI", Source::Protocol)]);
    assert_eq!(ranked[0].uuid, "u-3");
    assert_eq!(ranked.len(), 3);
}

#[test]
fn a_row_that_matches_nothing_textually_is_kept_last() {
    // KeePassXC matched it on a URL this process never sees; dropping it would
    // lose the only hit a site search usually has.
    let (ranked, _) = search::rank(
        "example.com",
        vec![row("u-1", "Router", Source::Protocol), row("u-2", "example.com", Source::Protocol)],
    );
    assert_eq!(ranked[0].uuid, "u-2");
    assert_eq!(ranked[1].uuid, "u-1");
}

#[test]
fn the_protocol_row_survives_a_duplicate_uuid() {
    let mut indexed = row("u-1", "GitHub", Source::Index);
    indexed.group = "Dev".into();
    let (ranked, _) = search::rank("github", vec![indexed, row("u-1", "GitHub", Source::Protocol)]);
    assert_eq!(ranked.len(), 1);
    assert_eq!(ranked[0].source, Source::Protocol);
}

#[test]
fn an_index_row_without_a_protocol_twin_stays() {
    let (ranked, _) = search::rank(
        "nas",
        vec![row("u-1", "NAS", Source::Index), row("u-2", "Router", Source::Protocol)],
    );
    assert_eq!(ranked.len(), 2);
    assert_eq!(ranked[0].to_value()["source"], json!("index"));
}

#[test]
fn the_list_is_capped_and_says_so() {
    let rows: Vec<Row> =
        (0..60).map(|index| row(&format!("u-{index}"), "Vault", Source::Protocol)).collect();
    let (ranked, truncated) = search::rank("vault", rows);
    assert_eq!(ranked.len(), search::MAX_ENTRIES);
    assert!(truncated);
}

#[test]
fn a_row_built_from_an_entry_carries_its_source_and_no_password() {
    let entry = json!({
        "name": "GitHub", "login": "chris", "password": "hunter2", "uuid": "u-1", "totp": "1",
    });
    let value = Row::from_protocol_entry(&entry).to_value();
    assert_eq!(value["source"], json!("protocol"));
    assert_eq!(value["hasPassword"], json!(true));
    assert_eq!(value["hasTotp"], json!(true));
    assert!(!serde_json::to_string(&value).unwrap().contains("hunter2"));
}

// --- Secret Service index -------------------------------------------------

fn attributes(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs.iter().map(|(key, value)| ((*key).to_string(), (*value).to_string())).collect()
}

#[test]
fn a_path_loses_its_leaf_to_become_a_group() {
    assert_eq!(secrets_index::group_of("Internet/Banking/Sparkasse"), "Internet/Banking");
    assert_eq!(secrets_index::group_of("Internet/GitHub"), "Internet");
}

#[test]
fn an_entry_in_the_root_group_has_no_group() {
    // The leaf is the title, so a path with no separator is a path with no
    // group — repeating the title there would put it in the ranking twice.
    assert_eq!(secrets_index::group_of("GitHub"), "");
    assert_eq!(secrets_index::group_of(""), "");
    assert_eq!(secrets_index::group_of("   "), "");
}

#[test]
fn a_leading_slash_in_a_path_is_tolerated() {
    // KeePassXC 2.7.12 writes no leading slash, but the attribute crosses a
    // process boundary and is not ours to trust.
    assert_eq!(secrets_index::group_of("/Internet/GitHub"), "Internet");
    assert_eq!(secrets_index::group_of("/GitHub"), "");
}

#[test]
fn an_item_becomes_a_row_the_panel_can_copy() {
    let row = secrets_index::row_from_attributes(
        &attributes(&[
            ("Uuid", "8f14e45fceea167a5a36dedd4bea2543"),
            ("Path", "Internet/GitHub"),
            ("Title", "GitHub"),
            ("UserName", "chris"),
            ("URL", "https://github.com"),
            ("Notes", "recovery codes in the safe"),
        ]),
        "GitHub (chris)",
    )
    .expect("a row");

    assert_eq!(row.uuid, "8f14e45fceea167a5a36dedd4bea2543");
    assert_eq!(row.title, "GitHub");
    assert_eq!(row.login, "chris");
    assert_eq!(row.group, "Internet");
    assert_eq!(row.url, "https://github.com");
    assert_eq!(row.source, Source::Index);
    // The bus never hands out a password and is never asked for a TOTP, so
    // both of these are stated rather than guessed.
    assert!(row.has_password);
    assert!(!row.has_totp);
    assert!(!row.expired);
    // Whatever else the attribute map carried stays out of the panel.
    assert!(!serde_json::to_string(&row.to_value()).unwrap().contains("recovery codes"));
}

#[test]
fn an_item_without_a_title_falls_back_to_its_label() {
    let row = secrets_index::row_from_attributes(
        &attributes(&[("Uuid", "u1"), ("Path", "Router")]),
        "Fritzbox",
    )
    .expect("a row");
    assert_eq!(row.title, "Fritzbox");
    assert_eq!(row.group, "");
    assert_eq!(row.login, "");
}

#[test]
fn an_item_without_a_uuid_is_dropped() {
    // Copying an index hit re-fetches it as keepassxc://by-uuid/<uuid>, so a
    // row without one would fail the moment the user picked it.
    assert!(
        secrets_index::row_from_attributes(&attributes(&[("Title", "Nameless")]), "Nameless")
            .is_none()
    );
    assert!(
        secrets_index::row_from_attributes(&attributes(&[("Uuid", "  "), ("Title", "X")]), "X")
            .is_none()
    );
}

#[test]
fn only_index_rows_that_answer_the_term_are_merged() {
    // Protocol rows were selected by KeePassXC; the index is the whole vault,
    // and merging it unfiltered would fill every result list to the cap.
    let github = secrets_index::row_from_attributes(
        &attributes(&[("Uuid", "u-1"), ("Title", "GitHub"), ("Path", "Dev/GitHub")]),
        "",
    )
    .expect("a row");
    let unrelated = secrets_index::row_from_attributes(
        &attributes(&[("Uuid", "u-2"), ("Title", "Electricity"), ("Path", "Home/Electricity")]),
        "",
    )
    .expect("a row");

    assert!(search::matches("github", &github));
    assert!(!search::matches("github", &unrelated));
    // A group hit counts; an empty term matches nothing at all.
    assert!(search::matches("dev", &github));
    assert!(!search::matches("   ", &github));
}

#[test]
fn a_protocol_hit_swallows_the_index_row_for_the_same_entry() {
    // KeePassXC prints UUIDs as hex without dashes on both sides, which is the
    // whole reason the two sources can be deduplicated at all.
    let uuid = "8f14e45fceea167a5a36dedd4bea2543";
    let indexed = secrets_index::row_from_attributes(
        &attributes(&[("Uuid", uuid), ("Title", "GitHub"), ("Path", "Dev/GitHub")]),
        "",
    )
    .expect("a row");
    let protocol = Row::from_protocol_entry(&json!({
        "name": "GitHub", "login": "chris", "password": "hunter2", "uuid": uuid, "totp": "1",
    }));

    // Protocol rows are fed first, exactly as ops::search merges them.
    let (ranked, _) = search::rank("github", vec![protocol, indexed]);
    assert_eq!(ranked.len(), 1);
    assert_eq!(ranked[0].source, Source::Protocol);
    // The protocol row is the one that knows about the TOTP.
    assert!(ranked[0].has_totp);
}

#[test]
fn an_index_row_survives_when_the_protocol_found_nothing() {
    let indexed = secrets_index::row_from_attributes(
        &attributes(&[("Uuid", "u-1"), ("Title", "Sparkasse"), ("Path", "Banking/Sparkasse")]),
        "",
    )
    .expect("a row");
    let (ranked, _) = search::rank("sparkasse", vec![indexed]);
    assert_eq!(ranked.len(), 1);
    assert_eq!(ranked[0].to_value()["source"], json!("index"));
    assert_eq!(ranked[0].to_value()["group"], json!("Banking"));
}

#[test]
#[ignore = "needs a session bus, and tells you nothing without a live provider"]
fn the_session_bus_names_whoever_owns_the_secret_service() {
    // Run with `cargo test -- --ignored` to see what this machine reports.
    let index = secrets_index::scan();
    println!("owner: {} indexed: {}", index.owner, index.indexed());
    assert!(!index.owner.is_empty());
    // Enumeration is KeePassXC-only: anyone else's items belong to a vault the
    // copy path could never fetch from.
    if index.owner != "keepassxc" {
        assert!(index.rows.is_empty());
        assert_eq!(index.indexed(), serde_json::Value::Null);
    }
}
