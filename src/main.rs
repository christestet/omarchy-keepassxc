//! KeePassXC bridge for the Omarchy bar widget.
//!
//! Everything the panel does goes through here. The default path talks
//! KeePassXC's browser-integration protocol, which means the master password
//! never reaches this process: KeePassXC holds the vault, decides whether a
//! request is allowed, and can revoke this client at any time from
//! Settings > Browser Integration.
//!
//! Secrets are deliberately short-lived. `search` returns titles, usernames and
//! UUIDs but never a password; `copy` re-fetches the entry, hands the value to
//! `wl-copy --sensitive` (so Omarchy's clipboard history skips it), and
//! schedules a clear. Nothing is cached on disk except the association
//! identity, which is a public key plus the name KeePassXC knows us by.
//!
//! The one exception is `vault`, the opt-in title search: it needs the master
//! password, and says so everywhere it appears. See `vault.rs`.
//!
//! Every command prints one JSON object on stdout and exits 0 on success, 1 on
//! a handled failure, 2 on an unexpected one. `watch` streams a line per state
//! change instead, and `vault unlock` stays resident.

use std::time::Duration;

use serde_json::{Value, json};
use zeroize::Zeroizing;

use omarchy_keepassxc::cli::{Command, parse_arguments};
use omarchy_keepassxc::error::{BridgeError, Result};
use omarchy_keepassxc::protocol::{ACTION_TIMEOUT, STATUS_TIMEOUT};
use omarchy_keepassxc::session::{self, Session};
use omarchy_keepassxc::{VERSION, clipboard, launch, secret, state, vault};

/// How long `watch` waits before reconnecting after the socket drops.
const WATCH_RETRY: Duration = Duration::from_secs(5);
/// A URL matching half the vault would hand the panel a list it has to hold,
/// lay out, and scroll.
const MAX_ENTRIES: usize = 50;

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let command = match parse_arguments(&arguments) {
        Ok(command) => command,
        Err(error) => {
            emit_failure(&error);
            std::process::exit(2);
        }
    };

    match run(command) {
        Ok(Some(payload)) => {
            emit(&payload);
        }
        Ok(None) => {}
        Err(error) => {
            emit_failure(&error);
            std::process::exit(if error.state == "error" && error.code == 0 { 2 } else { 1 });
        }
    }
}

fn emit(payload: &Value) {
    let mut merged = json!({ "version": VERSION });
    if let (Some(target), Some(source)) = (merged.as_object_mut(), payload.as_object()) {
        for (key, value) in source {
            target.insert(key.clone(), value.clone());
        }
    }
    println!("{merged}");
}

fn emit_failure(error: &BridgeError) {
    emit(&json!({ "ok": false, "state": error.state, "error": error.message }));
}

fn run(command: Command) -> Result<Option<Value>> {
    match command {
        Command::Status => command_status().map(Some),
        Command::Watch { interval } => watch_forever(interval),
        Command::Associate => command_associate().map(Some),
        Command::Search { term, remember } => command_search(&term, remember).map(Some),
        Command::Copy { term, uuid, field, clear_after } => {
            command_copy(&term, &uuid, &field, clear_after).map(Some)
        }
        Command::Lock => command_lock().map(Some),
        Command::Autotype { term, delay } => command_autotype(&term, delay).map(Some),
        Command::Generate { length, special, exclude_similar, clear_after } => {
            command_generate(length, special, exclude_similar, clear_after).map(Some)
        }
        Command::Open { database } => launch::open(&database, launch::plugin_dir()).map(Some),
        Command::Forget { term, all } => {
            Ok(Some(json!({ "ok": true, "recent": state::forget_terms(&term, all)? })))
        }
        Command::ClipboardClear { after } => {
            let mut buffer = secret::SecretBuffer::new();
            buffer.read_from(&mut std::io::stdin())?;
            let secret = Zeroizing::new(String::from_utf8_lossy(buffer.as_bytes()).into_owned());
            clipboard::clear_later(secret, after)?;
            Ok(None)
        }
        Command::VaultUnlock { database, key_file, idle } => {
            let resolved = launch::resolve_database(&database, launch::plugin_dir());
            if resolved.is_empty() {
                return Err(BridgeError::new(
                    "No database configured — set the database file in this widget's settings",
                ));
            }
            let code = vault::run_agent(resolved.into(), key_file, idle)?;
            std::process::exit(code);
        }
        Command::VaultStatus => Ok(Some(vault::ask(json!({ "op": "status" }))?)),
        Command::VaultSearch { term } => Ok(Some(vault::ask(json!({ "op": "search", "term": term }))?)),
        Command::VaultCopy { path, field, clear_after } => Ok(Some(vault::ask(json!({
            "op": "copy", "path": path, "field": field, "clearAfter": clear_after,
        }))?)),
        Command::VaultLock => {
            if !vault::is_running() {
                return Ok(Some(json!({ "ok": true, "state": "locked" })));
            }
            Ok(Some(vault::ask(json!({ "op": "lock" }))?))
        }
    }
}

// --- browser-protocol commands -------------------------------------------

/// Report what the bar icon needs: running, locked, connected.
fn command_status() -> Result<Value> {
    match Session::open(STATUS_TIMEOUT) {
        Ok(mut session) => session.snapshot(),
        Err(error) if matches!(error.state, "stopped" | "locked") => Ok(json!({
            "ok": true,
            "state": error.state,
            "appVersion": "",
            "associated": Value::Null,
            "recent": state::load_recent(&state::recent_path()),
        })),
        Err(error) => Err(error),
    }
}

fn command_associate() -> Result<Value> {
    let mut session = Session::open(STATUS_TIMEOUT)?;
    if session.verify()? {
        let association = session.require_association()?;
        return Ok(json!({
            "ok": true, "state": "unlocked", "associated": true, "associationName": association.id,
        }));
    }
    let association = session.associate()?;
    Ok(json!({
        "ok": true, "state": "unlocked", "associated": true, "associationName": association.id,
    }))
}

fn command_search(term: &str, remember: bool) -> Result<Value> {
    let url = session::normalize_url(term)?;
    let mut session = Session::open(STATUS_TIMEOUT)?;
    let entries = session.find(term)?;
    if remember && !entries.is_empty() {
        let _ = state::remember_term(term.trim());
    }
    Ok(json!({
        "ok": true,
        "state": "unlocked",
        "url": url,
        "truncated": entries.len() > MAX_ENTRIES,
        "entries": entries.iter().take(MAX_ENTRIES).map(session::entry_summary).collect::<Vec<_>>(),
    }))
}

/// Copy one field of one entry, without ever printing it.
fn command_copy(term: &str, uuid: &str, field: &str, clear_after: u64) -> Result<Value> {
    let mut session = Session::open(STATUS_TIMEOUT)?;
    let entries = session.find(term)?;
    let entry = session::pick_entry(&entries, uuid)?;

    let text = |key: &str| {
        entry.get(key).and_then(Value::as_str).unwrap_or_default().to_string()
    };
    let value = Zeroizing::new(match field {
        "username" => text("login"),
        "totp" => {
            let inline = text("totp");
            if inline.is_empty() { session.totp(uuid)? } else { inline }
        }
        _ => text("password"),
    });

    if value.is_empty() {
        return Err(BridgeError::with_state(format!("This entry has no {field}"), "empty"));
    }
    let sensitive = clipboard::copy(&value, clear_after)?;
    Ok(json!({
        "ok": true,
        "state": "unlocked",
        "field": field,
        "title": text("name"),
        "clearAfter": clear_after,
        "sensitive": sensitive,
    }))
}

fn command_lock() -> Result<Value> {
    let mut session = Session::open(STATUS_TIMEOUT)?;
    session.connection.request("lock-database", json!({}))?;
    Ok(json!({ "ok": true, "state": "locked" }))
}

/// Ask KeePassXC to type into whichever window has focus.
///
/// The panel has to be closed and focus back on the target window before this
/// fires, which is what `--delay` buys; the widget closes itself first.
fn command_autotype(term: &str, delay: f64) -> Result<Value> {
    let term = term.trim();
    if term.is_empty() {
        return Err(BridgeError::new("No search term given"));
    }
    if delay > 0.0 {
        std::thread::sleep(Duration::from_secs_f64(delay.min(5.0)));
    }
    let mut session = Session::open(ACTION_TIMEOUT)?;
    session.ensure_associated()?;
    session.connection.request("request-autotype", json!({ "search": term }))?;
    Ok(json!({ "ok": true, "state": "unlocked", "search": term }))
}

/// Generate a password with keepassxc-cli and copy it.
///
/// Deliberately local: generating needs no database, so this keeps working
/// while KeePassXC is locked or not even running.
fn command_generate(length: u32, special: bool, exclude_similar: bool, clear_after: u64) -> Result<Value> {
    let mut command = std::process::Command::new("keepassxc-cli");
    command.args(["generate", "--length", &length.to_string(), "--lower", "--upper", "--numeric"]);
    if special {
        command.arg("--special");
    }
    if exclude_similar {
        command.arg("--exclude-similar");
    }

    let output = command
        .output()
        .map_err(|error| BridgeError::new(format!("keepassxc-cli is not available: {error}")))?;
    let password = Zeroizing::new(String::from_utf8_lossy(&output.stdout).trim().to_string());
    if !output.status.success() || password.is_empty() {
        let message = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(BridgeError::new(if message.is_empty() {
            "keepassxc-cli could not generate a password".to_string()
        } else {
            message
        }));
    }

    let sensitive = clipboard::copy(&password, clear_after)?;
    Ok(json!({
        "ok": true, "length": password.chars().count(), "clearAfter": clear_after, "sensitive": sensitive,
    }))
}

// --- watch ----------------------------------------------------------------

/// Print a JSON line whenever the vault state changes, until killed.
///
/// This is the one long-lived piece of the plugin, and it stays that way for a
/// reason: polling from a fresh process every few seconds is work for nothing,
/// while one socket parked in `recv` is idle memory and reacts the instant
/// KeePassXC locks or unlocks. It holds no vault data — a hash, a connection
/// name, and a public key.
fn watch_forever(interval: Duration) -> ! {
    let mut previous: Option<String> = None;
    loop {
        match Session::open(STATUS_TIMEOUT) {
            Ok(mut session) => loop {
                let state = match session.snapshot() {
                    Ok(state) => state,
                    Err(error) => {
                        publish_state(&mut previous, failure_payload(&error));
                        break;
                    }
                };
                publish_state(&mut previous, state);
                if let Err(error) = session.connection.wait_for_push(interval) {
                    publish_state(&mut previous, failure_payload(&error));
                    break;
                }
            },
            Err(error) => publish_state(&mut previous, failure_payload(&error)),
        }
        std::thread::sleep(WATCH_RETRY);
    }
}

fn failure_payload(error: &BridgeError) -> Value {
    if matches!(error.state, "stopped" | "locked") {
        json!({
            "ok": true,
            "state": error.state,
            "appVersion": "",
            "associated": Value::Null,
            "recent": state::load_recent(&state::recent_path()),
        })
    } else {
        json!({ "ok": false, "state": error.state, "error": error.message })
    }
}

/// Only changes are worth a line; the panel redraws on every one.
fn publish_state(previous: &mut Option<String>, payload: Value) {
    let signature = format!(
        "{}|{}|{}",
        payload.get("state").and_then(Value::as_str).unwrap_or_default(),
        payload.get("associated").map(|value| value.to_string()).unwrap_or_default(),
        payload.get("associationName").and_then(Value::as_str).unwrap_or_default(),
    );
    if previous.as_deref() == Some(signature.as_str()) {
        return;
    }
    *previous = Some(signature);
    emit(&payload);
    // A watcher whose reader is gone has nothing left to do.
    if std::io::Write::flush(&mut std::io::stdout()).is_err() {
        std::process::exit(0);
    }
}

