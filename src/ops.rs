//! What a command actually does, once someone holds a session.
//!
//! Every operation lives here exactly once, because it now has two callers:
//! the direct path, where the CLI opens a connection for one command and drops
//! it, and the daemon, which holds one connection for the life of the bar. The
//! payloads are the panel's contract, and two copies of them would drift.
//!
//! Nothing in here prints; the caller decides where a payload goes.

use std::process::Command;

use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::error::{BridgeError, Result};
use crate::protocol::ACTION_TIMEOUT;
use crate::search::{self, Row};
use crate::secrets_index;
use crate::session::{self, ENTRY_UUID_SCHEME, Session};
use crate::{clipboard, state};

/// What the bar icon needs when KeePassXC could not be reached at all.
///
/// Not reaching the vault is an answer, not a failure: the panel draws a
/// locked or stopped icon from it, and a non-zero exit would make the bar look
/// broken every time KeePassXC is simply closed.
pub fn offline_status(state: &str) -> Value {
    json!({
        "ok": true,
        "state": state,
        "appVersion": "",
        "associated": Value::Null,
        "recent": state::load_recent(&state::recent_path()),
    })
}

/// The two fields a `status` answer carries and a streamed state line does
/// not. `secretService` costs a bus round trip and the stream publishes on a
/// timer, so it is paid for only when someone actually asked.
///
/// The Secret Service object is passed in rather than looked up here because
/// the two callers know different amounts: the daemon holds a live index and
/// reports its count, while a one-shot command has no index at all and reports
/// the owner with a null count. See [`secret_service`].
pub fn decorate_status(payload: &mut Value, daemon: bool, secret_service: Value) {
    payload["daemon"] = json!(daemon);
    payload["secretService"] = secret_service;
}

pub fn associate(session: &mut Session) -> Result<Value> {
    let association = if session.verify()? {
        session.require_association()?
    } else {
        session.associate()?
    };
    Ok(json!({
        "ok": true, "state": "unlocked", "associated": true, "associationName": association.id,
    }))
}

/// Everything KeePassXC knows about the term, in the order a human would want
/// it.
///
/// `indexed` are rows the caller already matched against the term somewhere
/// else — today the daemon's Secret Service index, which is the only source of
/// title hits. They are appended after the protocol rows on purpose: ties keep
/// their input order and a duplicate UUID resolves to the protocol row, which
/// is the one known to be fetchable. A caller without an index passes none.
pub fn search(
    session: &mut Session,
    term: &str,
    remember: bool,
    indexed: Vec<Row>,
) -> Result<Value> {
    let url = session::normalize_url(term)?;
    let entries = session.find(term)?;
    if remember && !entries.is_empty() {
        let _ = state::remember_term(term.trim());
    }
    let mut candidates: Vec<Row> = entries.iter().map(Row::from_protocol_entry).collect();
    candidates.extend(indexed);
    let (rows, truncated) = search::rank(term, candidates);
    Ok(json!({
        "ok": true,
        "state": "unlocked",
        "url": url,
        "truncated": truncated,
        "entries": rows.iter().map(Row::to_value).collect::<Vec<_>>(),
    }))
}

/// Copy one field of one entry, without ever printing it.
///
/// The term is what the user searched for; an empty one means the row came
/// from somewhere `get-logins` cannot repeat, so the entry is re-fetched by
/// UUID instead. Either way the value is read out of a fresh reply rather than
/// remembered from the search.
pub fn copy(
    session: &mut Session,
    term: &str,
    uuid: &str,
    field: &str,
    clear_after: u64,
) -> Result<Value> {
    let term = if term.trim().is_empty() {
        format!("{ENTRY_UUID_SCHEME}{uuid}")
    } else {
        term.to_string()
    };
    let entries = session.find(&term)?;
    let entry = match session::pick_entry(&entries, uuid) {
        Ok(entry) => entry,
        // A title hit from the Secret Service index sits in the result list
        // under a term that never matched a URL or path — the index matched
        // it, `get-logins` cannot. The UUID is the one handle KeePassXC always
        // honors, so a miss on the term is retried through it before anyone is
        // told the entry is gone.
        Err(_) if !term.starts_with(ENTRY_UUID_SCHEME) => {
            let entries = session.find(&format!("{ENTRY_UUID_SCHEME}{uuid}"))?;
            session::pick_entry(&entries, uuid)?
        }
        Err(error) => return Err(error),
    };

    let text = |key: &str| entry.get(key).and_then(Value::as_str).unwrap_or_default().to_string();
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

pub fn lock(session: &mut Session) -> Result<Value> {
    session.connection.request("lock-database", json!({}))?;
    Ok(json!({ "ok": true, "state": "locked" }))
}

/// Ask KeePassXC to raise its unlock dialog. See [`Session::request_unlock`].
pub fn unlock(session: &mut Session) -> Result<Value> {
    session.request_unlock()
}

/// Unlocking a KeePassXC that is not running at all.
///
/// There is no socket to send `triggerUnlock` to, so the equivalent is to
/// start KeePassXC with the configured database: it comes up asking for the
/// master password by itself, which is the same dialog by another route.
pub fn launch_for_unlock() -> Result<Value> {
    let mut payload = crate::launch::open("", crate::launch::plugin_dir())?;
    payload["state"] = json!("launched");
    Ok(payload)
}

/// Ask KeePassXC to type into whichever window has focus.
///
/// The delay a caller waits out before this is what buys the panel time to
/// close and hand focus back to the target window; it is deliberately not
/// waited out here, so a daemon can sleep it off the accept loop.
pub fn autotype(session: &mut Session, term: &str) -> Result<Value> {
    let term = term.trim();
    if term.is_empty() {
        return Err(BridgeError::new("No search term given"));
    }
    session.connection.set_timeout(ACTION_TIMEOUT)?;
    session.ensure_associated()?;
    session.connection.request("request-autotype", json!({ "search": term }))?;
    Ok(json!({ "ok": true, "state": "unlocked", "search": term }))
}

/// The longest a caller will wait out an autotype delay before giving up on
/// the panel having closed.
pub const MAX_AUTOTYPE_DELAY: f64 = 5.0;

/// Generate a password with keepassxc-cli and copy it.
///
/// Deliberately local: generating needs no database, so this keeps working
/// while KeePassXC is locked or not even running — which is why it takes no
/// session.
pub fn generate(
    length: u32,
    special: bool,
    exclude_similar: bool,
    clear_after: u64,
) -> Result<Value> {
    let mut command = Command::new("keepassxc-cli");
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

// --- Secret Service ---------------------------------------------------------

/// Who owns `org.freedesktop.secrets`, for a caller that holds no index.
///
/// Title search needs KeePassXC to be the Secret Service provider, and on most
/// desktops gnome-keyring has taken the name first. Reporting the owner is what
/// lets the panel explain that instead of just finding nothing.
///
/// `indexed` is always null here, and honestly so: the index is the daemon's,
/// built once and kept in memory, so a one-shot command has nothing to count
/// and will not enumerate a vault it is about to discard. A `status` answered
/// by the daemon carries the real count instead.
pub fn secret_service() -> Value {
    json!({ "owner": secrets_index::owner(), "indexed": Value::Null })
}
