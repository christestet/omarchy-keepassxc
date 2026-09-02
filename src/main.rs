//! KeePassXC bridge for the Omarchy bar widget.
//!
//! Everything the panel does goes through here. It talks KeePassXC's
//! browser-integration protocol, which means the master password never reaches
//! this process: KeePassXC holds the vault, decides whether a request is
//! allowed, and can revoke this client at any time from Settings > Browser
//! Integration. `unlock` raises KeePassXC's own dialog rather than asking for a
//! password here — the panel has no password field, on purpose.
//!
//! Secrets are deliberately short-lived. `search` returns titles, usernames and
//! UUIDs but never a password; `copy` re-fetches the entry, hands the value to
//! `wl-copy --sensitive` (so Omarchy's clipboard history skips it), and
//! schedules a clear. Nothing is cached on disk except the association
//! identity, which is a public key plus the name KeePassXC knows us by.
//!
//! Most commands are thin clients first: if `serve` is running they hand the
//! work to it over its socket and print what comes back, and only otherwise do
//! they open a connection of their own. Either way one JSON object goes to
//! stdout, exit 0 on success, 1 on a handled failure, 2 on an unexpected one.
//! `serve` streams a line per state change instead.

use std::time::Duration;

use serde_json::{Value, json};
use zeroize::Zeroizing;

use omarchy_keepassxc::cli::{Command, parse_arguments};
use omarchy_keepassxc::error::{BridgeError, Result};
use omarchy_keepassxc::protocol::{ACTION_TIMEOUT, STATUS_TIMEOUT};
use omarchy_keepassxc::session::Session;
use omarchy_keepassxc::{clipboard, daemon, emit, launch, ops, secret, state};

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
            // A payload from the daemon carries its own verdict, and the exit
            // code has to say the same thing the direct path would have.
            if payload.get("ok") == Some(&json!(false)) {
                let state = payload.get("state").and_then(Value::as_str).unwrap_or("error");
                std::process::exit(if state == "error" { 2 } else { 1 });
            }
        }
        Ok(None) => {}
        Err(error) => {
            emit_failure(&error);
            std::process::exit(if error.state == "error" && error.code == 0 { 2 } else { 1 });
        }
    }
}

fn emit_failure(error: &BridgeError) {
    emit(&json!({ "ok": false, "state": error.state, "error": error.message }));
}

fn run(command: Command) -> Result<Option<Value>> {
    // The daemon already holds an associated connection, so going through it
    // turns a command into a socket write instead of a key exchange. Its
    // absence is not a failure: the direct path below does the same work.
    if let Some(request) = daemon_request(&command)
        && let Some(reply) = daemon::ask(&request)
    {
        return Ok(Some(reply));
    }

    match command {
        Command::Serve { interval } => daemon::serve(interval),
        Command::Status => command_status().map(Some),
        Command::Associate => with_session(STATUS_TIMEOUT, ops::associate).map(Some),
        // No index on this path: it lives in the daemon, which is not running
        // or this command would have been forwarded to it.
        Command::Search { term, remember } => with_session(STATUS_TIMEOUT, |session| {
            ops::search(session, &term, remember, Vec::new())
        })
        .map(Some),
        Command::Copy { term, uuid, field, clear_after } => {
            with_session(STATUS_TIMEOUT, |session| {
                ops::copy(session, &term, &uuid, &field, clear_after)
            })
            .map(Some)
        }
        Command::Lock => with_session(STATUS_TIMEOUT, ops::lock).map(Some),
        Command::Unlock => command_unlock().map(Some),
        Command::Autotype { term, delay } => {
            // The panel has to be closed and focus back on the target window
            // before KeePassXC types, which is what the delay buys.
            if delay > 0.0 {
                std::thread::sleep(Duration::from_secs_f64(delay.min(ops::MAX_AUTOTYPE_DELAY)));
            }
            with_session(ACTION_TIMEOUT, |session| ops::autotype(session, &term)).map(Some)
        }
        Command::Generate { length, special, exclude_similar, clear_after } => {
            ops::generate(length, special, exclude_similar, clear_after).map(Some)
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
    }
}

/// What this command looks like as a daemon request, if it may be routed.
///
/// `open`, `forget` and `clipboard-clear` never route: the first two touch no
/// vault and the last is a detached child that must outlive whoever spawned it.
fn daemon_request(command: &Command) -> Option<Value> {
    Some(match command {
        Command::Status => json!({ "op": "status" }),
        Command::Associate => json!({ "op": "associate" }),
        Command::Lock => json!({ "op": "lock" }),
        Command::Unlock => json!({ "op": "unlock" }),
        Command::Search { term, remember } => {
            json!({ "op": "search", "term": term, "remember": remember })
        }
        Command::Copy { term, uuid, field, clear_after } => json!({
            "op": "copy", "term": term, "uuid": uuid, "field": field, "clearAfter": clear_after,
        }),
        Command::Autotype { term, delay } => {
            json!({ "op": "autotype", "term": term, "delay": delay })
        }
        Command::Generate { length, special, exclude_similar, clear_after } => json!({
            "op": "generate",
            "length": length,
            "special": special,
            "excludeSimilar": exclude_similar,
            "clearAfter": clear_after,
        }),
        _ => return None,
    })
}

/// Open a connection for one command and drop it again.
fn with_session(
    timeout: Duration,
    operation: impl FnOnce(&mut Session) -> Result<Value>,
) -> Result<Value> {
    let mut session = Session::open(timeout)?;
    operation(&mut session)
}

/// Report what the bar icon needs: running, locked, connected.
fn command_status() -> Result<Value> {
    let mut payload = match Session::open(STATUS_TIMEOUT) {
        Ok(mut session) => session.snapshot()?,
        Err(error) if matches!(error.state, "stopped" | "locked") => {
            ops::offline_status(error.state)
        }
        Err(error) => return Err(error),
    };
    // Nothing answered on the daemon socket, or this would have been forwarded,
    // so there is an owner to report but no index to count.
    ops::decorate_status(&mut payload, false, ops::secret_service());
    Ok(payload)
}

/// Ask KeePassXC to unlock itself, in whichever way it can hear.
fn command_unlock() -> Result<Value> {
    match Session::open(STATUS_TIMEOUT) {
        Ok(mut session) => ops::unlock(&mut session),
        // Nothing is listening on the proxy socket, so there is no dialog to
        // raise: start KeePassXC and let it prompt for itself.
        Err(error) if error.state == "stopped" => ops::launch_for_unlock(),
        Err(error) => Err(error),
    }
}
