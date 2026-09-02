//! KeePassXC bridge for the Omarchy bar widget.
//!
//! Everything here talks KeePassXC's browser-integration protocol, which means
//! the master password never reaches this process: KeePassXC holds the vault,
//! decides whether a request is allowed, and can revoke this client at any time
//! from Settings > Browser Integration. Unlocking is KeePassXC's own dialog,
//! raised over that same protocol — no code path in this crate accepts a
//! master password, and none should ever be added.
//!
//! Secrets are deliberately short-lived. A search returns titles, usernames and
//! UUIDs but never a password; a copy re-fetches the entry, hands the value to
//! `wl-copy --sensitive` (so Omarchy's clipboard history skips it), and
//! schedules a clear. Nothing is cached on disk except the association
//! identity, which is a public key plus the name KeePassXC knows us by.
//!
//! [`daemon`] is the resident half: one connection, one socket, and every
//! command the CLI offers answered without a fork.

use std::io::Write;

use serde_json::{Value, json};

pub mod clipboard;
pub mod cli;
pub mod daemon;
pub mod error;
pub mod launch;
pub mod ops;
pub mod protocol;
pub mod search;
pub mod secret;
pub mod secrets_index;
pub mod session;
pub mod state;

/// Payload schema version, so the panel can tell an old helper from a new one.
pub const VERSION: u32 = 3;

/// Print one payload as a JSON line, with the schema version merged in.
///
/// Returns whether it landed: a stream whose reader has gone is how the daemon
/// learns the panel closed, and that is not worth a panic.
pub fn emit(payload: &Value) -> bool {
    let mut merged = json!({ "version": VERSION });
    if let (Some(target), Some(source)) = (merged.as_object_mut(), payload.as_object()) {
        for (key, value) in source {
            target.insert(key.clone(), value.clone());
        }
    }
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{merged}").and_then(|()| stdout.flush()).is_ok()
}
