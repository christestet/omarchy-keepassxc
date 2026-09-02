//! Putting a secret on the clipboard, and taking it back off again.

use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;

use zeroize::Zeroizing;

use crate::error::{BridgeError, Result};

/// Whether the installed wl-clipboard can mark a copy as sensitive.
pub fn supports_sensitive() -> bool {
    let Ok(output) = Command::new("wl-copy").arg("--help").output() else { return false };
    let text = String::from_utf8_lossy(&output.stdout).into_owned()
        + &String::from_utf8_lossy(&output.stderr);
    text.contains("--sensitive")
}

/// Put `secret` on the clipboard, marked sensitive. Returns whether the mark
/// was applied.
///
/// `wl-copy --sensitive` advertises `x-kde-passwordManagerHint`, which is what
/// Omarchy's clipboard-history watcher checks before recording anything.
/// Without it every copied password would be written to
/// `~/.local/state/omarchy/clipboard-history.json` in plain text. Support is
/// probed rather than assumed: wl-clipboard older than 2.2 has no such flag,
/// and copying is still the useful thing to do there.
///
/// Output is discarded rather than captured because `wl-copy` forks a daemon
/// that owns the selection until it changes; that daemon inherits the pipes, so
/// capturing its output would block this process for as long as the copy lives.
pub fn copy(secret: &Zeroizing<String>, clear_after: u64) -> Result<bool> {
    let sensitive = supports_sensitive();
    let mut command = Command::new("wl-copy");
    command.arg("--trim-newline");
    if sensitive {
        command.arg("--sensitive");
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| BridgeError::new(format!("wl-copy could not start: {error}")))?;

    child
        .stdin
        .take()
        .ok_or_else(|| BridgeError::new("wl-copy took no input"))?
        .write_all(secret.as_bytes())
        .map_err(|error| BridgeError::new(format!("wl-copy could not take the value: {error}")))?;

    let status = child.wait()?;
    if !status.success() {
        return Err(BridgeError::new("wl-copy could not take the value"));
    }

    if clear_after > 0 {
        schedule_clear(secret, clear_after)?;
    }
    Ok(sensitive)
}

/// Hand the secret to a detached copy of ourselves that clears it later.
///
/// The value goes over a pipe rather than in argv, where `/proc` would expose
/// it for the whole countdown, and the child holds it in a buffer that is wiped
/// when it drops.
fn schedule_clear(secret: &Zeroizing<String>, seconds: u64) -> Result<()> {
    let executable = std::env::current_exe()
        .map_err(|error| BridgeError::new(format!("Could not find our own binary: {error}")))?;
    let mut child = Command::new(executable)
        .arg("clipboard-clear")
        .arg("--after")
        .arg(seconds.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| BridgeError::new(format!("Could not schedule the clipboard clear: {error}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(secret.as_bytes());
    }
    // Deliberately not waited on: it outlives this command by design.
    Ok(())
}

/// Wait, then clear the clipboard — but only if it still holds our value.
///
/// Anything the user copied since is theirs, and wiping it would be a worse
/// surprise than a stale secret.
pub fn clear_later(secret: Zeroizing<String>, seconds: u64) -> Result<()> {
    std::thread::sleep(Duration::from_secs(seconds));

    let Ok(output) = Command::new("wl-paste").arg("--no-newline").output() else { return Ok(()) };
    if !output.status.success() {
        return Ok(());
    }
    let current = Zeroizing::new(String::from_utf8_lossy(&output.stdout).into_owned());
    if current.as_str() != secret.as_str() {
        return Ok(());
    }

    let _ = Command::new("wl-copy")
        .arg("--clear")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    Ok(())
}
