//! Starting or focusing the KeePassXC window.

use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde_json::{Value, json};

use crate::error::{BridgeError, Result};
use crate::state;

/// Launch KeePassXC, or focus the window if it is already up.
pub fn open(database: &str, plugin_dir: Option<PathBuf>) -> Result<Value> {
    let resolved = resolve_database(database, plugin_dir);
    if !resolved.is_empty() && !PathBuf::from(&resolved).is_file() {
        return Err(BridgeError::new(format!("Configured database not found: {resolved}")));
    }

    let launch = if resolved.is_empty() {
        "uwsm-app -- keepassxc".to_string()
    } else {
        format!("uwsm-app -- keepassxc {}", shell_quote(&resolved))
    };
    Command::new("omarchy-launch-or-focus")
        .arg("KeePassXC")
        .arg(&launch)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| {
            BridgeError::new(format!("omarchy-launch-or-focus is not available: {error}"))
        })?;
    Ok(json!({ "ok": true, "database": resolved }))
}

/// Database path from the widget setting, else the legacy `config` file.
pub fn resolve_database(explicit: &str, plugin_dir: Option<PathBuf>) -> String {
    let mut value = explicit.trim().to_string();
    if value.is_empty() {
        if let Some(contents) = plugin_dir
            .map(|dir| dir.join("config"))
            .and_then(|path| std::fs::read_to_string(path).ok())
        {
            for line in contents.lines() {
                if let Some((key, raw)) = line.split_once('=') {
                    if key.trim() == "database_path" {
                        value = raw.trim().to_string();
                    }
                }
            }
        }
    }
    if let Some(rest) = value.strip_prefix("~/") {
        return state::home_dir().join(rest).to_string_lossy().into_owned();
    }
    value
}

/// Quote a path for the single shell string `omarchy-launch-or-focus` takes.
pub fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// The plugin directory, derived from where this binary sits (`<plugin>/bin/`).
pub fn plugin_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().and_then(|bin| bin.parent()).map(PathBuf::from))
}
