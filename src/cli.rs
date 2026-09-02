//! Argument parsing.
//!
//! Hand-rolled rather than pulled from a crate: the grammar is a dozen fixed
//! shapes called by one caller, and a parser this small is easier to audit
//! than a dependency in a binary that touches a password manager.

use std::time::Duration;

use crate::error::{BridgeError, Result};

#[derive(Debug, PartialEq)]
pub enum Command {
    Status,
    /// The resident daemon. `watch` is kept as an alias so a panel that has
    /// not reloaded yet still starts something that streams state.
    Serve { interval: Duration },
    Associate,
    Search { term: String, remember: bool },
    Copy { term: String, uuid: String, field: String, clear_after: u64 },
    Lock,
    /// Ask KeePassXC to raise its own unlock dialog.
    Unlock,
    Autotype { term: String, delay: f64 },
    Generate { length: u32, special: bool, exclude_similar: bool, clear_after: u64 },
    Open { database: String },
    Forget { term: String, all: bool },
    /// Internal: the detached half of a timed clipboard clear.
    ClipboardClear { after: u64 },
}

const DEFAULT_CLEAR_AFTER: u64 = 25;
const DEFAULT_SERVE_INTERVAL: f64 = 3.0;

pub fn parse_arguments(arguments: &[String]) -> Result<Command> {
    let mut rest = arguments.iter().map(String::as_str);
    let command = rest.next().ok_or_else(|| BridgeError::new(usage()))?;
    let arguments: Vec<&str> = rest.collect();

    match command {
        "status" => Ok(Command::Status),
        "associate" => Ok(Command::Associate),
        "lock" => Ok(Command::Lock),
        "unlock" => Ok(Command::Unlock),
        "serve" | "watch" => {
            let interval = number(&arguments, "--interval")?.unwrap_or(DEFAULT_SERVE_INTERVAL);
            Ok(Command::Serve { interval: Duration::from_secs_f64(interval.clamp(0.5, 60.0)) })
        }
        "search" => Ok(Command::Search {
            term: positional(&arguments, "search <term>")?,
            remember: flag(&arguments, "--remember"),
        }),
        "copy" => Ok(Command::Copy {
            term: positional(&arguments, "copy <term> --uuid <uuid>")?,
            uuid: required_option(&arguments, "--uuid")?,
            field: field(&arguments)?,
            clear_after: clear_after(&arguments)?,
        }),
        "autotype" => Ok(Command::Autotype {
            term: positional(&arguments, "autotype <term>")?,
            delay: number(&arguments, "--delay")?.unwrap_or(0.25),
        }),
        "generate" => Ok(Command::Generate {
            length: number(&arguments, "--length")?.unwrap_or(20.0).clamp(8.0, 128.0) as u32,
            special: flag(&arguments, "--special"),
            exclude_similar: flag(&arguments, "--exclude-similar"),
            clear_after: clear_after(&arguments)?,
        }),
        "open" => Ok(Command::Open {
            database: option(&arguments, "--database").unwrap_or_default(),
        }),
        "forget" => Ok(Command::Forget {
            term: positional(&arguments, "forget <term>").unwrap_or_default(),
            all: flag(&arguments, "--all"),
        }),
        "clipboard-clear" => Ok(Command::ClipboardClear {
            after: number(&arguments, "--after")?.unwrap_or(DEFAULT_CLEAR_AFTER as f64) as u64,
        }),
        other => Err(BridgeError::new(format!("Unknown command {other}. {}", usage()))),
    }
}

fn usage() -> String {
    "Usage: keepassxc-bridge \
<status|serve|associate|search|copy|lock|unlock|autotype|generate|open|forget>"
        .to_string()
}

/// The first argument that is not a flag or a flag's value.
fn positional(arguments: &[&str], usage: &str) -> Result<String> {
    let mut skip_next = false;
    for value in arguments {
        if skip_next {
            skip_next = false;
            continue;
        }
        if let Some(name) = value.strip_prefix("--") {
            skip_next = takes_value(name);
            continue;
        }
        return Ok((*value).to_string());
    }
    Err(BridgeError::new(format!("Usage: keepassxc-bridge {usage}")))
}

fn takes_value(name: &str) -> bool {
    !matches!(name, "remember" | "special" | "exclude-similar" | "all")
}

fn flag(arguments: &[&str], name: &str) -> bool {
    arguments.iter().any(|value| *value == name)
}

fn option(arguments: &[&str], name: &str) -> Option<String> {
    let position = arguments.iter().position(|value| *value == name)?;
    arguments.get(position + 1).map(|value| (*value).to_string())
}

fn required_option(arguments: &[&str], name: &str) -> Result<String> {
    option(arguments, name).ok_or_else(|| BridgeError::new(format!("{name} is required")))
}

fn number(arguments: &[&str], name: &str) -> Result<Option<f64>> {
    match option(arguments, name) {
        None => Ok(None),
        Some(raw) => raw
            .parse::<f64>()
            .map(Some)
            .map_err(|_| BridgeError::new(format!("{name} needs a number, got {raw}"))),
    }
}

fn field(arguments: &[&str]) -> Result<String> {
    let value = option(arguments, "--field").unwrap_or_else(|| "password".to_string());
    match value.as_str() {
        "password" | "username" | "totp" => Ok(value),
        other => Err(BridgeError::new(format!(
            "--field must be password, username, or totp, got {other}"
        ))),
    }
}

fn clear_after(arguments: &[&str]) -> Result<u64> {
    Ok(number(arguments, "--clear-after")?
        .unwrap_or(DEFAULT_CLEAR_AFTER as f64)
        .clamp(0.0, 3600.0) as u64)
}
