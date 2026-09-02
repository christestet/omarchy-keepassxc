//! One error type, carrying the state token the panel switches on.

use std::fmt;

/// A failure worth showing the user verbatim.
#[derive(Debug, Clone)]
pub struct BridgeError {
    pub message: String,
    /// What the panel should believe about the vault: `stopped`, `locked`,
    /// `unassociated`, `denied`, `empty`, `timeout`, or `error`.
    pub state: &'static str,
    /// KeePassXC's own error code, or 0 when the failure is ours.
    pub code: i64,
}

impl BridgeError {
    pub fn new(message: impl Into<String>) -> Self {
        Self { message: message.into(), state: "error", code: 0 }
    }

    pub fn with_state(message: impl Into<String>, state: &'static str) -> Self {
        Self { message: message.into(), state, code: 0 }
    }

    pub fn coded(message: impl Into<String>, state: &'static str, code: i64) -> Self {
        Self { message: message.into(), state, code }
    }
}

impl fmt::Display for BridgeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for BridgeError {}

impl From<std::io::Error> for BridgeError {
    fn from(error: std::io::Error) -> Self {
        BridgeError::new(error.to_string())
    }
}

pub type Result<T> = std::result::Result<T, BridgeError>;

impl From<serde_json::Error> for BridgeError {
    fn from(error: serde_json::Error) -> Self {
        BridgeError::new(error.to_string())
    }
}
