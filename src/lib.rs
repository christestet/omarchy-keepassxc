//! KeePassXC bridge for the Omarchy bar widget.
//!
//! The default path talks KeePassXC's browser-integration protocol, which means
//! the master password never reaches this process: KeePassXC holds the vault,
//! decides whether a request is allowed, and can revoke this client at any time
//! from Settings > Browser Integration.
//!
//! Secrets are deliberately short-lived. A search returns titles, usernames and
//! UUIDs but never a password; a copy re-fetches the entry, hands the value to
//! `wl-copy --sensitive` (so Omarchy's clipboard history skips it), and
//! schedules a clear. Nothing is cached on disk except the association
//! identity, which is a public key plus the name KeePassXC knows us by.
//!
//! The one exception is [`vault`], the opt-in title search: it needs the master
//! password, and says so everywhere it appears.

pub mod clipboard;
pub mod cli;
pub mod error;
pub mod launch;
pub mod protocol;
pub mod secret;
pub mod session;
pub mod state;
pub mod vault;

/// Payload schema version, so the panel can tell an old helper from a new one.
pub const VERSION: u32 = 2;
