//! What the bridge keeps between runs: an identity, and a few typed terms.
//!
//! Neither is secret — the association key stored here is the *public* half of
//! a keypair KeePassXC also holds, and the recent list is what the user typed
//! into the panel. No entry ever lands on disk.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::Result;

/// Longest recent-search list the panel is offered.
pub const MAX_RECENT: usize = 8;

/// The identity KeePassXC stores for this client, per database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Association {
    /// The name the user confirmed in KeePassXC's association dialog.
    pub id: String,
    /// Base64 public key, exactly as sent in `associate`.
    #[serde(rename = "idKey")]
    pub id_key: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct AssociationFile {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    associations: BTreeMap<String, Association>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct RecentFile {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    terms: Vec<String>,
}

pub fn state_dir() -> PathBuf {
    let root = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".local").join("state"));
    root.join("omarchy").join("keepassxc")
}

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/"))
}

pub fn associations_path() -> PathBuf {
    state_dir().join("associations.json")
}

pub fn recent_path() -> PathBuf {
    state_dir().join("recent.json")
}

/// Unreadable or corrupt state is not fatal: the panel simply asks the user to
/// connect again, which is recoverable, unlike refusing to start.
pub fn load_associations(path: &Path) -> BTreeMap<String, Association> {
    let Ok(raw) = fs::read_to_string(path) else { return BTreeMap::new() };
    serde_json::from_str::<AssociationFile>(&raw)
        .map(|file| file.associations)
        .unwrap_or_default()
}

pub fn save_associations(path: &Path, associations: &BTreeMap<String, Association>) -> Result<()> {
    let file = AssociationFile { version: 1, associations: associations.clone() };
    write_private_json(path, &serde_json::to_vec(&file)?)
}

pub fn load_recent(path: &Path) -> Vec<String> {
    let Ok(raw) = fs::read_to_string(path) else { return Vec::new() };
    let mut terms = serde_json::from_str::<RecentFile>(&raw)
        .map(|file| file.terms)
        .unwrap_or_default();
    terms.retain(|term| !term.is_empty());
    terms.truncate(MAX_RECENT);
    terms
}

pub fn save_recent(path: &Path, terms: &[String]) -> Result<()> {
    let file = RecentFile {
        version: 1,
        terms: terms.iter().take(MAX_RECENT).cloned().collect(),
    };
    write_private_json(path, &serde_json::to_vec(&file)?)
}

/// Move a term to the front of the recent list, without duplicating it.
pub fn remember_term(term: &str) -> Result<Vec<String>> {
    let path = recent_path();
    let mut terms = load_recent(&path);
    terms.retain(|value| value != term);
    terms.insert(0, term.to_string());
    terms.truncate(MAX_RECENT);
    save_recent(&path, &terms)?;
    Ok(terms)
}

pub fn forget_terms(term: &str, forget_all: bool) -> Result<Vec<String>> {
    let path = recent_path();
    let remaining: Vec<String> = if forget_all {
        Vec::new()
    } else {
        load_recent(&path).into_iter().filter(|value| value != term).collect()
    };
    save_recent(&path, &remaining)?;
    Ok(remaining)
}

/// Write-then-rename at mode 0600, so a crash cannot leave a half-written file
/// that would silently drop the association and re-prompt the user.
fn write_private_json(path: &Path, contents: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, std::os::unix::fs::PermissionsExt::from_mode(0o700));
    }
    let temporary = path.with_extension("tmp");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&temporary)?;
    file.write_all(contents)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temporary, path)?;
    Ok(())
}
