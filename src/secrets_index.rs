//! A read-only index of KeePassXC's Secret Service collection.
//!
//! `get-logins` matches URLs and entry paths, never titles, so a browser-protocol
//! search for "bank" finds nothing at all. KeePassXC's FdoSecrets integration
//! publishes the same entries on the session bus with their titles attached, and
//! that is the only place a title lookup can come from without a master password
//! reaching this process.
//!
//! Nothing here reads a secret, and nothing here may start to. The Secret
//! Service API hands out passwords through `OpenSession` plus `GetSecret`, and
//! can be made to put a prompt in front of the user through `Unlock`; this
//! module calls none of the three. It reads properties — `Label` and the
//! attribute map, which KeePassXC fills with `Uuid`, `Path`, `Title`,
//! `UserName`, `URL` and `Notes`, and deliberately not the password (verified in
//! 2.7.12 `fdosecrets/objects/Item.cpp`). A locked collection is skipped rather
//! than unlocked, so indexing never raises a dialog.
//!
//! Enumeration runs only while KeePassXC itself owns `org.freedesktop.secrets`.
//! On most desktops gnome-keyring holds that name first, and its items are a
//! different vault: indexing them would put rows in the panel that the copy
//! path — which goes back through the browser protocol by UUID — could never
//! fetch. Owner detection is therefore a precondition, not a hint.
//!
//! Every failure degrades to an empty index rather than an error. A search that
//! falls back to protocol hits is worth more than a search that fails, and what
//! went wrong surfaces in `status.secretService`, which is where the panel
//! learns how to explain itself.

use std::collections::BTreeMap;
use std::sync::mpsc;
use std::time::Duration;

use serde_json::{Value as Json, json};
use zbus::blocking::{Connection, Proxy, fdo};
use zbus::names::InterfaceName;
use zbus::zvariant::{OwnedObjectPath, Value};

use crate::search::{Row, Source};

const SECRETS: &str = "org.freedesktop.secrets";
const SERVICE_PATH: &str = "/org/freedesktop/secrets";
const SERVICE_INTERFACE: &str = "org.freedesktop.Secret.Service";
const COLLECTION_INTERFACE: &str = "org.freedesktop.Secret.Collection";
const ITEM_INTERFACE: &str = "org.freedesktop.Secret.Item";

/// The owner tokens the panel switches on. Anything else is a process name,
/// reported verbatim so a user can see who took the name.
const KEEPASSXC: &str = "keepassxc";
const GNOME_KEYRING: &str = "gnome-keyring";
/// Nobody provides the service.
const NONE: &str = "none";
/// There was no bus to ask, or it did not answer — which is not the same as
/// the name being free, and must not read as "KeePassXC could take it".
const UNKNOWN: &str = "unknown";
/// Someone owns it and would not say who.
const OTHER: &str = "other";

/// Longest a full enumeration may take. One property read per item on a local
/// bus is sub-millisecond, so this only ever fires on a wedged provider — and
/// then the daemon must keep its state stream running regardless.
const SCAN_TIMEOUT: Duration = Duration::from_secs(10);
/// Owner detection is two round trips on the bus daemon itself, which is never
/// the thing that hangs; a `status` call waits on this, so it stays short.
const OWNER_TIMEOUT: Duration = Duration::from_secs(2);

/// Most rows ever held. The item list comes from another process, and a
/// resident daemon does not get to grow with it.
const MAX_INDEXED: usize = 5_000;

/// One enumeration attempt: what it found, and who it asked.
#[derive(Debug, Clone)]
pub struct Index {
    /// Who owns `org.freedesktop.secrets` right now.
    pub owner: String,
    /// The rows, empty whenever there was nothing this process may read.
    pub rows: Vec<Row>,
    /// Set only when KeePassXC owned the name and the enumeration still failed.
    /// A missing provider is not an error; a broken one is.
    pub error: Option<String>,
    /// Whether an enumeration actually completed. Distinguishes "an empty
    /// vault" from "never looked", which is the difference between reporting
    /// `0` and reporting `null`.
    pub scanned: bool,
}

impl Default for Index {
    fn default() -> Self {
        Self { owner: UNKNOWN.to_string(), rows: Vec::new(), error: None, scanned: false }
    }
}

impl Index {
    fn owned_by(owner: String) -> Self {
        Self { owner, ..Self::default() }
    }

    /// Entry count, or null when no enumeration has run. The panel shows this
    /// verbatim, so guessing zero would be a lie about a vault nobody read.
    pub fn indexed(&self) -> Json {
        if self.scanned { json!(self.rows.len()) } else { Json::Null }
    }

    /// The `status.secretService` object.
    pub fn to_status(&self) -> Json {
        json!({ "owner": self.owner, "indexed": self.indexed() })
    }

    /// The `reindex` reply. A provider that answered badly is worth saying out
    /// loud; a provider that is simply somebody else is not a failure.
    pub fn to_reply(&self) -> Json {
        match &self.error {
            Some(message) => json!({
                "ok": false,
                "state": "error",
                "error": message,
                "owner": self.owner,
                "indexed": Json::Null,
            }),
            None => json!({ "ok": true, "owner": self.owner, "indexed": self.indexed() }),
        }
    }
}

/// Who owns `org.freedesktop.secrets`, without reading anything from it.
///
/// This is the whole Secret Service story on the direct CLI path: there is no
/// index without the daemon, so a one-shot `status` reports the owner and a
/// null count rather than paying for an enumeration it would then throw away.
pub fn owner() -> String {
    within(OWNER_TIMEOUT, || match Connection::session() {
        Ok(connection) => owner_on(&connection),
        Err(_) => UNKNOWN.to_string(),
    })
    .unwrap_or_else(|| UNKNOWN.to_string())
}

/// Detect the owner and, if it is KeePassXC, read every unlocked item.
///
/// Bounded as a whole: a provider that stops answering mid-enumeration costs a
/// stale index and a detached thread, never a stuck daemon.
pub fn scan() -> Index {
    within(SCAN_TIMEOUT, scan_now).unwrap_or_else(|| Index {
        error: Some("The Secret Service provider did not answer in time".to_string()),
        ..Index::default()
    })
}

fn scan_now() -> Index {
    // A fresh connection per scan, on purpose: the owner may have changed since
    // the last one, and a cached connection to a departed provider is exactly
    // the case that hangs.
    let Ok(connection) = Connection::session() else { return Index::default() };
    let owner = owner_on(&connection);
    if owner != KEEPASSXC {
        return Index::owned_by(owner);
    }
    match enumerate(&connection) {
        Ok(rows) => Index { owner, rows, error: None, scanned: true },
        Err(error) => Index { owner, error: Some(error.to_string()), ..Index::default() },
    }
}

/// Ask the bus who holds the name, then ask the kernel what that connection is.
///
/// The process name is the robust half. A collection label is chosen by the
/// user and a bus name says nothing about the implementation, but the peer
/// credentials behind the connection are the bus daemon's own answer, and only
/// the real KeePassXC can be the process this resolves to.
fn owner_on(connection: &Connection) -> String {
    let Ok(bus) = fdo::DBusProxy::new(connection) else { return UNKNOWN.to_string() };
    let Ok(name) = SECRETS.try_into() else { return UNKNOWN.to_string() };
    // NameHasNoOwner is the ordinary answer on a desktop with no keyring.
    let Ok(unique) = bus.get_name_owner(name) else { return NONE.to_string() };
    let Ok(unique) = unique.as_str().try_into() else { return OTHER.to_string() };
    let Ok(pid) = bus.get_connection_unix_process_id(unique) else { return OTHER.to_string() };

    let command = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
    let command = command.trim();
    if command.contains(KEEPASSXC) {
        KEEPASSXC.to_string()
    } else if command.contains(GNOME_KEYRING) {
        GNOME_KEYRING.to_string()
    } else if command.is_empty() {
        OTHER.to_string()
    } else {
        command.to_string()
    }
}

/// Every item of every unlocked collection, as rows.
///
/// Only the service's own `Collections` property can fail the whole scan: a
/// single collection or item that will not answer is skipped, because one
/// unreadable entry is not a reason to lose the rest of the vault.
fn enumerate(connection: &Connection) -> zbus::Result<Vec<Row>> {
    let service = Proxy::new(connection, SECRETS, SERVICE_PATH, SERVICE_INTERFACE)?;
    let collections: Vec<OwnedObjectPath> = service.get_property("Collections")?;

    let mut rows = Vec::new();
    for collection in &collections {
        let Ok(proxy) =
            Proxy::new(connection, SECRETS, collection.as_str(), COLLECTION_INTERFACE)
        else {
            continue;
        };
        // Unreadable counts as locked. Nothing here may call `Unlock`, so a
        // collection this process cannot see stays unseen.
        if proxy.get_property::<bool>("Locked").unwrap_or(true) {
            continue;
        }
        let Ok(items) = proxy.get_property::<Vec<OwnedObjectPath>>("Items") else { continue };
        for item in &items {
            if rows.len() >= MAX_INDEXED {
                return Ok(rows);
            }
            if let Some(row) = read_item(connection, item.as_str()) {
                rows.push(row);
            }
        }
    }
    Ok(rows)
}

/// One item, read as properties.
///
/// `GetAll` on the item interface is one round trip for the label and the
/// attribute map together, and it is a property read: the secret lives behind
/// `GetSecret`, which this never calls.
fn read_item(connection: &Connection, path: &str) -> Option<Row> {
    let properties = fdo::PropertiesProxy::builder(connection)
        .destination(SECRETS)
        .ok()?
        .path(path)
        .ok()?
        .build()
        .ok()?;
    let all = properties.get_all(InterfaceName::try_from(ITEM_INTERFACE).ok()?).ok()?;

    let label = all.get("Label").and_then(|value| text(value)).unwrap_or_default();
    let attributes = all.get("Attributes").map(|value| attributes(value)).unwrap_or_default();
    row_from_attributes(&attributes, label)
}

/// Turn one item's attributes into a row the panel can act on.
///
/// The UUID is required and not defaulted: copying an index hit re-fetches the
/// entry over the browser protocol as `keepassxc://by-uuid/<uuid>`, so a row
/// without one is a row that would fail the moment it was chosen. KeePassXC
/// writes the UUID as hex without dashes here, which is the same form
/// `get-logins` prints — that is what lets the two sources deduplicate.
///
/// `Title` is preferred over `Label` because the label is the item's display
/// name and may be decorated; both come from the same entry.
pub fn row_from_attributes(attributes: &BTreeMap<String, String>, label: &str) -> Option<Row> {
    let value = |key: &str| attributes.get(key).map(String::as_str).unwrap_or_default().trim();
    let uuid = value("Uuid");
    if uuid.is_empty() {
        return None;
    }
    let title = match value("Title") {
        "" => label.trim(),
        title => title,
    };
    Some(Row {
        uuid: uuid.to_string(),
        title: title.to_string(),
        login: value("UserName").to_string(),
        group: group_of(value("Path")),
        url: value("URL").to_string(),
        // The Secret Service exposes no expiry, and asking for a TOTP would be
        // asking for a secret. Both stay false rather than guessed; a copy goes
        // through the protocol, which knows the truth.
        expired: false,
        has_totp: false,
        // KeePassXC publishes only entries, and an entry has a password field.
        has_password: true,
        source: Source::Index,
    })
}

/// The group an entry sits in, from KeePassXC's `Path` attribute.
///
/// `Path` is the entry's full path — group segments joined with `/` and the
/// entry's own title as the last one — so the group is everything before the
/// final separator. An entry directly in the root group has a path with no
/// separator at all, and its group is empty rather than the leaf repeated.
/// A leading `/` is tolerated; KeePassXC 2.7.12 does not write one, but the
/// attribute comes from another process and is not this module's to trust.
pub fn group_of(path: &str) -> String {
    let path = path.trim().trim_start_matches('/');
    match path.rsplit_once('/') {
        Some((group, _leaf)) => group.trim_end_matches('/').to_string(),
        None => String::new(),
    }
}

/// The `a{ss}` attribute map, keeping only the string pairs. Anything else on
/// the wire is a provider this module does not recognise, and is dropped rather
/// than coerced.
fn attributes(value: &Value<'_>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if let Value::Dict(dict) = value {
        for (key, value) in dict.iter() {
            if let (Some(key), Some(value)) = (text(key), text(value)) {
                map.insert(key.to_string(), value.to_string());
            }
        }
    }
    map
}

fn text<'a>(value: &'a Value<'_>) -> Option<&'a str> {
    match value {
        Value::Str(text) => Some(text.as_str()),
        _ => None,
    }
}

/// Run `work` with a deadline, on a thread of its own.
///
/// zbus's blocking calls wait for a reply with no bound of their own, so the
/// bound has to be here. A worker that overruns is abandoned rather than
/// killed: it holds nothing but its own connection, and it cannot outlive the
/// process.
fn within<T: Send + 'static>(
    budget: Duration,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(work());
    });
    receiver.recv_timeout(budget).ok()
}
