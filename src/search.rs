//! One ranked result list, whatever the rows came from.
//!
//! The panel shows a single list, so the ordering has to be decided in one
//! place rather than per source: a `get-logins` hit and (later) a Secret
//! Service index hit describing the same entry must collapse into one row, and
//! the row the user reaches for has to come first regardless of which lookup
//! produced it.
//!
//! [`Row`] is deliberately a plain struct rather than a protocol reply: rows
//! from the index carry no password and no TOTP, and building them from a
//! sealed reply would be the only way to smuggle a secret in here. The only
//! constructor that touches a protocol entry goes through
//! [`session::entry_summary`](crate::session::entry_summary), which is the one
//! place that decides what a caller may see.

use serde_json::{Value, json};

/// Longest list handed to the panel; nobody picks row 51, and a URL matching
/// half the vault would hand the panel a list it has to hold, lay out, scroll.
pub const MAX_ENTRIES: usize = 50;

/// Which lookup produced a row. The panel may badge it; the ranking uses it
/// only to decide which of two rows for the same entry survives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// KeePassXC answered a `get-logins` for it.
    Protocol,
    /// It came out of the Secret Service index.
    Index,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Protocol => "protocol",
            Source::Index => "index",
        }
    }
}

/// One candidate entry, stripped to what the panel is allowed to see.
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub uuid: String,
    pub title: String,
    pub login: String,
    pub group: String,
    /// Only ever used for ranking — it is not shown, and not emitted.
    pub url: String,
    pub expired: bool,
    pub has_totp: bool,
    pub has_password: bool,
    pub source: Source,
}

impl Row {
    /// Build a row from one `get-logins` entry.
    ///
    /// The detour through `entry_summary` is the point: it is the single gate
    /// that drops the password, and going through it means a new field can
    /// never leak into the panel by being added here.
    pub fn from_protocol_entry(entry: &Value) -> Self {
        let summary = crate::session::entry_summary(entry);
        let text = |key: &str| {
            summary.get(key).and_then(Value::as_str).unwrap_or_default().to_string()
        };
        let flag = |key: &str| summary.get(key).and_then(Value::as_bool).unwrap_or(false);
        Self {
            uuid: text("uuid"),
            title: text("title"),
            login: text("login"),
            group: text("group"),
            // `get-logins` entries carry no URL of their own; the term matched
            // one, which is why the entry came back at all.
            url: String::new(),
            expired: flag("expired"),
            has_totp: flag("hasTotp"),
            has_password: flag("hasPassword"),
            source: Source::Protocol,
        }
    }

    pub fn to_value(&self) -> Value {
        json!({
            "uuid": self.uuid,
            "title": self.title,
            "login": self.login,
            "group": self.group,
            "expired": self.expired,
            "hasTotp": self.has_totp,
            "hasPassword": self.has_password,
            "source": self.source.as_str(),
        })
    }
}

/// Rank, deduplicate and cap. Returns the rows to show, and whether the cap
/// cut anything off.
///
/// Feed protocol rows first: ties keep their input order, and a duplicate UUID
/// resolves in favour of the protocol row because that one is known to be
/// fetchable and carries the TOTP flag the index cannot see.
pub fn rank(term: &str, rows: Vec<Row>) -> (Vec<Row>, bool) {
    let needle = term.trim().to_lowercase();
    let mut ranked = deduplicate(rows);
    // Stable, so rows that tier the same stay in the order they were fed.
    ranked.sort_by_key(|row| tier(&needle, row));
    let truncated = ranked.len() > MAX_ENTRIES;
    ranked.truncate(MAX_ENTRIES);
    (ranked, truncated)
}

/// Whether a row is an answer to the term at all.
///
/// Protocol rows never need this: KeePassXC already decided they match, on a
/// URL this process cannot see, which is why [`tier`] keeps them at the bottom
/// instead of dropping them. Index rows are the opposite — the whole vault is
/// in hand and nobody has filtered it — so they have to earn their place before
/// they are merged, or every search would come back with fifty rows.
pub fn matches(term: &str, row: &Row) -> bool {
    tier(&term.trim().to_lowercase(), row) < 4
}

/// Where the term hits, best first.
///
/// The last tier is not a mistake: KeePassXC matched a `get-logins` row on a
/// URL this process never sees, so a row that matches nothing textually is
/// still a real answer and is kept — sorted last rather than dropped.
fn tier(needle: &str, row: &Row) -> u8 {
    if needle.is_empty() {
        return 4;
    }
    let title = row.title.to_lowercase();
    if title == needle {
        0
    } else if title.starts_with(needle) {
        1
    } else if title.contains(needle) {
        2
    } else if [&row.login, &row.url, &row.group]
        .iter()
        .any(|field| field.to_lowercase().contains(needle))
    {
        3
    } else {
        4
    }
}

/// One row per entry, keeping the first position it appeared in.
///
/// A row with no UUID cannot be copied and cannot be compared, so it is passed
/// through untouched rather than collapsed with every other anonymous row.
fn deduplicate(rows: Vec<Row>) -> Vec<Row> {
    let mut kept: Vec<Row> = Vec::with_capacity(rows.len());
    for row in rows {
        if row.uuid.is_empty() {
            kept.push(row);
            continue;
        }
        match kept.iter().position(|seen| seen.uuid == row.uuid) {
            None => kept.push(row),
            Some(index) => {
                if kept[index].source == Source::Index && row.source == Source::Protocol {
                    kept[index] = row;
                }
            }
        }
    }
    kept
}
