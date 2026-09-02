//! A connection plus the association that authorizes requests on it.

use std::collections::BTreeMap;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use crypto_box::SecretKey;
use crypto_box::aead::OsRng;
use serde_json::{Value, json};

use crate::error::{BridgeError, Result};
use crate::protocol::{
    ACTION_TIMEOUT, ASSOCIATE_TIMEOUT, Connection, ENTRY_PATH_SCHEME, STATUS_TIMEOUT,
};
use crate::state::{self, Association};

/// How long an unlock request waits for an answer. Silence is the success
/// case, so this only has to be long enough for a *refusal* to come back.
pub const UNLOCK_TIMEOUT: Duration = Duration::from_secs(1);

/// The URL form that names an entry by UUID — how a hit that came from
/// somewhere other than `get-logins` is resolved back through the protocol.
pub const ENTRY_UUID_SCHEME: &str = "keepassxc://by-uuid/";

pub struct Session {
    pub connection: Connection,
    associations: BTreeMap<String, Association>,
    database_hash: Option<String>,
    verified: bool,
}

impl Session {
    pub fn open(timeout: Duration) -> Result<Self> {
        Ok(Self {
            connection: Connection::open(timeout)?,
            associations: state::load_associations(&state::associations_path()),
            database_hash: None,
            verified: false,
        })
    }

    pub fn database_hash(&mut self) -> Result<String> {
        if let Some(hash) = &self.database_hash {
            return Ok(hash.clone());
        }
        let body = self.connection.request("get-databasehash", json!({}))?;
        let hash = body.get("hash").and_then(Value::as_str).unwrap_or_default().to_string();
        self.database_hash = Some(hash.clone());
        Ok(hash)
    }

    pub fn association(&mut self) -> Result<Option<Association>> {
        let hash = self.database_hash()?;
        Ok(self.associations.get(&hash).cloned())
    }

    pub fn require_association(&mut self) -> Result<Association> {
        self.association()?.ok_or_else(|| {
            BridgeError::with_state(
                "Not connected to this database yet — run Connect first",
                "unassociated",
            )
        })
    }

    /// Ask KeePassXC whether it still accepts our stored association.
    pub fn verify(&mut self) -> Result<bool> {
        let Some(association) = self.association()? else { return Ok(false) };
        match self.connection.request("test-associate", association_key(&association)) {
            Ok(_) => {
                self.verified = true;
                Ok(true)
            }
            Err(error) if matches!(error.state, "unassociated" | "denied") => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Prove the association on *this* connection before asking for entries.
    ///
    /// KeePassXC tracks association per open socket, not per stored key: a
    /// connection that has not sent `test-associate` gets error 8 from
    /// `get-logins` even though the key in the database is perfectly good.
    /// Verified against 2.7.12 — without this, every search fails as
    /// "association failed" and the panel blames a connection that is fine.
    pub fn ensure_associated(&mut self) -> Result<Association> {
        let association = self.require_association()?;
        if !self.verified {
            self.connection.request("test-associate", association_key(&association))?;
            self.verified = true;
        }
        Ok(association)
    }

    /// Ask KeePassXC to store a new identity for this client.
    ///
    /// KeePassXC opens its own dialog here; the name the user confirms is what
    /// comes back and what Settings > Browser Integration lists afterwards.
    pub fn associate(&mut self) -> Result<Association> {
        self.connection.set_timeout(ASSOCIATE_TIMEOUT)?;
        let identity = SecretKey::generate(&mut OsRng);
        let id_key = BASE64.encode(identity.public_key().as_bytes());
        let body = self.connection.request(
            "associate",
            json!({ "key": self.connection.public_key_base64(), "idKey": id_key }),
        )?;

        let name = body
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .unwrap_or("Omarchy")
            .to_string();
        let association = Association { id: name, id_key };
        let hash = self.database_hash()?;
        self.associations.insert(hash, association.clone());
        state::save_associations(&state::associations_path(), &self.associations)?;
        self.verified = true;
        Ok(association)
    }

    /// Ask KeePassXC to raise its own unlock dialog.
    ///
    /// No password is handled here and none ever will be: the request is an
    /// ordinary `get-databasehash` carrying `triggerUnlock`, and KeePassXC
    /// prompts in its own window. Three outcomes are all successes — a hash
    /// (the database was open already), error 1 (locked, and the dialog is now
    /// up), or silence (the dialog is up and KeePassXC is waiting on the user,
    /// which is why the timeout here is a second rather than the usual four).
    pub fn request_unlock(&mut self) -> Result<Value> {
        self.connection.set_timeout(UNLOCK_TIMEOUT)?;
        self.database_hash = None;
        match self.connection.request_triggering_unlock("get-databasehash", json!({})) {
            Ok(_) => Ok(json!({ "ok": true, "state": "unlocked" })),
            Err(error) if matches!(error.state, "locked" | "timeout") => {
                // Whatever opens next is a different database as far as the
                // association goes, so nothing verified survives the prompt.
                self.verified = false;
                Ok(json!({ "ok": true, "state": "unlock-requested" }))
            }
            Err(error) => Err(error),
        }
    }

    /// Current vault state, re-read rather than remembered.
    ///
    /// The database hash changes across a lock/unlock cycle and when another
    /// database is opened, so nothing here may come from the cache
    /// `database_hash()` keeps for a single command.
    pub fn snapshot(&mut self) -> Result<Value> {
        self.connection.set_timeout(STATUS_TIMEOUT)?;
        self.database_hash = None;
        let hash = match self.connection.request("get-databasehash", json!({})) {
            Ok(body) => body.get("hash").and_then(Value::as_str).unwrap_or_default().to_string(),
            Err(error) if error.state == "locked" => {
                self.verified = false;
                return Ok(json!({
                    "ok": true,
                    "state": "locked",
                    "appVersion": self.connection.app_version(),
                    "associated": Value::Null,
                    "recent": state::load_recent(&state::recent_path()),
                }));
            }
            Err(error) => return Err(error),
        };

        if self.database_hash.as_deref() != Some(hash.as_str()) {
            self.verified = false;
        }
        self.database_hash = Some(hash.clone());

        let association = self.associations.get(&hash).cloned();
        let associated = match &association {
            Some(_) if self.verified => true,
            Some(_) => self.verify()?,
            None => false,
        };
        Ok(json!({
            "ok": true,
            "state": "unlocked",
            "appVersion": self.connection.app_version(),
            "associated": associated,
            "associationName": association.filter(|_| associated).map(|a| a.id).unwrap_or_default(),
            "databaseHash": hash,
            "recent": state::load_recent(&state::recent_path()),
        }))
    }

    fn logins(&mut self, url: &str) -> Result<Vec<Value>> {
        let association = self.ensure_associated()?;
        self.connection.set_timeout(ACTION_TIMEOUT)?;
        let body = self.connection.request(
            "get-logins",
            json!({
                "id": association.id,
                "url": url,
                "submitUrl": url,
                "keys": [association_key(&association)],
            }),
        );
        match body {
            Ok(body) => Ok(body
                .get("entries")
                .and_then(Value::as_array)
                .map(|entries| entries.iter().filter(|entry| entry.is_object()).cloned().collect())
                .unwrap_or_default()),
            Err(error) if error.state == "empty" => Ok(Vec::new()),
            Err(error) => Err(error),
        }
    }

    /// Every way KeePassXC lets a client name an entry, merged.
    ///
    /// A term without a scheme is looked up twice: as a site, and as an entry
    /// path. The second is the only handle on entries that carry no URL —
    /// KeePassXC matches `keepassxc://by-path/` against `Group/Title` exactly,
    /// and matches nothing at all against a title on its own.
    pub fn find(&mut self, term: &str) -> Result<Vec<Value>> {
        let mut seen = Vec::new();
        let mut uuids = Vec::new();
        for url in lookup_urls(term)? {
            for entry in self.logins(&url)? {
                let uuid = entry.get("uuid").and_then(Value::as_str).unwrap_or_default().to_string();
                if !uuids.contains(&uuid) {
                    uuids.push(uuid);
                    seen.push(entry);
                }
            }
        }
        Ok(seen)
    }

    pub fn totp(&mut self, uuid: &str) -> Result<String> {
        self.connection.set_timeout(ACTION_TIMEOUT)?;
        let body = self.connection.request("get-totp", json!({ "uuid": uuid }))?;
        Ok(body.get("totp").and_then(Value::as_str).unwrap_or_default().to_string())
    }
}

fn association_key(association: &Association) -> Value {
    json!({ "id": association.id, "key": association.id_key })
}

/// The URLs one typed term should be tried as.
pub fn lookup_urls(term: &str) -> Result<Vec<String>> {
    let value = term.trim();
    if value.is_empty() {
        return Err(BridgeError::new("No search term given"));
    }
    if value.contains("://") {
        return Ok(vec![value.to_string()]);
    }
    Ok(vec![
        format!("https://{}", value.trim_start_matches('/')),
        format!("{ENTRY_PATH_SCHEME}{}", value.trim_matches('/')),
    ])
}

/// Turn what a user types in the bar into something KeePassXC can match.
pub fn normalize_url(term: &str) -> Result<String> {
    Ok(lookup_urls(term)?.into_iter().next().unwrap_or_default())
}

/// Strip an entry down to what the widget may see: never the password.
pub fn entry_summary(entry: &Value) -> Value {
    let text = |key: &str| entry.get(key).and_then(Value::as_str).unwrap_or_default().to_string();
    json!({
        "uuid": text("uuid"),
        "title": text("name"),
        "login": text("login"),
        "group": text("group"),
        "expired": text("expired").eq_ignore_ascii_case("true"),
        "hasTotp": !text("totp").is_empty(),
        "hasPassword": !text("password").is_empty(),
    })
}

pub fn pick_entry(entries: &[Value], uuid: &str) -> Result<Value> {
    entries
        .iter()
        .find(|entry| entry.get("uuid").and_then(Value::as_str) == Some(uuid))
        .cloned()
        .ok_or_else(|| BridgeError::with_state("That entry is no longer in the database", "empty"))
}
