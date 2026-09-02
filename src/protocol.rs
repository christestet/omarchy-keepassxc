//! The KeePassXC browser-integration protocol, client side.
//!
//! One socket, one X25519 keypair per connection, every message after the
//! handshake sealed in a NaCl box. This is the same protocol `keepassxc-proxy`
//! speaks for the browser extension, which is what keeps the master password
//! out of this process: KeePassXC holds the vault and answers, or refuses.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use crypto_box::aead::{Aead, AeadCore, OsRng};
use crypto_box::{Nonce, PublicKey, SalsaBox, SecretKey};
use serde_json::{Value, json};

use crate::error::{BridgeError, Result};

pub const SOCKET_NAME: &str = "org.keepassxc.KeePassXC.BrowserServer";
pub const ENTRY_PATH_SCHEME: &str = "keepassxc://by-path/";

pub const STATUS_TIMEOUT: Duration = Duration::from_secs(4);
pub const ACTION_TIMEOUT: Duration = Duration::from_secs(60);
pub const ASSOCIATE_TIMEOUT: Duration = Duration::from_secs(180);

const NONCE_SIZE: usize = 24;
const MAX_READ_BYTES: usize = 4 * 1024 * 1024;

// KeePassXC's BrowserAction error codes. Only the ones this client can provoke
// are named; anything else falls through with the message KeePassXC sent.
// 8 and 15 were confirmed against 2.7.12 rather than read off a header — an
// off-by-one here turns "no matching entry" into a scary "association failed".
const ERROR_DATABASE_NOT_OPENED: i64 = 1;
const ERROR_ACTION_DENIED: i64 = 6;
const ERROR_ASSOCIATION_FAILED: i64 = 8;
const ERROR_ENCRYPTION_KEY_UNRECOGNIZED: i64 = 10;
const ERROR_NO_URL_PROVIDED: i64 = 14;
const ERROR_NO_LOGINS_FOUND: i64 = 15;
const ERROR_ACCESS_TO_ALL_ENTRIES_DENIED: i64 = 19;

/// Where KeePassXC may have put its socket, most specific first.
pub fn socket_candidates() -> Vec<PathBuf> {
    let mut directories = Vec::new();
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") {
        let runtime = PathBuf::from(runtime);
        directories.push(runtime.join("app").join("org.keepassxc.KeePassXC"));
        directories.push(runtime);
    }
    directories.push(PathBuf::from(
        std::env::var("TMPDIR").unwrap_or_else(|_| "/tmp".to_string()),
    ));
    directories.into_iter().map(|directory| directory.join(SOCKET_NAME)).collect()
}

pub fn find_socket() -> Option<PathBuf> {
    socket_candidates().into_iter().find(|candidate| candidate.exists())
}

fn not_running() -> BridgeError {
    BridgeError::with_state(
        "KeePassXC is not running, or browser integration is disabled",
        "stopped",
    )
}

/// One request/response session with KeePassXC's browser socket.
pub struct Connection {
    stream: UnixStream,
    buffer: Vec<u8>,
    secret: SecretKey,
    public: PublicKey,
    server_public: Option<PublicKey>,
    client_id: String,
    app_version: String,
    timeout: Duration,
}

impl Connection {
    pub fn open(timeout: Duration) -> Result<Self> {
        let path = find_socket().ok_or_else(not_running)?;
        // A socket file left behind by a crashed KeePassXC looks identical to a
        // live one until the connect fails, so report it as stopped rather than
        // as a broken bridge.
        let stream = UnixStream::connect(&path).map_err(|_| not_running())?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;

        let secret = SecretKey::generate(&mut OsRng);
        let public = secret.public_key();
        let mut client_id = [0u8; NONCE_SIZE];
        fill_random(&mut client_id);

        let mut connection = Self {
            stream,
            buffer: Vec::new(),
            secret,
            public,
            server_public: None,
            client_id: BASE64.encode(client_id),
            app_version: String::new(),
            timeout,
        };
        connection.exchange_keys()?;
        Ok(connection)
    }

    pub fn app_version(&self) -> &str {
        &self.app_version
    }

    pub fn public_key_base64(&self) -> String {
        BASE64.encode(self.public.as_bytes())
    }

    pub fn set_timeout(&mut self, timeout: Duration) -> Result<()> {
        self.timeout = timeout;
        self.stream.set_read_timeout(Some(timeout))?;
        Ok(())
    }

    fn send(&mut self, message: &Value) -> Result<()> {
        let encoded = serde_json::to_vec(message)?;
        self.stream
            .write_all(&encoded)
            .map_err(|error| BridgeError::new(format!("Could not talk to KeePassXC: {error}")))
    }

    /// Read the next reply for `expected_action`.
    ///
    /// KeePassXC also pushes unsolicited `database-locked` / `database-unlocked`
    /// notifications down the same socket, so anything that is not the reply we
    /// asked for is skipped rather than mistaken for one.
    fn receive(&mut self, expected_action: &str) -> Result<Value> {
        let deadline = Instant::now() + self.timeout;
        loop {
            if let Some(value) = self.take_message()? {
                if value.get("action").and_then(Value::as_str) == Some(expected_action) {
                    return Ok(value);
                }
                continue;
            }
            if Instant::now() > deadline {
                return Err(BridgeError::with_state("KeePassXC did not answer in time", "timeout"));
            }
            self.fill()?;
        }
    }

    /// Pull one complete JSON value out of the buffer, if there is one.
    fn take_message(&mut self) -> Result<Option<Value>> {
        if self.buffer.is_empty() {
            return Ok(None);
        }
        let mut stream = serde_json::Deserializer::from_slice(&self.buffer).into_iter::<Value>();
        match stream.next() {
            Some(Ok(value)) => {
                let offset = stream.byte_offset();
                self.buffer.drain(..offset);
                Ok(Some(value))
            }
            Some(Err(error)) if error.is_eof() => Ok(None),
            Some(Err(error)) => Err(BridgeError::new(format!("KeePassXC sent malformed JSON: {error}"))),
            None => Ok(None),
        }
    }

    fn fill(&mut self) -> Result<()> {
        let mut chunk = [0u8; 65536];
        match self.stream.read(&mut chunk) {
            Ok(0) => Err(BridgeError::with_state("KeePassXC closed the connection", "stopped")),
            Ok(read) => {
                if self.buffer.len() + read > MAX_READ_BYTES {
                    return Err(BridgeError::new("KeePassXC sent an implausibly large reply"));
                }
                self.buffer.extend_from_slice(&chunk[..read]);
                Ok(())
            }
            Err(error) if is_timeout(&error) => {
                Err(BridgeError::with_state("KeePassXC did not answer in time", "timeout"))
            }
            Err(error) => Err(BridgeError::new(format!("Could not talk to KeePassXC: {error}"))),
        }
    }

    /// Block until KeePassXC pushes something, or `timeout` elapses.
    ///
    /// KeePassXC announces `database-locked` / `database-unlocked` on the same
    /// socket, which is what makes the bar icon flip the moment the vault does.
    /// The result only says whether something arrived — the caller re-reads the
    /// state either way, so a missed notification costs latency, never
    /// correctness.
    pub fn wait_for_push(&mut self, timeout: Duration) -> Result<bool> {
        self.stream.set_read_timeout(Some(timeout))?;
        let result = match self.fill() {
            Ok(()) => Ok(true),
            Err(error) if error.state == "timeout" => Ok(false),
            Err(error) => Err(error),
        };
        self.stream.set_read_timeout(Some(self.timeout))?;
        result
    }

    fn exchange_keys(&mut self) -> Result<()> {
        let mut nonce = [0u8; NONCE_SIZE];
        fill_random(&mut nonce);
        let action = "change-public-keys";
        self.send(&json!({
            "action": action,
            "publicKey": self.public_key_base64(),
            "nonce": BASE64.encode(nonce),
            "clientID": self.client_id,
        }))?;

        let reply = self.receive(action)?;
        raise_for_error(&reply)?;

        let encoded = reply
            .get("publicKey")
            .and_then(Value::as_str)
            .ok_or_else(|| BridgeError::new("KeePassXC refused the key exchange"))?;
        let bytes: [u8; 32] = decode_base64(encoded)?
            .try_into()
            .map_err(|_| BridgeError::new("KeePassXC sent an unusable public key"))?;
        self.server_public = Some(PublicKey::from(bytes));
        self.app_version = reply
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        Ok(())
    }

    fn sealer(&self) -> Result<SalsaBox> {
        let server = self
            .server_public
            .as_ref()
            .ok_or_else(|| BridgeError::new("Key exchange has not happened yet"))?;
        Ok(SalsaBox::new(server, &self.secret))
    }

    /// Send one encrypted request and return the decrypted reply body.
    pub fn request(&mut self, action: &str, payload: Value) -> Result<Value> {
        self.dispatch(action, payload, false)
    }

    /// The same request, with `triggerUnlock` set on the envelope.
    ///
    /// The flag rides *outside* the sealed box on purpose:
    /// `BrowserAction::processClientMessage()` reads `"triggerUnlock"` off the
    /// unencrypted envelope of any message and raises KeePassXC's own unlock
    /// dialog before handling the action (verified in 2.7.12). That is the
    /// whole trick behind native unlocking — the prompt is KeePassXC's own
    /// window, so the master password still never comes near this process.
    pub fn request_triggering_unlock(&mut self, action: &str, payload: Value) -> Result<Value> {
        self.dispatch(action, payload, true)
    }

    fn dispatch(&mut self, action: &str, payload: Value, trigger_unlock: bool) -> Result<Value> {
        let mut inner = json!({ "action": action });
        if let (Some(target), Some(source)) = (inner.as_object_mut(), payload.as_object()) {
            for (key, value) in source {
                target.insert(key.clone(), value.clone());
            }
        }

        let sealer = self.sealer()?;
        let nonce = SalsaBox::generate_nonce(&mut OsRng);
        let sealed = sealer
            .encrypt(&nonce, serde_json::to_vec(&inner)?.as_slice())
            .map_err(|_| BridgeError::new("Could not encrypt the request"))?;

        let mut envelope = json!({
            "action": action,
            "message": BASE64.encode(&sealed),
            "nonce": BASE64.encode(nonce.as_slice()),
            "clientID": self.client_id,
        });
        if trigger_unlock {
            // KeePassXC compares this against the *string* "true"; a JSON bool
            // is read as an empty QString and silently does nothing.
            envelope["triggerUnlock"] = json!("true");
        }
        self.send(&envelope)?;

        let reply = self.receive(action)?;
        raise_for_error(&reply)?;

        let message = reply
            .get("message")
            .and_then(Value::as_str)
            .ok_or_else(|| BridgeError::new(format!("KeePassXC sent an unreadable reply to {action}")))?;
        let reply_nonce = reply
            .get("nonce")
            .and_then(Value::as_str)
            .ok_or_else(|| BridgeError::new(format!("KeePassXC sent an unreadable reply to {action}")))?;

        let nonce_bytes = decode_base64(reply_nonce)?;
        if nonce_bytes.len() != NONCE_SIZE {
            return Err(BridgeError::new("KeePassXC sent an unusable nonce"));
        }
        let plain = sealer
            .decrypt(Nonce::from_slice(&nonce_bytes), decode_base64(message)?.as_slice())
            .map_err(|_| BridgeError::new(format!("Could not decrypt the reply to {action}")))?;

        let body: Value = serde_json::from_slice(&plain)?;
        if !body.is_object() {
            return Err(BridgeError::new(format!("KeePassXC sent an unexpected reply to {action}")));
        }
        raise_for_error(&body)?;
        Ok(body)
    }
}

fn is_timeout(error: &std::io::Error) -> bool {
    matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
}

pub fn decode_base64(value: &str) -> Result<Vec<u8>> {
    BASE64
        .decode(value)
        .map_err(|error| BridgeError::new(format!("KeePassXC sent malformed base64: {error}")))
}

fn fill_random(target: &mut [u8]) {
    use crypto_box::aead::rand_core::RngCore;
    OsRng.fill_bytes(target);
}

/// Turn KeePassXC's error replies into states the panel can act on.
pub fn raise_for_error(message: &Value) -> Result<()> {
    let failed = message.get("errorCode").is_some()
        || matches!(message.get("success"), Some(Value::String(text)) if text == "false")
        || matches!(message.get("success"), Some(Value::Bool(false)));
    if !failed {
        return Ok(());
    }

    let code = match message.get("errorCode") {
        Some(Value::String(text)) => text.parse::<i64>().unwrap_or(0),
        Some(Value::Number(number)) => number.as_i64().unwrap_or(0),
        _ => 0,
    };
    let text = message.get("error").and_then(Value::as_str).unwrap_or("").trim().to_string();

    Err(match code {
        ERROR_DATABASE_NOT_OPENED => BridgeError::coded("The database is locked", "locked", code),
        ERROR_ASSOCIATION_FAILED | ERROR_ENCRYPTION_KEY_UNRECOGNIZED => {
            BridgeError::coded("KeePassXC does not know this client yet", "unassociated", code)
        }
        ERROR_ACTION_DENIED | ERROR_ACCESS_TO_ALL_ENTRIES_DENIED => {
            BridgeError::coded("KeePassXC denied the request", "denied", code)
        }
        ERROR_NO_URL_PROVIDED => BridgeError::coded("No search term given", "error", code),
        ERROR_NO_LOGINS_FOUND => BridgeError::coded("No matching entries", "empty", code),
        _ if text.is_empty() => BridgeError::new("KeePassXC reported a failure"),
        _ => BridgeError::coded(text, "error", code),
    })
}
