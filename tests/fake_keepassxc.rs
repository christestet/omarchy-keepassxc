//! A unix socket that answers like KeePassXC's browser integration.
//!
//! It encrypts and decrypts for real, so the tests cover the handshake, the
//! nonce handling, and the JSON framing rather than a mock of them — and it
//! enforces the rules the real thing enforces, notably that `get-logins` is
//! refused until `test-associate` has succeeded on the same connection.

#![allow(dead_code)]

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use crypto_box::aead::{Aead, OsRng};
use crypto_box::{Nonce, PublicKey, SalsaBox, SecretKey};
use serde_json::{Value, json};

pub const SOCKET_NAME: &str = "org.keepassxc.KeePassXC.BrowserServer";

pub struct FakeKeePassXC {
    pub directory: tempfile::TempDir,
    pub requests: Arc<Mutex<Vec<Value>>>,
    /// The unencrypted envelopes, kept apart from the decrypted requests:
    /// `triggerUnlock` rides out here, outside the sealed box, and a test that
    /// only saw the inner message could not tell whether it was sent.
    pub envelopes: Arc<Mutex<Vec<Value>>>,
    replies: Arc<Mutex<serde_json::Map<String, Value>>>,
}

impl FakeKeePassXC {
    pub fn start(replies: Value) -> Self {
        Self::with_options(replies, Vec::new(), true)
    }

    /// `notifications` are pushed before each reply, the way KeePassXC
    /// announces lock state on the same socket.
    pub fn with_options(replies: Value, notifications: Vec<String>, require_test_associate: bool) -> Self {
        // Anchored at /tmp rather than TMPDIR: a fixture that redirects
        // TMPDIR must not send the next fixture's temp dir inside its own.
        let directory = tempfile::Builder::new()
            .prefix("kpxc-fake")
            .tempdir_in("/tmp")
            .expect("temp dir");
        let path = directory.path().join(SOCKET_NAME);
        let listener = UnixListener::bind(&path).expect("bind fake socket");

        let requests = Arc::new(Mutex::new(Vec::new()));
        let envelopes = Arc::new(Mutex::new(Vec::new()));
        let table = Arc::new(Mutex::new(replies.as_object().cloned().unwrap_or_default()));

        let thread_requests = Arc::clone(&requests);
        let thread_envelopes = Arc::clone(&envelopes);
        let thread_table = Arc::clone(&table);
        std::thread::spawn(move || {
            let secret = SecretKey::generate(&mut OsRng);
            while let Ok((stream, _)) = listener.accept() {
                let requests = Arc::clone(&thread_requests);
                let envelopes = Arc::clone(&thread_envelopes);
                let table = Arc::clone(&thread_table);
                let secret = secret.clone();
                let notifications = notifications.clone();
                std::thread::spawn(move || {
                    serve(
                        stream,
                        secret,
                        requests,
                        envelopes,
                        table,
                        notifications,
                        require_test_associate,
                    );
                });
            }
        });

        Self { directory, requests, envelopes, replies: table }
    }

    pub fn socket_path(&self) -> PathBuf {
        self.directory.path().join(SOCKET_NAME)
    }

    /// Point the bridge at this fake by way of the environment it reads.
    pub fn export(&self) {
        unsafe { std::env::set_var("XDG_RUNTIME_DIR", self.directory.path()) };
    }

    pub fn set_reply(&self, action: &str, reply: Value) {
        self.replies.lock().unwrap().insert(action.to_string(), reply);
    }

    pub fn actions(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .map(|request| request["action"].as_str().unwrap_or_default().to_string())
            .collect()
    }

    /// Whether any envelope for `action` asked KeePassXC to unlock itself.
    pub fn triggered_unlock(&self, action: &str) -> bool {
        self.envelopes.lock().unwrap().iter().any(|envelope| {
            envelope["action"] == action && envelope["triggerUnlock"] == "true"
        })
    }

    pub fn urls(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|request| request["action"] == "get-logins")
            .map(|request| request["url"].as_str().unwrap_or_default().to_string())
            .collect()
    }
}

fn serve(
    mut stream: UnixStream,
    secret: SecretKey,
    requests: Arc<Mutex<Vec<Value>>>,
    envelopes: Arc<Mutex<Vec<Value>>>,
    replies: Arc<Mutex<serde_json::Map<String, Value>>>,
    notifications: Vec<String>,
    require_test_associate: bool,
) {
    let mut client_public: Option<PublicKey> = None;
    let mut associated = false;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 65536];

    loop {
        let read = match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(read) => read,
        };
        buffer.extend_from_slice(&chunk[..read]);

        loop {
            let mut iterator = serde_json::Deserializer::from_slice(&buffer).into_iter::<Value>();
            let Some(Ok(message)) = iterator.next() else { break };
            let offset = iterator.byte_offset();
            buffer.drain(..offset);

            let action = message["action"].as_str().unwrap_or_default().to_string();
            envelopes.lock().unwrap().push(message.clone());
            if action == "change-public-keys" {
                let raw = BASE64.decode(message["publicKey"].as_str().unwrap()).unwrap();
                let bytes: [u8; 32] = raw.try_into().unwrap();
                client_public = Some(PublicKey::from(bytes));
                let reply = json!({
                    "action": action,
                    "version": "2.7.12",
                    "publicKey": BASE64.encode(secret.public_key().as_bytes()),
                    "success": "true",
                    "nonce": message["nonce"].clone(),
                });
                let _ = stream.write_all(&serde_json::to_vec(&reply).unwrap());
                continue;
            }

            let sealer = SalsaBox::new(client_public.as_ref().unwrap(), &secret);
            let nonce_bytes = BASE64.decode(message["nonce"].as_str().unwrap()).unwrap();
            let sealed = BASE64.decode(message["message"].as_str().unwrap()).unwrap();
            let plain = sealer
                .decrypt(Nonce::from_slice(&nonce_bytes), sealed.as_slice())
                .expect("fake server could not decrypt");
            let inner: Value = serde_json::from_slice(&plain).unwrap();
            requests.lock().unwrap().push(inner.clone());

            if action == "test-associate" {
                associated = true;
            }
            // KeePassXC tracks association per connection: get-logins answers
            // with error 8 until test-associate has succeeded on this socket.
            if action == "get-logins" && require_test_associate && !associated {
                let reply = json!({
                    "action": action,
                    "errorCode": "8",
                    "error": "KeePassXC association failed, try again",
                });
                let _ = stream.write_all(&serde_json::to_vec(&reply).unwrap());
                continue;
            }

            let reply = replies
                .lock()
                .unwrap()
                .get(&action)
                .cloned()
                .unwrap_or_else(|| json!({ "success": "true" }));

            // A null reply is KeePassXC saying nothing at all, which is what a
            // client gets while an unlock dialog is up.
            if reply.is_null() {
                continue;
            }

            if reply.get("errorCode").is_some() {
                let mut error = reply.clone();
                error["action"] = json!(action);
                let _ = stream.write_all(&serde_json::to_vec(&error).unwrap());
                continue;
            }

            for name in &notifications {
                let push = json!({ "action": name, "nonce": BASE64.encode([0u8; 24]) });
                let _ = stream.write_all(&serde_json::to_vec(&push).unwrap());
            }

            // KeePassXC answers on the request nonce incremented by one.
            let mut reply_nonce = nonce_bytes.clone();
            for byte in reply_nonce.iter_mut().rev() {
                let (next, carried) = byte.overflowing_add(1);
                *byte = next;
                if !carried {
                    break;
                }
            }
            let sealed_reply = sealer
                .encrypt(Nonce::from_slice(&reply_nonce), serde_json::to_vec(&reply).unwrap().as_slice())
                .unwrap();
            let envelope = json!({
                "action": action,
                "message": BASE64.encode(&sealed_reply),
                "nonce": BASE64.encode(&reply_nonce),
            });
            let _ = stream.write_all(&serde_json::to_vec(&envelope).unwrap());
        }
    }
}
