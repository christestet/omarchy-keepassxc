//! Opt-in title search, backed by `keepassxc-cli` and a held passphrase.
//!
//! The browser protocol cannot find an entry that has no URL — KeePassXC only
//! matches URLs, additional URLs, and exact entry paths. For a vault whose
//! entries carry titles and nothing else, that leaves the database file, and
//! the database file needs the master password.
//!
//! So this is deliberately the *other* trust model, and it is off by default.
//! An agent holds the passphrase in a locked, wiped buffer for as long as the
//! user allows, answers searches from an index of entry paths, and shells out
//! to `keepassxc-cli` for a value only when something is actually copied. The
//! index holds paths — no passwords, no usernames, nothing that could be read
//! out of it.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::error::{BridgeError, Result};
use crate::secret::SecretBuffer;

/// How long a `keepassxc-cli` call may take. Argon2 is meant to be slow, and a
/// hardened database can legitimately take seconds.
const CLI_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest result list handed to the panel; nobody picks row 51.
const MAX_RESULTS: usize = 50;

pub fn socket_path() -> PathBuf {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    runtime.join("omarchy-keepassxc").join("vault.sock")
}

// --- client side ----------------------------------------------------------

/// Ask the running agent something. Absence of an agent is a normal answer,
/// not an error: it means "locked".
pub fn ask(request: Value) -> Result<Value> {
    let path = socket_path();
    let Ok(stream) = UnixStream::connect(&path) else {
        return Ok(json!({ "ok": true, "state": "locked", "entries": [] }));
    };
    stream.set_read_timeout(Some(CLI_TIMEOUT + Duration::from_secs(5)))?;
    let mut stream = stream;
    stream.write_all(serde_json::to_vec(&request)?.as_slice())?;
    stream.write_all(b"\n")?;
    stream.flush()?;

    let mut reply = String::new();
    BufReader::new(&stream).read_line(&mut reply)?;
    if reply.trim().is_empty() {
        return Err(BridgeError::new("The vault agent closed without answering"));
    }
    Ok(serde_json::from_str(reply.trim())?)
}

pub fn is_running() -> bool {
    UnixStream::connect(socket_path()).is_ok()
}

// --- agent side -----------------------------------------------------------

struct Vault {
    database: PathBuf,
    key_file: Option<PathBuf>,
    passphrase: SecretBuffer,
    /// Entry paths only — `Group/Title`, never a value.
    index: Vec<String>,
}

impl Vault {
    fn cli(&self, arguments: &[&str]) -> Result<Zeroizing<String>> {
        let mut command = Command::new("keepassxc-cli");
        command.args(arguments);
        if let Some(key_file) = &self.key_file {
            command.arg("--key-file").arg(key_file);
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| BridgeError::new(format!("keepassxc-cli could not start: {error}")))?;

        child
            .stdin
            .take()
            .ok_or_else(|| BridgeError::new("keepassxc-cli took no input"))?
            .write_all(self.passphrase.as_bytes())
            .and_then(|()| Ok(()))
            .map_err(|error| BridgeError::new(format!("keepassxc-cli refused the passphrase: {error}")))?;

        let output = child
            .wait_with_output()
            .map_err(|error| BridgeError::new(format!("keepassxc-cli failed: {error}")))?;
        if !output.status.success() {
            let message = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(BridgeError::with_state(
                if message.is_empty() { "keepassxc-cli failed".to_string() } else { message },
                "denied",
            ));
        }
        Ok(Zeroizing::new(String::from_utf8_lossy(&output.stdout).into_owned()))
    }

    /// One pass over the database to learn what is in it. Groups end in `/`
    /// and are dropped; what remains is every entry's full path.
    fn build_index(&mut self) -> Result<()> {
        let database = self.database.to_string_lossy().into_owned();
        let listing = self.cli(&["ls", "-q", "-R", "-f", &database])?;
        self.index = listing
            .lines()
            .map(str::trim_end)
            .filter(|line| !line.is_empty() && !line.ends_with('/'))
            .map(str::to_string)
            .collect();
        Ok(())
    }

    /// Rank by where the term hits: a title beats a group name, and a prefix
    /// beats a hit in the middle.
    fn search(&self, term: &str) -> Vec<Value> {
        let needle = term.trim().to_lowercase();
        if needle.is_empty() {
            return Vec::new();
        }
        let mut hits: Vec<(u8, &String)> = self
            .index
            .iter()
            .filter_map(|path| {
                let lowered = path.to_lowercase();
                let title = lowered.rsplit('/').next().unwrap_or(&lowered).to_string();
                if title.starts_with(&needle) {
                    Some((0, path))
                } else if title.contains(&needle) {
                    Some((1, path))
                } else if lowered.contains(&needle) {
                    Some((2, path))
                } else {
                    None
                }
            })
            .collect();
        hits.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(right.1)));
        hits.truncate(MAX_RESULTS);
        hits.into_iter()
            .map(|(_, path)| {
                let (group, title) = match path.rsplit_once('/') {
                    Some((group, title)) => (group.to_string(), title.to_string()),
                    None => (String::new(), path.clone()),
                };
                json!({
                    "uuid": path,
                    "path": path,
                    "title": title,
                    "login": "",
                    "group": group,
                    "expired": false,
                    "hasTotp": false,
                    "hasPassword": true,
                    "source": "cli",
                })
            })
            .collect()
    }

    fn value(&self, path: &str, field: &str) -> Result<Zeroizing<String>> {
        let database = self.database.to_string_lossy().into_owned();
        let output = match field {
            "totp" => self.cli(&["show", "-q", "-t", &database, path])?,
            "username" => self.cli(&["show", "-q", "-a", "UserName", &database, path])?,
            _ => self.cli(&["show", "-q", "-s", "-a", "Password", &database, path])?,
        };
        Ok(Zeroizing::new(output.trim_end_matches('\n').to_string()))
    }
}

/// Hold the passphrase and answer requests until told to stop, or until the
/// idle timeout runs out.
pub fn run_agent(database: PathBuf, key_file: Option<PathBuf>, idle_seconds: u64) -> Result<i32> {
    if !database.is_file() {
        return Err(BridgeError::new(format!(
            "Database not found: {}",
            database.to_string_lossy()
        )));
    }

    let mut passphrase = SecretBuffer::new();
    passphrase.read_from(&mut std::io::stdin())?;
    if passphrase.is_empty() {
        return Err(BridgeError::with_state("No passphrase given", "denied"));
    }
    let locked_memory = passphrase.is_locked();

    let mut vault = Vault { database, key_file, passphrase, index: Vec::new() };
    // Fail before opening the socket: a wrong passphrase should look like a
    // rejected unlock, not like an agent that is up but useless. `keepassxc-cli`
    // says nothing at all when the credentials are wrong — it just exits 1 —
    // so the useful message has to come from here.
    vault.build_index().map_err(|error| {
        let generic = error.message.trim().is_empty() || error.message == "keepassxc-cli failed";
        BridgeError::with_state(
            if generic {
                "Wrong master password, or the database needs a key file".to_string()
            } else {
                error.message
            },
            "denied",
        )
    })?;

    let listener = bind_socket(&socket_path())?;
    println!(
        "{}",
        serde_json::to_string(&json!({
            "version": crate::VERSION,
            "ok": true,
            "state": "unlocked",
            "entryCount": vault.index.len(),
            "lockedMemory": locked_memory,
        }))?
    );
    std::io::stdout().flush()?;

    let idle = Duration::from_secs(idle_seconds.max(30));
    listener.set_nonblocking(true)?;
    let mut last_seen = Instant::now();

    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                last_seen = Instant::now();
                if serve(&mut vault, stream)? {
                    break;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if last_seen.elapsed() >= idle {
                    break;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            Err(error) => return Err(error.into()),
        }
    }

    let _ = fs::remove_file(socket_path());
    Ok(0)
}

/// Returns true when the agent has been asked to stop.
fn serve(vault: &mut Vault, stream: UnixStream) -> Result<bool> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
        return Ok(false);
    }

    let request: Value = serde_json::from_str(line.trim()).unwrap_or_else(|_| json!({}));
    let operation = request.get("op").and_then(Value::as_str).unwrap_or_default();
    let mut stop = false;

    let reply = match operation {
        "status" => json!({
            "ok": true,
            "state": "unlocked",
            "entryCount": vault.index.len(),
            "lockedMemory": vault.passphrase.is_locked(),
        }),
        "search" => {
            let term = request.get("term").and_then(Value::as_str).unwrap_or_default();
            json!({ "ok": true, "state": "unlocked", "entries": vault.search(term) })
        }
        "reindex" => match vault.build_index() {
            Ok(()) => json!({ "ok": true, "state": "unlocked", "entryCount": vault.index.len() }),
            Err(error) => json!({ "ok": false, "state": error.state, "error": error.message }),
        },
        "copy" => {
            let path = request.get("path").and_then(Value::as_str).unwrap_or_default();
            let field = request.get("field").and_then(Value::as_str).unwrap_or("password");
            let clear_after = request.get("clearAfter").and_then(Value::as_u64).unwrap_or(25);
            match vault.value(path, field) {
                Ok(value) if value.is_empty() => {
                    json!({ "ok": false, "state": "empty", "error": format!("This entry has no {field}") })
                }
                Ok(value) => match crate::clipboard::copy(&value, clear_after) {
                    Ok(sensitive) => json!({
                        "ok": true,
                        "state": "unlocked",
                        "field": field,
                        "clearAfter": clear_after,
                        "sensitive": sensitive,
                    }),
                    Err(error) => json!({ "ok": false, "state": error.state, "error": error.message }),
                },
                Err(error) => json!({ "ok": false, "state": error.state, "error": error.message }),
            }
        }
        "lock" => {
            stop = true;
            json!({ "ok": true, "state": "locked" })
        }
        _ => json!({ "ok": false, "state": "error", "error": "Unknown vault request" }),
    };

    let mut stream = stream;
    stream.write_all(serde_json::to_vec(&reply)?.as_slice())?;
    stream.write_all(b"\n")?;
    stream.flush()?;
    Ok(stop)
}

/// Bind the agent socket, clearing a stale one left by a killed agent.
fn bind_socket(path: &Path) -> Result<UnixListener> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    if path.exists() {
        if UnixStream::connect(path).is_ok() {
            return Err(BridgeError::with_state("A vault agent is already running", "denied"));
        }
        let _ = fs::remove_file(path);
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}
