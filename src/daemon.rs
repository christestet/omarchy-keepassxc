//! One resident process behind the panel: a state stream and a request socket.
//!
//! Everything the panel does used to cost a process, a key exchange and an
//! association round trip. This holds ONE connection instead: it streams state
//! changes to stdout exactly the way `watch` did, and answers the same
//! operations the CLI does over a unix socket, so a keystroke in the bar is a
//! socket write rather than a fork.
//!
//! The socket is the reason for the care here. It is created inside the user's
//! own `XDG_RUNTIME_DIR` (0700 directory, 0600 socket, which the kernel
//! enforces on connect), and it carries no secrets in either direction — a
//! request names an entry, a reply says what happened. A copied password goes
//! straight from the sealed protocol reply to `wl-copy`, never back down this
//! socket and never through argv.
//!
//! The protocol connection is owned by exactly one thread. Requests arrive on
//! a channel and are performed between pushes, which is what keeps a lock and
//! a search from interleaving on a socket that has no request identifiers.
//!
//! The Secret Service index sits beside that connection rather than on it. It
//! is read over D-Bus from a thread of its own and published behind a mutex —
//! one rare writer, a few short readers — so a provider that takes seconds to
//! answer cannot stall the state stream or a keystroke. See [`secrets_index`],
//! which is also where the rule that nothing may read a secret over the bus
//! lives.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::error::{BridgeError, Result};
use crate::protocol::{ACTION_TIMEOUT, STATUS_TIMEOUT};
use crate::search::{self, Row};
use crate::secrets_index::{self, Index};
use crate::session::Session;
use crate::{emit, ops};

/// How long to wait before reconnecting after the proxy socket drops.
const RETRY: Duration = Duration::from_secs(5);
/// Longest a request waits for the loop to come round to it. Short enough to
/// be invisible in the bar, long enough that an idle daemon is idle.
const SLICE: Duration = Duration::from_millis(100);
/// How long a client gets to send its request line before it is dropped.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

pub fn socket_path() -> PathBuf {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    runtime.join("omarchy-keepassxc").join("bridge.sock")
}

// --- client side ----------------------------------------------------------

/// Hand one request to a running daemon and wait for its reply.
///
/// `None` means "there is no daemon", which is not an error: the caller falls
/// back to doing the work itself over its own connection. A daemon that
/// accepts and then dies is treated the same way, so a crash costs a slower
/// command rather than a failed one.
pub fn ask(request: &Value) -> Option<Value> {
    let operation = request.get("op").and_then(Value::as_str).unwrap_or_default();
    let delay = request.get("delay").and_then(Value::as_f64).unwrap_or(0.0);

    // A unix connect is a kernel handoff, not a network round trip: it either
    // finds a listener or fails at once, so the budget below is spent on
    // handing the request over, not on reaching the socket.
    let stream = UnixStream::connect(socket_path()).ok()?;
    stream.set_write_timeout(Some(CONNECT_BUDGET)).ok()?;
    stream.set_read_timeout(Some(reply_timeout(operation, delay))).ok()?;

    let mut writer = &stream;
    writer.write_all(serde_json::to_vec(request).ok()?.as_slice()).ok()?;
    writer.write_all(b"\n").ok()?;
    writer.flush().ok()?;

    let mut reply = String::new();
    BufReader::new(&stream).read_line(&mut reply).ok()?;
    serde_json::from_str(reply.trim()).ok()
}

/// How long handing the request over may take before the daemon counts as
/// unreachable.
const CONNECT_BUDGET: Duration = Duration::from_millis(200);

/// How long a client waits for the daemon's reply to one operation.
///
/// Association is the long one: KeePassXC opens a dialog and the user may take
/// minutes to name the connection. Autotype adds the delay it was asked to
/// wait out before typing.
fn reply_timeout(operation: &str, delay: f64) -> Duration {
    match operation {
        "associate" => Duration::from_secs(190),
        "autotype" => Duration::from_secs_f64(delay.clamp(0.0, ops::MAX_AUTOTYPE_DELAY))
            + ACTION_TIMEOUT
            + Duration::from_secs(5),
        _ => ACTION_TIMEOUT + Duration::from_secs(5),
    }
}

// --- daemon side ----------------------------------------------------------

/// The Secret Service index, shared between the protocol loop that reads it
/// for `status` and `search`, the request threads that re-enumerate on demand,
/// and the refresher the state loop starts when the vault moves.
type SharedIndex = Arc<Mutex<Index>>;

/// A poisoned index is a stale index, not a reason to stop answering: nothing
/// in here is a secret, and the panel would rather have last minute's rows
/// than a daemon that panics on every search.
fn held(index: &SharedIndex) -> std::sync::MutexGuard<'_, Index> {
    index.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Re-enumerate on a thread and replace the index when it comes back.
///
/// Nothing waits for this. A refresh triggered by a state change is a
/// background concern, and the search that runs a moment later uses whatever
/// the index held at the time — protocol hits are unaffected either way.
fn refresh(index: &SharedIndex) {
    let index = Arc::clone(index);
    std::thread::spawn(move || {
        let scanned = secrets_index::scan();
        *held(&index) = scanned;
    });
}

/// One request, and where its answer goes.
struct Job {
    request: Value,
    reply: Sender<Value>,
}

/// Stream state changes and answer requests, until killed or until stdout
/// closes.
///
/// This is the one long-lived piece of the plugin, and it stays that way for a
/// reason: polling from a fresh process every few seconds is work for nothing,
/// while one socket parked in `recv` is idle memory and reacts the instant
/// KeePassXC locks or unlocks. It holds no vault data — a hash, a connection
/// name, and a public key.
pub fn serve(interval: Duration) -> ! {
    let (sender, receiver) = mpsc::channel();
    let index: SharedIndex = Arc::new(Mutex::new(Index::default()));
    match bind_socket(&socket_path()) {
        Ok(listener) => {
            let index = Arc::clone(&index);
            std::thread::spawn(move || accept_forever(listener, sender, index));
        }
        // Another daemon already owns the socket and will answer requests
        // perfectly well. Refusing to start would leave this panel with no
        // state at all, so stream anyway and let the incumbent serve — which
        // is what makes a plugin reload race harmless.
        Err(_) => drop(sender),
    }
    stream_state(interval, receiver, index)
}

fn accept_forever(listener: UnixListener, jobs: Sender<Job>, index: SharedIndex) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let jobs = jobs.clone();
        let index = Arc::clone(&index);
        // One thread per request, so a delayed autotype cannot hold up the
        // next keystroke's search.
        std::thread::spawn(move || answer(stream, &jobs, &index));
    }
}

/// Read one request, hand it to the protocol loop, write one reply.
fn answer(stream: UnixStream, jobs: &Sender<Job>, index: &SharedIndex) {
    if stream.set_read_timeout(Some(REQUEST_TIMEOUT)).is_err() {
        return;
    }
    let Ok(peer) = stream.try_clone() else { return };
    let mut line = String::new();
    if BufReader::new(peer).read_line(&mut line).is_err() || line.trim().is_empty() {
        return;
    }
    let request: Value = serde_json::from_str(line.trim()).unwrap_or_else(|_| json!({}));
    let operation = request.get("op").and_then(Value::as_str).unwrap_or_default();

    // Re-enumerating needs no session, and a Secret Service provider that
    // takes seconds to answer must not hold up the state stream — so this one
    // operation is answered here, on the request's own thread, and never
    // reaches the protocol loop.
    if operation == "reindex" {
        let scanned = secrets_index::scan();
        let reply = scanned.to_reply();
        *held(index) = scanned;
        respond(stream, &reply);
        return;
    }

    // The panel has to be closed and focus back on the target window before
    // KeePassXC types, which is what the delay buys. Waiting it out here keeps
    // it off both the accept loop and the protocol loop.
    let delay = request.get("delay").and_then(Value::as_f64).unwrap_or(0.0);
    if operation == "autotype" && delay > 0.0 {
        std::thread::sleep(Duration::from_secs_f64(delay.min(ops::MAX_AUTOTYPE_DELAY)));
    }

    let (sender, receiver) = mpsc::channel();
    if jobs.send(Job { request, reply: sender }).is_err() {
        return;
    }
    let reply = receiver.recv().unwrap_or_else(|_| {
        failure(&BridgeError::with_state("The bridge daemon stopped answering", "error"))
    });
    respond(stream, &reply);
}

/// One JSON line back, then the client may go. A client that hung up mid-reply
/// is its own business; the work is already done.
fn respond(mut stream: UnixStream, reply: &Value) {
    let _ = serde_json::to_vec(reply).map(|encoded| stream.write_all(&encoded));
    let _ = stream.write_all(b"\n");
    let _ = stream.flush();
}

/// Own the connection, publish what it says, and run what is asked of it.
fn stream_state(interval: Duration, jobs: Receiver<Job>, index: SharedIndex) -> ! {
    let mut stream = Publisher { published: None, indexed_for: None, index };
    let mut session: Option<Session> = None;
    let mut retry_at = Instant::now();

    loop {
        if session.is_none() && Instant::now() >= retry_at {
            match Session::open(STATUS_TIMEOUT) {
                Ok(opened) => session = Some(opened),
                Err(error) => {
                    stream.publish(failure_payload(&error));
                    retry_at = Instant::now() + RETRY;
                }
            }
        }
        if let Some(active) = session.as_mut() {
            match active.snapshot() {
                Ok(state) => stream.publish(state),
                Err(error) => {
                    stream.publish(failure_payload(&error));
                    session = None;
                    retry_at = Instant::now() + RETRY;
                }
            }
        }

        // Answer requests and listen for pushes until the next poll is due.
        let deadline = Instant::now() + interval;
        loop {
            let mut restate = false;
            while let Ok(job) = jobs.try_recv() {
                let (reply, changed) = perform(&mut session, &job.request, &stream.index);
                restate |= changed;
                // The client may already be gone; the work is done either way.
                let _ = job.reply.send(reply);
            }
            if restate {
                if session.is_none() {
                    retry_at = Instant::now();
                }
                break;
            }

            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match session.as_mut() {
                Some(active) => match active.connection.wait_for_push(remaining.min(SLICE)) {
                    // Something arrived on the socket: re-read the state.
                    Ok(true) => break,
                    Ok(false) => {}
                    Err(error) => {
                        stream.publish(failure_payload(&error));
                        session = None;
                        retry_at = Instant::now() + RETRY;
                        break;
                    }
                },
                None => std::thread::sleep(remaining.min(SLICE)),
            }
        }
    }
}

/// Run one operation. The flag says whether the vault state may have moved and
/// should be re-read and re-published.
fn perform(
    session: &mut Option<Session>,
    request: &Value,
    index: &SharedIndex,
) -> (Value, bool) {
    let operation = request.get("op").and_then(Value::as_str).unwrap_or_default();
    let text = |key: &str| request.get(key).and_then(Value::as_str).unwrap_or_default();
    let count = |key: &str, fallback: u64| {
        request.get(key).and_then(Value::as_u64).unwrap_or(fallback)
    };
    let flag = |key: &str| request.get(key).and_then(Value::as_bool).unwrap_or(false);

    // Generating needs no database, so it must not fail just because KeePassXC
    // is closed. (`reindex` is the other session-free operation, and is
    // answered on the request thread before it ever gets here.)
    if operation == "generate" {
        let length = count("length", 20).clamp(8, 128) as u32;
        let clear_after = count("clearAfter", DEFAULT_CLEAR_AFTER);
        let value = ops::generate(length, flag("special"), flag("excludeSimilar"), clear_after);
        return (settle(value), false);
    }

    let active = match connected(session) {
        Ok(active) => active,
        Err(error) => {
            if operation == "status" && matches!(error.state, "stopped" | "locked") {
                let mut payload = ops::offline_status(error.state);
                ops::decorate_status(&mut payload, true, held(index).to_status());
                return (payload, false);
            }
            // No socket means no dialog to raise; starting KeePassXC gets the
            // user the same prompt.
            if operation == "unlock" && error.state == "stopped" {
                return (settle(ops::launch_for_unlock()), true);
            }
            return (failure(&error), false);
        }
    };

    match operation {
        "status" => {
            let mut payload = match active.snapshot() {
                Ok(payload) => payload,
                Err(error) if matches!(error.state, "stopped" | "locked") => {
                    ops::offline_status(error.state)
                }
                Err(error) => return (failure(&error), false),
            };
            ops::decorate_status(&mut payload, true, held(index).to_status());
            (payload, false)
        }
        "search" => {
            let term = text("term");
            (settle(ops::search(active, term, flag("remember"), indexed(index, term))), false)
        }
        "copy" => (
            settle(ops::copy(
                active,
                text("term"),
                text("uuid"),
                field(text("field")),
                count("clearAfter", DEFAULT_CLEAR_AFTER),
            )),
            false,
        ),
        "autotype" => (settle(ops::autotype(active, text("term"))), false),
        "lock" => (settle(ops::lock(active)), true),
        "associate" => (settle(ops::associate(active)), true),
        "unlock" => {
            let reply = settle(ops::unlock(active));
            if reply.get("state").and_then(Value::as_str) == Some("unlock-requested") {
                // KeePassXC may answer the request we gave up waiting on
                // minutes later, once the user has typed the master password.
                // A fresh connection cannot be confused by that stale reply.
                *session = None;
            }
            (reply, true)
        }
        other => (
            failure(&BridgeError::new(format!("Unknown request {other}"))),
            false,
        ),
    }
}

/// The index rows worth merging into one search.
///
/// Filtered here rather than in `rank`: KeePassXC pre-selected the protocol
/// rows, so those are all answers, while the index is the whole vault and would
/// otherwise fill every result list to the cap with rows that match nothing.
/// The lock is held only for the scan of a Vec.
fn indexed(index: &SharedIndex, term: &str) -> Vec<Row> {
    held(index)
        .rows
        .iter()
        .filter(|row| search::matches(term, row))
        .cloned()
        .collect()
}

/// The clipboard clear a request that omits one gets, matching the CLI's
/// default rather than leaving a password on the clipboard forever.
const DEFAULT_CLEAR_AFTER: u64 = 25;

/// A field name from a client is not trusted to be one of the three.
fn field(value: &str) -> &str {
    match value {
        "username" | "totp" => value,
        _ => "password",
    }
}

fn connected(session: &mut Option<Session>) -> Result<&mut Session> {
    if session.is_none() {
        *session = Some(Session::open(STATUS_TIMEOUT)?);
    }
    Ok(session.as_mut().expect("a session was just opened"))
}

/// A failed operation is still a reply; the client decides what to do with it.
fn settle(result: Result<Value>) -> Value {
    result.unwrap_or_else(|error| failure(&error))
}

fn failure(error: &BridgeError) -> Value {
    json!({ "ok": false, "state": error.state, "error": error.message })
}

/// A state change the panel can draw, even when it is a failure.
fn failure_payload(error: &BridgeError) -> Value {
    if matches!(error.state, "stopped" | "locked") {
        ops::offline_status(error.state)
    } else {
        failure(error)
    }
}

/// The state stream, and the index that has to follow it.
struct Publisher {
    /// Signature of the last line emitted.
    published: Option<String>,
    /// Signature of the vault the index was last read from.
    indexed_for: Option<String>,
    index: SharedIndex,
}

impl Publisher {
    /// Only changes are worth a line; the panel redraws on every one.
    fn publish(&mut self, mut payload: Value) {
        self.reindex_if_moved(&payload);

        let signature = format!(
            "{}|{}|{}",
            payload.get("state").and_then(Value::as_str).unwrap_or_default(),
            payload.get("associated").map(|value| value.to_string()).unwrap_or_default(),
            payload.get("associationName").and_then(Value::as_str).unwrap_or_default(),
        );
        if self.published.as_deref() == Some(signature.as_str()) {
            return;
        }
        self.published = Some(signature);
        // Whoever reads this stream is by definition talking to a daemon.
        payload["daemon"] = json!(true);
        // A daemon whose reader is gone has nothing left to do.
        if !emit(&payload) {
            std::process::exit(0);
        }
    }

    /// Refresh the index whenever the vault it was read from has moved.
    ///
    /// The signature is the lock state plus the database hash, which is exactly
    /// what invalidates an index: locking hides the collection, unlocking
    /// reveals it, and a different hash is a different database with different
    /// entries. The first payload of the daemon's life never matches, which is
    /// what builds the index at start-up.
    ///
    /// This runs before the publish dedup, not after: a state that is identical
    /// to the last one emits nothing, and an index that skipped its refresh
    /// there would never catch up.
    fn reindex_if_moved(&mut self, payload: &Value) {
        let signature = format!(
            "{}|{}",
            payload.get("state").and_then(Value::as_str).unwrap_or_default(),
            payload.get("databaseHash").and_then(Value::as_str).unwrap_or_default(),
        );
        if self.indexed_for.as_deref() == Some(signature.as_str()) {
            return;
        }
        self.indexed_for = Some(signature);
        refresh(&self.index);
    }
}

/// Bind the request socket, clearing one left behind by a killed daemon.
///
/// The directory is the user's own runtime directory at 0700 and the socket is
/// 0600: connecting to a unix socket is a permission check the kernel makes,
/// so this is what keeps another user on the machine from asking the daemon
/// for a password.
fn bind_socket(path: &Path) -> Result<UnixListener> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
    }
    if path.exists() {
        if UnixStream::connect(path).is_ok() {
            return Err(BridgeError::with_state("A bridge daemon is already running", "denied"));
        }
        let _ = std::fs::remove_file(path);
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}
