//! The resident daemon, driven the way the panel drives it.
//!
//! This runs the real binary rather than calling into the library: the socket
//! path, the permissions, the state stream and the request/reply framing are
//! exactly the surface the panel depends on, and none of it is exercised by
//! calling `serve` in-process. The child gets its own XDG_RUNTIME_DIR, so it
//! finds the stand-in KeePassXC and never the developer's real one, and its
//! session bus is pointed at nothing for the same reason: against a real one
//! the daemon would index whichever vault the developer has unlocked, and a
//! search here would answer with it.

mod fake_keepassxc;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use fake_keepassxc::FakeKeePassXC;

/// A daemon that is killed however the test ends, so a failure cannot leave a
/// process holding a socket.
struct Daemon {
    child: Child,
    runtime: PathBuf,
    _state: tempfile::TempDir,
    server: FakeKeePassXC,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Daemon {
    fn start(replies: Value) -> Self {
        let server = FakeKeePassXC::start(replies);
        let state = tempfile::Builder::new()
            .prefix("kpxc-state")
            .tempdir_in("/tmp")
            .expect("state dir");

        // The association is written by hand rather than through the library,
        // which would need this process's own XDG_STATE_HOME.
        let associations = state.path().join("omarchy").join("keepassxc");
        std::fs::create_dir_all(&associations).expect("state dir");
        std::fs::write(
            associations.join("associations.json"),
            json!({
                "version": 1,
                "associations": { "db1": { "id": "Omarchy", "idKey": "key" } },
            })
            .to_string(),
        )
        .expect("write association");

        let runtime = server.directory.path().to_path_buf();
        let child = Command::new(env!("CARGO_BIN_EXE_keepassxc-bridge"))
            .args(["serve", "--interval", "0.5"])
            .env("XDG_RUNTIME_DIR", &runtime)
            .env("XDG_STATE_HOME", state.path())
            .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/no-such-bus")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn the daemon");

        Self { child, runtime, _state: state, server }
    }

    fn socket(&self) -> PathBuf {
        self.runtime.join("omarchy-keepassxc").join("bridge.sock")
    }

    /// One request in, one reply out — the panel's whole side of the socket.
    fn ask(&self, request: Value) -> Value {
        let stream = connect(&self.socket());
        stream.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
        let mut writer = &stream;
        writer.write_all(request.to_string().as_bytes()).expect("write");
        writer.write_all(b"\n").expect("newline");

        let mut reply = String::new();
        BufReader::new(&stream).read_line(&mut reply).expect("read");
        serde_json::from_str(reply.trim()).expect("reply is one JSON line")
    }

    /// The first state line the daemon pushes, which is what the panel draws
    /// before anyone has asked it anything.
    fn first_state(&mut self) -> Value {
        let stdout = self.child.stdout.take().expect("stdout");
        let mut line = String::new();
        BufReader::new(stdout).read_line(&mut line).expect("state line");
        serde_json::from_str(line.trim()).expect("state line is JSON")
    }
}

/// The daemon binds before it connects to KeePassXC, but it is still a
/// separate process starting up.
fn connect(path: &Path) -> UnixStream {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(stream) = UnixStream::connect(path) {
            return stream;
        }
        assert!(Instant::now() < deadline, "the daemon never bound {}", path.display());
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn fixture() -> Daemon {
    let entry = json!({
        "name": "GitHub", "login": "chris", "password": "hunter2", "uuid": "u-1", "group": "Dev",
    });
    Daemon::start(json!({
        "get-databasehash": { "success": "true", "hash": "db1" },
        "get-logins": { "success": "true", "entries": [entry] },
    }))
}

#[test]
fn the_daemon_answers_status_and_search_on_its_socket() {
    let daemon = fixture();

    let status = daemon.ask(json!({ "op": "status" }));
    assert_eq!(status["ok"], json!(true));
    assert_eq!(status["state"], "unlocked");
    assert_eq!(status["associated"], json!(true));
    assert_eq!(status["daemon"], json!(true));
    // No bus was reachable, which is an answer in itself: the owner is unknown
    // rather than "none", and nothing was indexed rather than nothing existing.
    assert_eq!(status["secretService"]["owner"], "unknown");
    assert_eq!(status["secretService"]["indexed"], Value::Null);

    let found = daemon.ask(json!({ "op": "search", "term": "github.com" }));
    assert_eq!(found["ok"], json!(true));
    assert_eq!(found["truncated"], json!(false));
    assert_eq!(found["entries"].as_array().expect("entries").len(), 1);
    assert_eq!(found["entries"][0]["title"], "GitHub");
    assert_eq!(found["entries"][0]["source"], "protocol");
    // The reply crosses a socket, so this is the check that matters most.
    assert!(!found.to_string().contains("hunter2"));
}

#[test]
fn the_daemon_streams_state_the_way_watch_did() {
    let mut daemon = fixture();
    let state = daemon.first_state();
    assert_eq!(state["state"], "unlocked");
    assert_eq!(state["associated"], json!(true));
    assert!(state["version"].is_number());
    // A push is a state line, not a status answer: the bus lookup it would
    // need happens only when someone asks.
    assert!(state.get("secretService").is_none());
}

#[test]
fn the_request_socket_is_private_to_the_user() {
    let daemon = fixture();
    let socket = daemon.socket();
    connect(&socket);
    let mode = std::fs::metadata(&socket).expect("stat").permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let directory = std::fs::metadata(socket.parent().expect("parent")).expect("stat");
    assert_eq!(directory.permissions().mode() & 0o777, 0o700);
}

#[test]
fn an_unknown_request_is_refused_rather_than_guessed_at() {
    let daemon = fixture();
    let reply = daemon.ask(json!({ "op": "frobnicate" }));
    assert_eq!(reply["ok"], json!(false));
    assert_eq!(reply["state"], "error");
}

#[test]
fn a_command_run_beside_a_daemon_is_answered_by_it() {
    // The routing is the point of the daemon: without it this same command
    // would open its own connection and report `daemon: false`.
    let daemon = fixture();
    connect(&daemon.socket());

    let output = Command::new(env!("CARGO_BIN_EXE_keepassxc-bridge"))
        .arg("status")
        .env("XDG_RUNTIME_DIR", &daemon.runtime)
        .output()
        .expect("run status");
    assert!(output.status.success());

    let payload: Value = serde_json::from_slice(&output.stdout).expect("one JSON object");
    assert_eq!(payload["daemon"], json!(true));
    assert_eq!(payload["state"], "unlocked");
    assert!(payload["version"].is_number());
}

#[test]
fn reindexing_reports_who_owns_the_secret_service() {
    // The index needs no session and no vault, so this answers even though
    // nothing owns org.freedesktop.secrets here — and it reports a null count
    // rather than claiming a zero it never counted.
    let daemon = fixture();
    let reply = daemon.ask(json!({ "op": "reindex" }));
    assert_eq!(reply["ok"], json!(true));
    assert_eq!(reply["owner"], "unknown");
    assert_eq!(reply["indexed"], Value::Null);
}

#[test]
fn an_unreachable_bus_does_not_cost_the_daemon_a_search() {
    // The degradation rule in one test: no Secret Service, protocol hits
    // regardless.
    let daemon = fixture();
    daemon.ask(json!({ "op": "reindex" }));
    let found = daemon.ask(json!({ "op": "search", "term": "github.com" }));
    assert_eq!(found["ok"], json!(true));
    assert_eq!(found["entries"].as_array().expect("entries").len(), 1);
    assert_eq!(found["entries"][0]["source"], "protocol");
}

#[test]
fn unlocking_through_the_daemon_asks_keepassxc_to_prompt() {
    let daemon = Daemon::start(
        json!({ "get-databasehash": { "errorCode": "1", "error": "Database not opened" } }),
    );
    let reply = daemon.ask(json!({ "op": "unlock" }));
    assert_eq!(reply["ok"], json!(true));
    assert_eq!(reply["state"], "unlock-requested");
    assert!(daemon.server.triggered_unlock("get-databasehash"));
}
