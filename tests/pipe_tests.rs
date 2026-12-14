//! Time-bounded regression tests for `ghidra ... | jq` / `grep` / `head`
//! pipeline behavior, child FD isolation, errors, empty output, and early close.
//!
//! These tests use an isolated temp HOME and a controllable local mock TCP
//! bridge / fake `analyzeHeadless` script so they run deterministically without
//! touching the installed environment or existing user projects.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;
use tempfile::TempDir;

#[derive(Clone)]
enum MockBehavior {
    Normal,
    Empty,
    Large(usize),
    Error(String),
    Partial,
    CloseWithoutResponse,
    Slow(Duration),
}

struct MockBridge {
    home: TempDir,
    projects_dir: PathBuf,
    fake_ghidra: PathBuf,
    project_name: String,
    behavior: Arc<Mutex<MockBehavior>>,
    large_status: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockBridge {
    fn start(project_name: &str) -> Self {
        let home = tempfile::Builder::new()
            .prefix("ghidra-pipe-test-")
            .tempdir_in("/tmp")
            .expect("create temp home");
        let projects_dir = home.path().join("projects");
        std::fs::create_dir_all(&projects_dir).unwrap();

        let fake_ghidra = home.path().join("fake_ghidra");
        std::fs::create_dir_all(fake_ghidra.join("support")).unwrap();
        std::fs::write(fake_ghidra.join("support").join("analyzeHeadless"), "").unwrap();

        let data_dir = data_dir_for_home(home.path());
        std::fs::create_dir_all(&data_dir).unwrap();

        let project_path = projects_dir.join(project_name);
        let hash = format!(
            "{:x}",
            md5::compute(project_path.to_string_lossy().as_bytes())
        );

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock bridge");
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();

        std::fs::write(
            data_dir.join(format!("bridge-{hash}.port")),
            format!("{port}\n"),
        )
        .unwrap();
        std::fs::write(
            data_dir.join(format!("bridge-{hash}.pid")),
            format!("{}\n", std::process::id()),
        )
        .unwrap();

        let behavior = Arc::new(Mutex::new(MockBehavior::Normal));
        let large_status = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));

        let b_clone = Arc::clone(&behavior);
        let ls_clone = Arc::clone(&large_status);
        let stop_clone = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let b = Arc::clone(&b_clone);
                        let ls = Arc::clone(&ls_clone);
                        thread::spawn(move || handle_mock_client(stream, b, ls));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            home,
            projects_dir,
            fake_ghidra,
            project_name: project_name.to_string(),
            behavior,
            large_status,
            stop,
            handle: Some(handle),
        }
    }

    fn set_behavior(&self, b: MockBehavior) {
        *self.behavior.lock().unwrap() = b;
    }

    fn set_large_status(&self, enabled: bool) {
        self.large_status.store(enabled, Ordering::Relaxed);
    }

    fn env_pairs(&self) -> Vec<(String, String)> {
        let home_str = self.home.path().to_string_lossy().into_owned();
        #[allow(unused_mut)]
        let mut pairs = vec![
            ("HOME".to_string(), home_str.clone()),
            (
                "GHIDRA_INSTALL_DIR".to_string(),
                self.fake_ghidra.to_string_lossy().into_owned(),
            ),
        ];
        #[cfg(target_os = "linux")]
        {
            pairs.push((
                "XDG_DATA_HOME".to_string(),
                self.home
                    .path()
                    .join(".local/share")
                    .to_string_lossy()
                    .into_owned(),
            ));
            pairs.push((
                "XDG_CONFIG_HOME".to_string(),
                self.home
                    .path()
                    .join(".config")
                    .to_string_lossy()
                    .into_owned(),
            ));
        }
        pairs
    }

    fn base_cmd(&self) -> String {
        let bin = assert_cmd::cargo::cargo_bin!("ghidra");
        format!(
            "'{}' --projects-dir '{}' --project '{}' --program prog",
            bin.display(),
            self.projects_dir.display(),
            self.project_name
        )
    }

    fn project_cmd(&self) -> String {
        let bin = assert_cmd::cargo::cargo_bin!("ghidra");
        format!(
            "'{}' --projects-dir '{}' --project '{}'",
            bin.display(),
            self.projects_dir.display(),
            self.project_name
        )
    }
}

impl Drop for MockBridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn data_dir_for_home(home: &Path) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        home.join("Library")
            .join("Application Support")
            .join("ghidra-cli")
    }
    #[cfg(not(target_os = "macos"))]
    {
        home.join(".local").join("share").join("ghidra-cli")
    }
}

fn handle_mock_client(
    mut stream: std::net::TcpStream,
    behavior: Arc<Mutex<MockBehavior>>,
    large_status: Arc<AtomicBool>,
) {
    // BSD/macOS can inherit O_NONBLOCK from the listener. A newly accepted
    // connection may not have sent its first byte yet.
    stream.set_nonblocking(false).unwrap();
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let mut line = String::new();
    {
        let mut reader = BufReader::new(&stream);
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
    }
    let req: serde_json::Value = match serde_json::from_str(line.trim()) {
        Ok(v) => v,
        Err(_) => return,
    };
    let cmd = req
        .get("command")
        .and_then(|v| v.as_str())
        .unwrap_or_default();

    let resp = match cmd {
        "ping" => json!({"status": "success", "data": {"message": "pong"}}),
        "bridge_info" => json!({
            "status": "success",
            "data": {
                "protocol_version": 3,
                "has_current_program": true,
                "current_program": "prog",
                "program_count": 1,
                "bridge_state": "running",
                "queue_depth": 0
            }
        }),
        "status" | "job_status" => {
            let recent: Vec<serde_json::Value> = if large_status.load(Ordering::Relaxed) {
                (0..2000)
                    .map(|i| {
                        json!({
                            "id": i,
                            "command": "list_functions",
                            "state": "complete",
                            "lane": "read",
                            "elapsed_ms": 12,
                            "progress_message": "x".repeat(80)
                        })
                    })
                    .collect()
            } else {
                vec![]
            };
            json!({
                "status": "success",
                "data": {
                    "protocol_version": 3,
                    "bridge_state": "running",
                    "queue_depth": 0,
                    "active_jobs": [],
                    "queued_jobs": [],
                    "recent_jobs": recent
                }
            })
        }
        "job_cancel" => json!({
            "status": "success",
            "data": {"job_id": 1, "state": "cancelled", "message": "Cancelled"}
        }),
        _ => {
            let b = behavior.lock().unwrap().clone();
            match b {
                MockBehavior::Normal => json!({
                    "status": "success",
                    "data": {
                        "functions": [
                            {"name": "main", "address": "0x1000", "size": 42},
                            {"name": "helper", "address": "0x1040", "size": 16}
                        ],
                        "count": 2
                    }
                }),
                MockBehavior::Empty => json!({
                    "status": "success",
                    "data": {"functions": [], "count": 0}
                }),
                MockBehavior::Large(n) => {
                    let funcs: Vec<serde_json::Value> = (0..n)
                        .map(|i| {
                            json!({
                                "name": format!("FUN_{i:08x}"),
                                "address": format!("0x{:08x}", 0x100000 + i * 16),
                                "size": 64,
                                "signature": format!("void FUN_{i:08x}(int a, int b)")
                            })
                        })
                        .collect();
                    json!({"status": "success", "data": {"functions": funcs, "count": n}})
                }
                MockBehavior::Error(msg) => json!({"status": "error", "message": msg}),
                MockBehavior::Partial => json!({"status":"success", "data": {
                    "status":"partial", "message":"analysis incomplete", "diagnostics":["sample warning"], "function_count":1
                }}),
                MockBehavior::CloseWithoutResponse => return,
                MockBehavior::Slow(dur) => {
                    thread::sleep(dur);
                    json!({"status": "success", "data": {"functions": [], "count": 0}})
                }
            }
        }
    };

    let _ = writeln!(stream, "{}", resp);
    let _ = stream.flush();
}

#[cfg(unix)]
fn run_shell_with_timeout(
    shell: &str,
    script: &str,
    env: &[(String, String)],
    timeout: Duration,
) -> (i32, String, String) {
    let mut cmd = Command::new(shell);
    cmd.arg("-c")
        .arg(script)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove("GHIDRA_CLI_CONFIG");
    for (k, v) in env {
        cmd.env(k, v);
    }

    let mut child = cmd.spawn().expect("spawn shell");
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();

    let out_handle = thread::spawn(move || {
        use std::io::Read;
        let mut s = String::new();
        let mut r = stdout;
        let _ = r.read_to_string(&mut s);
        s
    });
    let err_handle = thread::spawn(move || {
        use std::io::Read;
        let mut s = String::new();
        let mut r = stderr;
        let _ = r.read_to_string(&mut s);
        s
    });

    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            break status;
        }
        if start.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "Shell command timed out after {}s: {script}",
                timeout.as_secs()
            );
        }
        thread::sleep(Duration::from_millis(20));
    };

    // Wait for EOF on stdout/stderr with the remaining time budget; if a leaked
    // child holds the pipe open, this fails loudly instead of hanging forever.
    let deadline = start + timeout;
    while (!out_handle.is_finished() || !err_handle.is_finished()) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        out_handle.is_finished() && err_handle.is_finished(),
        "Shell exited ({status}) but stdout/stderr pipes never reached EOF within {}s — leaked child FD: {script}",
        timeout.as_secs()
    );

    let out = out_handle.join().unwrap();
    let err = err_handle.join().unwrap();
    (status.code().unwrap_or(-1), out, err)
}

#[cfg(unix)]
#[test]
fn pipe_normal_json_empty_and_grep_jq_composition() {
    let mock = MockBridge::start("pipe-normal");
    let env = mock.env_pairs();
    let base = mock.base_cmd();
    let proj = mock.project_cmd();

    // 1. Normal JSON piped to jq and grep
    mock.set_behavior(MockBehavior::Normal);
    let (rc, out, err) = run_shell_with_timeout(
        "/bin/sh",
        &format!("{base} function list | jq -r '.[].name' | grep -x main"),
        &env,
        Duration::from_secs(10),
    );
    assert_eq!(rc, 0, "stderr: {err}");
    assert_eq!(out.trim(), "main");
    assert!(err.is_empty(), "unexpected stderr: {err}");

    // 2. Large JSON (> 1 MB, exceeds OS pipe buffer) piped to jq
    mock.set_behavior(MockBehavior::Large(12_000));
    let (rc, out, err) = run_shell_with_timeout(
        "/bin/sh",
        &format!("{base} function list --limit 0 | jq length"),
        &env,
        Duration::from_secs(15),
    );
    assert_eq!(rc, 0, "stderr: {err}");
    assert_eq!(out.trim(), "12000");
    assert!(err.is_empty(), "unexpected stderr: {err}");

    // 3. Empty JSON array -> valid `[]`, jq parses cleanly
    mock.set_behavior(MockBehavior::Empty);
    let (rc, out, err) = run_shell_with_timeout(
        "/bin/sh",
        &format!("{base} function list | jq -c ."),
        &env,
        Duration::from_secs(10),
    );
    assert_eq!(rc, 0, "stderr: {err}");
    assert_eq!(out.trim(), "[]");
    assert!(err.is_empty(), "unexpected stderr: {err}");

    // 4. Empty NDJSON stream -> 0 bytes stdout, jq exits 0 cleanly
    let (rc, out, err) = run_shell_with_timeout(
        "/bin/sh",
        &format!("{base} function list -o ndjson | jq ."),
        &env,
        Duration::from_secs(10),
    );
    assert_eq!(rc, 0, "stderr: {err}");
    assert!(out.is_empty(), "expected empty stdout, got: {out:?}");
    assert!(err.is_empty(), "unexpected stderr: {err}");

    // 5. `status --json`, `ping --json`, and `jobs` piped to jq
    let (rc, out, err) = run_shell_with_timeout(
        "/bin/sh",
        &format!("{proj} status --json | jq -r '.status'"),
        &env,
        Duration::from_secs(10),
    );
    assert_eq!(rc, 0, "stderr: {err}");
    assert_eq!(out.trim(), "running");

    let (rc, out, err) = run_shell_with_timeout(
        "/bin/sh",
        &format!("{proj} ping --json | jq -r '.status'"),
        &env,
        Duration::from_secs(10),
    );
    assert_eq!(rc, 0, "stderr: {err}");
    assert_eq!(out.trim(), "responsive");

    let (rc, out, err) = run_shell_with_timeout(
        "/bin/sh",
        &format!("{proj} jobs | jq -r '.bridge_state'"),
        &env,
        Duration::from_secs(10),
    );
    assert_eq!(rc, 0, "stderr: {err}");
    assert_eq!(out.trim(), "running");
}

#[cfg(unix)]
#[test]
fn pipe_errors_eof_and_timeout_do_not_hang_jq() {
    let mock = MockBridge::start("pipe-errors");
    let mut env = mock.env_pairs();
    let base = mock.base_cmd();

    // 1. Bridge error -> stderr message, exit 1, jq receives EOF cleanly
    mock.set_behavior(MockBehavior::Error("Function not found: nope".to_string()));
    let (rc, out, err) = run_shell_with_timeout(
        "/bin/bash",
        &format!("set -o pipefail; {base} function list | jq ."),
        &env,
        Duration::from_secs(10),
    );
    assert_eq!(rc, 1, "expected upstream failure under pipefail");
    assert!(out.is_empty(), "error must not emit stdout JSON: {out:?}");
    assert!(err.contains("Function not found: nope"), "stderr: {err}");

    // 2. Bridge closes socket without replying (EOF) -> exit 1, no hang
    mock.set_behavior(MockBehavior::CloseWithoutResponse);
    let (rc, out, err) = run_shell_with_timeout(
        "/bin/bash",
        &format!("set -o pipefail; {base} function list | jq ."),
        &env,
        Duration::from_secs(10),
    );
    assert_eq!(rc, 1);
    assert!(out.is_empty());
    assert!(
        err.contains("Bridge closed the connection"),
        "stderr: {err}"
    );

    // 3. Slow bridge with short GHIDRA_CLI_READ_TIMEOUT -> fails promptly, no hang
    mock.set_behavior(MockBehavior::Slow(Duration::from_secs(5)));
    env.push(("GHIDRA_CLI_READ_TIMEOUT".to_string(), "1".to_string()));
    let started = Instant::now();
    let (rc, out, err) = run_shell_with_timeout(
        "/bin/bash",
        &format!("set -o pipefail; {base} function list | jq ."),
        &env,
        Duration::from_secs(10),
    );
    assert_eq!(rc, 1);
    assert!(out.is_empty());
    assert!(
        err.contains("Bridge did not respond within 1s"),
        "stderr: {err}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "timeout path took too long: {:?}",
        started.elapsed()
    );
}

#[cfg(unix)]
#[test]
fn pipe_downstream_early_close_exits_cleanly_without_panic_or_error() {
    let mock = MockBridge::start("pipe-early-close");
    let env = mock.env_pairs();
    let base = mock.base_cmd();
    let proj = mock.project_cmd();

    // Large payload (> 1 MB) guarantees writes exceed OS pipe buffer and hit EPIPE.
    mock.set_behavior(MockBehavior::Large(12_000));
    mock.set_large_status(true);

    // 1. Compact JSON piped to `head -c 20`
    let (rc, out, err) = run_shell_with_timeout(
        "/bin/bash",
        &format!("set -o pipefail; {base} function list --limit 0 | head -c 20"),
        &env,
        Duration::from_secs(15),
    );
    assert_eq!(rc, 0, "expected clean exit on BrokenPipe, stderr: {err}");
    assert_eq!(out.len(), 20);
    assert!(err.is_empty(), "expected no stderr on BrokenPipe: {err}");

    // 2. NDJSON piped to `head -n 1`
    let (rc, out, err) = run_shell_with_timeout(
        "/bin/bash",
        &format!("set -o pipefail; {base} function list --limit 0 -o ndjson | head -n 1"),
        &env,
        Duration::from_secs(15),
    );
    assert_eq!(rc, 0, "stderr: {err}");
    assert!(out.contains("FUN_00000000"), "out: {out}");
    assert!(err.is_empty(), "expected no stderr on BrokenPipe: {err}");

    // 3. `ghidra jobs` large JSON piped to `head -c 20` (no println! panic)
    let (rc, out, err) = run_shell_with_timeout(
        "/bin/bash",
        &format!("set -o pipefail; {proj} jobs | head -c 20"),
        &env,
        Duration::from_secs(10),
    );
    assert_eq!(rc, 0, "stderr: {err}");
    assert_eq!(out.len(), 20);
    assert!(err.is_empty(), "expected no stderr on BrokenPipe: {err}");

    // 4. `ghidra status` piped to `head -c 5` (no println! panic)
    let (rc, out, err) = run_shell_with_timeout(
        "/bin/bash",
        &format!("set -o pipefail; {proj} status | head -c 5"),
        &env,
        Duration::from_secs(10),
    );
    assert_eq!(rc, 0, "stderr: {err}");
    assert_eq!(out, "Bridg");
    assert!(err.is_empty(), "expected no stderr on BrokenPipe: {err}");
}

/// End-to-end cold-start regression test for the leaked inherited FD >= 3 hang.
///
/// Uses a fake `analyzeHeadless` script that mimics the persistent Ghidra bridge
/// (binds a localhost TCP socket, writes `.port`/`.pid`, emits the ready marker,
/// serves `bridge_info`/`list_functions`/`shutdown`, and stays alive until stopped).
/// Before the `FD_CLOEXEC` fix in `bridge::configure_child_process`, all three
/// shell patterns below hung indefinitely waiting for EOF.
#[cfg(unix)]
#[test]
fn cold_start_bridge_does_not_hang_pipe_when_extra_fds_are_open() {
    use std::os::unix::fs::PermissionsExt;

    let home = tempfile::Builder::new()
        .prefix("ghidra-cold-fd-")
        .tempdir_in("/tmp")
        .expect("create temp home");
    let projects_dir = home.path().join("projects");
    std::fs::create_dir_all(&projects_dir).unwrap();

    let fake_ghidra = home.path().join("fake_ghidra");
    let support_dir = fake_ghidra.join("support");
    std::fs::create_dir_all(&support_dir).unwrap();

    let fake_headless = support_dir.join("analyzeHeadless");
    let script = r#"#!/usr/bin/env python3
import json, os, socket, sys

# Port file is the last arg passed to `-preScript GhidraCliBridge.java <port_file>`
port_file = sys.argv[-1]
pid_file = port_file[:-5] + ".pid" if port_file.endswith(".port") else port_file + ".pid"

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0))
port = srv.getsockname()[1]
srv.listen(32)

os.makedirs(os.path.dirname(port_file), exist_ok=True)
with open(port_file, "w") as f:
    f.write(f"{port}\n")
with open(pid_file, "w") as f:
    f.write(f"{os.getpid()}\n")

print("---GHIDRA_CLI_START---", flush=True)
print(json.dumps({"status": "ready", "port": port}), flush=True)
print("---GHIDRA_CLI_END---", flush=True)

while True:
    conn, _ = srv.accept()
    try:
        data = b""
        while b"\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        if not data:
            continue
        req = json.loads(data.decode().strip())
        cmd = req.get("command")
        if cmd == "ping":
            resp = {"status": "success", "data": {"message": "pong"}}
        elif cmd == "bridge_info":
            resp = {"status": "success", "data": {"protocol_version": 3, "has_current_program": True, "current_program": "prog"}}
        elif cmd == "list_functions":
            resp = {"status": "success", "data": {"functions": [{"name": "main", "address": "0x1000", "size": 32}], "count": 1}}
        elif cmd == "shutdown":
            conn.sendall((json.dumps({"status": "shutdown"}) + "\n").encode())
            conn.close()
            break
        else:
            resp = {"status": "success", "data": {}}
        conn.sendall((json.dumps(resp) + "\n").encode())
    finally:
        try:
            conn.close()
        except Exception:
            pass
srv.close()
"#;
    std::fs::write(&fake_headless, script).unwrap();
    let mut perms = std::fs::metadata(&fake_headless).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&fake_headless, perms).unwrap();

    let env = {
        #[allow(unused_mut)]
        let mut pairs = vec![
            (
                "HOME".to_string(),
                home.path().to_string_lossy().into_owned(),
            ),
            (
                "GHIDRA_INSTALL_DIR".to_string(),
                fake_ghidra.to_string_lossy().into_owned(),
            ),
        ];
        #[cfg(target_os = "linux")]
        {
            pairs.push((
                "XDG_DATA_HOME".to_string(),
                home.path()
                    .join(".local/share")
                    .to_string_lossy()
                    .into_owned(),
            ));
            pairs.push((
                "XDG_CONFIG_HOME".to_string(),
                home.path().join(".config").to_string_lossy().into_owned(),
            ));
        }
        pairs
    };

    let bin = assert_cmd::cargo::cargo_bin!("ghidra");
    let base = format!(
        "'{}' --projects-dir '{}' --project coldproj --program prog",
        bin.display(),
        projects_dir.display()
    );
    let stop_cmd = format!(
        "'{}' --projects-dir '{}' --project coldproj stop",
        bin.display(),
        projects_dir.display()
    );

    struct StopGuard {
        stop_cmd: String,
        env: Vec<(String, String)>,
    }
    impl Drop for StopGuard {
        fn drop(&mut self) {
            let mut cmd = Command::new("/bin/sh");
            cmd.arg("-c")
                .arg(&self.stop_cmd)
                .env_remove("GHIDRA_CLI_CONFIG");
            for (k, v) in &self.env {
                cmd.env(k, v);
            }
            let _ = cmd.output();
        }
    }
    let _guard = StopGuard {
        stop_cmd: stop_cmd.clone(),
        env: env.clone(),
    };

    // Pattern 1: pipe to jq with saved FD 3 pointing at jq's stdin pipe (bash & zsh)
    for shell in ["/bin/bash", "/bin/zsh"] {
        if !Path::new(shell).exists() {
            continue;
        }
        let (rc, out, err) = run_shell_with_timeout(
            shell,
            &format!("({base} function list) 3>&1 | jq length"),
            &env,
            Duration::from_secs(10),
        );
        assert_eq!(rc, 0, "shell={shell} stderr: {err}");
        assert_eq!(out.trim(), "1", "shell={shell}");
        let _ = run_shell_with_timeout("/bin/sh", &stop_cmd, &env, Duration::from_secs(10));
    }

    // Pattern 2: parent shell holds `exec 3>&1` open while piping ghidra to jq (bash & zsh)
    for shell in ["/bin/bash", "/bin/zsh"] {
        if !Path::new(shell).exists() {
            continue;
        }
        let (rc, out, err) = run_shell_with_timeout(
            shell,
            &format!("exec 3>&1; {base} function list | jq length"),
            &env,
            Duration::from_secs(10),
        );
        assert_eq!(rc, 0, "shell={shell} stderr: {err}");
        assert_eq!(out.trim(), "1", "shell={shell}");
        let _ = run_shell_with_timeout("/bin/sh", &stop_cmd, &env, Duration::from_secs(10));
    }

    // Pattern 3: stderr capture FD swap with `ghidra | jq`
    for shell in ["/bin/bash", "/bin/zsh"] {
        if !Path::new(shell).exists() {
            continue;
        }
        let (rc, out, err) = run_shell_with_timeout(
            shell,
            &format!(
                "exec 3>&1; err=$( ({base} function list | jq length >&3) 2>&1 ); printf 'err=%d\\n' \"${{#err}}\""
            ),
            &env,
            Duration::from_secs(10),
        );
        assert_eq!(rc, 0, "shell={shell} stderr: {err}");
        assert!(out.contains("1\n"), "shell={shell} out: {out:?}");
        let _ = run_shell_with_timeout("/bin/sh", &stop_cmd, &env, Duration::from_secs(10));
    }

    // Pattern 3b: zsh inline FD-3 swap idiom (`err=$( (... >&3) 2>&1 ) 3>&1`)
    if Path::new("/bin/zsh").exists() {
        let (rc, out, err) = run_shell_with_timeout(
            "/bin/zsh",
            &format!(
                "err=$( ({base} function list | jq length >&3) 2>&1 ) 3>&1; printf 'err=%d\\n' \"${{#err}}\""
            ),
            &env,
            Duration::from_secs(10),
        );
        assert_eq!(rc, 0, "zsh inline swap stderr: {err}");
        assert!(out.contains("1\n"), "zsh inline swap out: {out:?}");
        let _ = run_shell_with_timeout("/bin/sh", &stop_cmd, &env, Duration::from_secs(10));
    }
}

#[cfg(unix)]
#[test]
fn failure_status_preserves_partial_json_and_rejects_empty_exports() {
    let mock = MockBridge::start("partial-output");
    let invoke = |args: &[&str]| {
        Command::new(assert_cmd::cargo::cargo_bin!("ghidra"))
            .envs(mock.env_pairs())
            .args(["--json", "--projects-dir"])
            .arg(&mock.projects_dir)
            .args(["--project", &mock.project_name])
            .args(args)
            .output()
            .unwrap()
    };
    mock.set_behavior(MockBehavior::Partial);
    let analysis = invoke(&["analyze"]);
    assert_eq!(analysis.status.code(), Some(1));
    let data: serde_json::Value = serde_json::from_slice(&analysis.stdout).unwrap();
    assert_eq!(data[0]["status"], "partial");
    assert_eq!(data[0]["data"]["function_count"], 1);
    let err = String::from_utf8_lossy(&analysis.stderr);
    assert!(err.contains("sample warning") && err.contains("analysis incomplete"));
    assert!(!err.contains("Analysis complete!"));
    mock.set_behavior(MockBehavior::Normal);
    let artifact = mock.home.path().join("empty.hex");
    std::fs::write(&artifact, []).unwrap();
    let export = invoke(&["program", "export", "hex", "-o", artifact.to_str().unwrap()]);
    assert!(!export.status.success());
    assert!(export.stdout.is_empty());
    assert!(String::from_utf8_lossy(&export.stderr).contains("empty export"));
    let batch = mock.home.path().join("sample.batch");
    std::fs::write(&batch, "function list\ninvalid-command\n").unwrap();
    let result = invoke(&["batch", batch.to_str().unwrap()]);
    assert_eq!(result.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&result.stdout).contains("invalid-command"));
    for args in [
        vec!["function", "list", "-o", "bogus"],
        vec!["decompile", "one", "--target", "two"],
        vec!["query", "bogus"],
    ] {
        let bad = invoke(&args);
        assert_eq!(bad.status.code(), Some(2));
        assert!(bad.stdout.is_empty());
    }
}
