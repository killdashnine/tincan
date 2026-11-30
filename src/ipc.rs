//! The daemon's local socket: newline-delimited JSON requests and responses.
//! The socket lives in a 0700 directory, so only this user can talk to it.

use serde_json::{Value, json};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// `$XDG_RUNTIME_DIR/tincan/daemon.sock`, or under the data directory when
/// there is no runtime directory.
pub fn socket_path(data_root: &std::path::Path) -> PathBuf {
    match std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        Some(dir) => PathBuf::from(dir).join("tincan").join("daemon.sock"),
        None => data_root.join("daemon.sock"),
    }
}

/// Unix socket paths are limited (108 bytes on Linux, 104 on macOS,
/// including the terminating NUL). Fail with a clear message instead of the
/// OS's "path must be shorter than SUN_LEN".
pub fn check_socket_path(path: &std::path::Path) -> Result<(), BoxError> {
    let len = path.as_os_str().len();
    if len >= 104 {
        return Err(format!(
            "the daemon socket path {} is {len} bytes, over the Unix limit of 103; set XDG_RUNTIME_DIR (or XDG_DATA_HOME) to a shorter directory",
            path.display()
        )
        .into());
    }
    Ok(())
}

/// Sends one request and returns the `result`, or the daemon's error.
pub async fn request(socket: &std::path::Path, request: Value) -> Result<Value, BoxError> {
    let stream = UnixStream::connect(socket).await?;
    let (read, mut write) = stream.into_split();
    let mut line = request.to_string();
    line.push('\n');
    write.write_all(line.as_bytes()).await?;
    let mut reader = BufReader::new(read);
    let mut response = String::new();
    reader.read_line(&mut response).await?;
    let v: Value = serde_json::from_str(&response).map_err(|e| format!("bad daemon response: {e}"))?;
    match v.get("error").and_then(Value::as_str) {
        Some(e) => Err(e.to_owned().into()),
        None => Ok(v.get("result").cloned().unwrap_or(Value::Null)),
    }
}

/// Connects to the daemon, starting it in the background if needed.
pub async fn ensure_daemon(data_root: &std::path::Path) -> Result<PathBuf, BoxError> {
    let socket = socket_path(data_root);
    check_socket_path(&socket)?;
    if request(&socket, json!({"op": "ping"})).await.is_ok() {
        return Ok(socket);
    }
    let exe = std::env::current_exe()?;
    let log_path = data_root.join("daemon.log");
    let log = std::fs::OpenOptions::new().create(true).append(true).open(&log_path)?;
    let mut command = std::process::Command::new(exe);
    command.arg("daemon").stdin(std::process::Stdio::null()).stdout(log.try_clone()?).stderr(log);
    // Own process group, so it outlives the session that started it.
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    command.spawn()?;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if request(&socket, json!({"op": "ping"})).await.is_ok() {
            return Ok(socket);
        }
    }
    Err(format!("the tincan daemon did not start; see {}", log_path.display()).into())
}
