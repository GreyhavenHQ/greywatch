//! Client for the host's local API: HTTP/1.1 over the
//! host's Unix socket. The host checks who connects (uid, the code
//! signature on macOS), so this shell holds no credential.

use std::path::PathBuf;
use std::time::Duration;

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager};

/// How long the host may take to answer one request. Long because a
/// sealed-content call waits for the user's answer there: Touch ID / password
/// in the macOS host, the polkit password prompt on Linux.
const CALL_TIMEOUT: Duration = Duration::from_secs(180);
/// Wait between reconnects of the live stream.
const RETRY: Duration = Duration::from_secs(3);

/// The socket: `GREYWATCH_API_SOCKET`, else the platform default.
pub fn socket_path() -> PathBuf {
    match std::env::var("GREYWATCH_API_SOCKET") {
        Ok(p) if !p.is_empty() => PathBuf::from(p),
        _ => default_socket(),
    }
}

#[cfg(target_os = "macos")]
fn default_socket() -> PathBuf {
    // The host app's store dir in its app-group container
    // (the state dir + "/local", see LocalLayer.storeDir).
    let home = std::env::var("HOME").unwrap_or_default();
    PathBuf::from(home).join("Library/Group Containers/group.co.greywatch/data/local/api.sock")
}

#[cfg(not(target_os = "macos"))]
fn default_socket() -> PathBuf {
    // greywatchd serves one socket for all users.
    PathBuf::from("/run/greywatch/local-api.sock")
}

/// Only these calls go through: the UI is bundled, but a bug in it must not
/// turn the shell into a general client of the socket.
pub fn check_request(method: &str, path: &str) -> Result<(), String> {
    if !matches!(method, "GET" | "PUT" | "POST" | "DELETE") {
        return Err(format!("method {method} not allowed"));
    }
    if !path.chars().all(|c| c.is_ascii_graphic()) {
        return Err("path must be URL-encoded".into());
    }
    // The host's router decodes each path segment before it matches
    // ("/v1/%75nlock" is "/v1/unlock"), so the checks see the decoded path.
    let route = path.split('?').next().unwrap_or_default();
    let decoded = percent_decode(route).ok_or("path not allowed")?;
    if !decoded.starts_with("/v1/") || decoded.contains("..") || path.contains('#') {
        return Err("path not allowed".into());
    }
    // The key unlock and the change proof are not for the UI.
    if decoded == "/v1/unlock"
        || decoded.starts_with("/v1/unlock/")
        || decoded == "/v1/confirm"
        || decoded.starts_with("/v1/confirm/")
    {
        return Err("path not allowed".into());
    }
    // The traffic export goes to a file (save_traffic_export), not into the
    // webview.
    if decoded == "/v1/http/export" {
        return Err("path not allowed".into());
    }
    // AI runs: the app lists, reads and cancels; only the
    // greywatch-ai helper creates and updates runs. Chats (threads of runs)
    // are read, and the shell adds its helper's new run to one.
    if decoded == "/v1/ai" || decoded.starts_with("/v1/ai/") {
        let seg: Vec<&str> = decoded
            .strip_prefix("/v1/ai/")
            .unwrap_or_default()
            .split('/')
            .collect();
        let id = |s: &str| !s.is_empty() && s.len() <= 19 && s.bytes().all(|b| b.is_ascii_digit());
        let ok = match (method, seg.as_slice()) {
            ("GET", ["runs"]) | ("GET", ["calls"]) | ("GET", ["threads"]) => true,
            ("GET", ["runs", n])
            | ("POST", ["runs", n, "cancel"])
            | ("GET", ["threads", n])
            | ("POST", ["threads", n, "runs"]) => id(n),
            _ => false,
        };
        if !ok {
            return Err("path not allowed".into());
        }
    }
    // Layout v2 lists: read only. A process is one segment
    // (its session, "<boot>:<pid>:<pidversion>", percent-encoded).
    let seg: Vec<&str> = decoded.trim_start_matches("/v1/").split('/').collect();
    // DELETE removes a program's file rules, nothing else.
    if method == "DELETE" && !matches!(seg.as_slice(), ["rules", "programs", id] if !id.is_empty())
    {
        return Err("path not allowed".into());
    }
    // Agent sessions: read only, one segment per session; the
    // agent list is read and replaced (Setup → Agents). A session's timeline
    // and Home: read only. Body capture settings: read, replaced, and turned on for a process's program. The
    // Files page: read only.
    if matches!(
        seg[0],
        "summary"
            | "processes"
            | "destinations"
            | "sessions"
            | "agents"
            | "home"
            | "capture"
            | "files"
            | "rules"
    ) {
        let ok = match (method, seg.as_slice()) {
            ("GET", ["summary"])
            | ("GET", ["processes"])
            | ("GET", ["destinations"])
            | ("GET", ["sessions"])
            | ("GET", ["agents"])
            | ("PUT", ["agents"])
            | ("GET", ["home"])
            | ("GET", ["capture"])
            | ("PUT", ["capture"])
            | ("POST", ["capture", "app"])
            | ("GET", ["files", "sensitive"])
            | ("GET", ["files", "reads"])
            | ("GET", ["rules"])
            | ("PUT", ["rules", "all"])
            | ("POST", ["rules", "programs"])
            | ("POST", ["rules", "preview"]) => true,
            // File rules: a program's card is one segment
            // (its profile id, percent-encoded).
            ("PUT", ["rules", "programs", id]) | ("DELETE", ["rules", "programs", id]) => {
                !id.is_empty()
            }
            ("GET", ["processes", s])
            | ("GET", ["sessions", s])
            | ("GET", ["sessions", s, "timeline"])
            | ("GET", ["sessions", s, "timeline", "overview"]) => !s.is_empty(),
            _ => false,
        };
        if !ok {
            return Err("path not allowed".into());
        }
    }
    Ok(())
}

/// Decodes %XX sequences; None for a malformed one or a result that is not
/// UTF-8.
fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[derive(Serialize)]
pub struct Reply {
    pub status: u16,
    pub body: String,
}

/// One API call. The UI parses the body (JSON, or NDJSON for the export).
#[tauri::command]
pub async fn api(method: String, path: String, body: Option<String>) -> Result<Reply, String> {
    check_request(&method, &path)?;
    call(&method, &path, body).await
}

/// One API call that this shell makes itself, not for the UI: it skips
/// check_request, which refuses such routes to the webview (the app ticket
/// for an AI run).
pub(crate) async fn shell_call(
    method: &str,
    path: &str,
    body: Option<String>,
) -> Result<Reply, String> {
    call(method, path, body).await
}

async fn call(method: &str, path: &str, body: Option<String>) -> Result<Reply, String> {
    transport::call(&socket_path(), method, path, body).await
}

/// The host changed the user's session variables: a notice for this
/// shell, not for the user.
fn is_environment_changed(v: &serde_json::Value) -> bool {
    v.get("kind").and_then(|k| k.as_str()) == Some("environment_changed")
}

/// Writes one day's audit export (metadata only) to the
/// Downloads folder and returns the file path.
#[tauri::command]
pub async fn save_audit_export(app: AppHandle, day: String) -> Result<String, String> {
    let valid = day.len() == 10
        && day.char_indices().all(|(i, c)| {
            if i == 4 || i == 7 {
                c == '-'
            } else {
                c.is_ascii_digit()
            }
        });
    if !valid {
        return Err("day must be YYYY-MM-DD".into());
    }
    let r = api("GET".into(), format!("/v1/audit/export?day={day}"), None).await?;
    if r.status != 200 {
        return Err(format!("export failed ({}): {}", r.status, r.body));
    }
    let dir = app.path().download_dir().map_err(|e| e.to_string())?;
    let file = dir.join(format!("greywatch-audit-{day}.ndjson"));
    tokio::fs::write(&file, r.body)
        .await
        .map_err(|e| e.to_string())?;
    Ok(file.display().to_string())
}

/// Writes the HTTP requests that `query` selects, with their bodies, to a HAR
/// file `<name>.har` in the Downloads folder and returns its path. The file is
/// private to the user, and it appears under its name only when it is whole.
#[tauri::command]
pub async fn save_traffic_export(
    app: AppHandle,
    query: String,
    name: String,
) -> Result<String, String> {
    if !query.chars().all(|c| c.is_ascii_graphic() && c != '#') {
        return Err("query must be URL-encoded".into());
    }
    let dir = app.path().download_dir().map_err(|e| e.to_string())?;
    // The unlock first, as a call of its own: it can ask the user.
    let r = call("POST", "/v1/open", None).await?;
    if r.status >= 300 {
        return Err(reply_error(&r));
    }
    let path = format!("/v1/http/export?{query}");
    let file = transport::download(&socket_path(), &path, &dir, &export_base(&name)).await?;
    Ok(file.display().to_string())
}

/// The API error's text, else the status.
fn reply_error(r: &Reply) -> String {
    serde_json::from_str::<serde_json::Value>(&r.body)
        .ok()
        .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_string))
        .unwrap_or_else(|| format!("export failed ({})", r.status))
}

/// name with only plain characters, as the base of an export's file name.
fn export_base(name: &str) -> String {
    let plain: String = name
        .chars()
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' | '.' => c,
            _ => '_',
        })
        .take(120)
        .collect();
    match plain.trim_start_matches('.') {
        "" => "greywatch-traffic".to_string(),
        s => s.to_string(),
    }
}

/// The link state last sent as `api-state` ("" until the first: the UI
/// shows "connecting"). The stream usually connects before the UI listens,
/// so the UI also reads it once with `api_state`.
static LINK: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

fn set_link(app: &AppHandle, state: String) {
    if let Ok(mut l) = LINK.lock() {
        l.clone_from(&state);
    }
    let _ = app.emit("api-state", state);
}

/// The link state now: "connecting", "up" or "down: <reason>".
#[tauri::command]
pub fn api_state() -> String {
    match LINK.lock() {
        Ok(l) if !l.is_empty() => l.clone(),
        _ => "connecting".into(),
    }
}

/// The user's home folder as the store keeps paths, so the UI writes it
/// as "~" and nothing else (not /Users/Shared).
#[tauri::command]
pub fn home_dir() -> Option<String> {
    canon_home(&std::env::var("HOME").ok()?)
}

/// A home folder in the store's form: a trailing separator goes. None
/// when not absolute.
fn canon_home(h: &str) -> Option<String> {
    let h = h.trim_end_matches('/');
    (h.starts_with('/') && h.len() > 1).then(|| h.to_string())
}

/// Keeps the live stream open and forwards it to the UI: `api-change` with
/// each Change, `api-notice` with each Notice (for example a learned MITM
/// bypass), and `api-state` with "up" or "down: <reason>" (also kept for
/// `api_state`).
pub fn spawn_stream(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        loop {
            let err = transport::stream(&socket_path(), |ev| match ev {
                transport::StreamEvent::Up => {
                    set_link(&app, "up".into());
                }
                transport::StreamEvent::Data(name, v) => {
                    if name == "notice" && is_environment_changed(&v) {
                        // For this shell, not the user.
                        return;
                    }
                    let ev = if name == "notice" {
                        "api-notice"
                    } else {
                        "api-change"
                    };
                    let _ = app.emit(ev, v);
                }
            })
            .await
            .err()
            .unwrap_or_else(|| "stream ended".into());
            set_link(&app, format!("down: {err}"));
            tokio::time::sleep(RETRY).await;
        }
    });
}

/// The confirmation grace: the host's secret for the last
/// confirmed change. It goes with later changes, so the settings ask once in
/// 5 minutes. Only this shell has it; the UI never sees it.
static GRACE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
const GRACE_HEADER: &str = "x-greywatch-confirm-grace";

fn grace() -> Option<String> {
    GRACE.lock().ok().and_then(|g| g.clone())
}

/// Keeps the secret an answer carries.
fn keep_grace(h: &hyper::HeaderMap) {
    if let Some(v) = h.get(GRACE_HEADER).and_then(|v| v.to_str().ok()) {
        if let Ok(mut g) = GRACE.lock() {
            *g = Some(v.to_string());
        }
    }
}

mod transport {
    use std::path::Path;

    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::{Request, Response};
    use hyper_util::rt::TokioIo;

    use super::Reply;

    async fn connect(sock: &Path) -> Result<tokio::net::UnixStream, String> {
        tokio::net::UnixStream::connect(sock)
            .await
            .map_err(|e| format!("cannot reach the Greywatch host at {}: {e}", sock.display()))
    }

    async fn send(
        sock: &Path,
        method: &str,
        path: &str,
        body: Option<Bytes>,
    ) -> Result<Response<hyper::body::Incoming>, String> {
        let stream = connect(sock).await?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| e.to_string())?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "localhost");
        if body.is_some() {
            req = req.header("content-type", "application/json");
        }
        if method != "GET" {
            if let Some(g) = super::grace() {
                req = req.header(super::GRACE_HEADER, g);
            }
        }
        let req = req
            .body(Full::new(body.unwrap_or_default()))
            .map_err(|e| e.to_string())?;
        sender.send_request(req).await.map_err(|e| e.to_string())
    }

    pub async fn call(
        sock: &Path,
        method: &str,
        path: &str,
        body: Option<String>,
    ) -> Result<Reply, String> {
        call_bytes(sock, method, path, body.map(Bytes::from)).await
    }

    /// One call, with the time limit.
    pub async fn call_bytes(
        sock: &Path,
        method: &str,
        path: &str,
        body: Option<Bytes>,
    ) -> Result<Reply, String> {
        tokio::time::timeout(super::CALL_TIMEOUT, exchange(sock, method, path, body))
            .await
            .map_err(|_| "the host did not answer in time".to_string())?
    }

    async fn exchange(
        sock: &Path,
        method: &str,
        path: &str,
        body: Option<Bytes>,
    ) -> Result<Reply, String> {
        let resp = send(sock, method, path, body).await?;
        let status = resp.status().as_u16();
        super::keep_grace(resp.headers());
        let bytes = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| e.to_string())?
            .to_bytes();
        Ok(Reply {
            status,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        })
    }

    /// GETs path into a new file in dir: `<base>.har`, or `<base>-2.har`,
    /// `<base>-3.har`, … when that name is taken. Returns the file. The bytes
    /// go to a temporary file of this call first, which is removed when the
    /// transfer fails or the host breaks it off. No file that is there
    /// already is written to, replaced or removed.
    pub async fn download(
        sock: &Path,
        path: &str,
        dir: &Path,
        base: &str,
    ) -> Result<std::path::PathBuf, String> {
        let mut part = None;
        let r = match download_to(sock, path, dir, base, &mut part).await {
            Ok(()) => match &part {
                Some(part) => publish(part, dir, base).map_err(|e| e.to_string()),
                None => Err("the export has no file".to_string()),
            },
            Err(e) => Err(e),
        };
        if let Some(part) = part {
            let _ = tokio::fs::remove_file(&part).await;
        }
        r
    }

    /// Opens a new file `.<base>.<n>.part` in dir, private to the user.
    async fn new_part(
        dir: &Path,
        base: &str,
    ) -> std::io::Result<(tokio::fs::File, std::path::PathBuf)> {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let mut opt = tokio::fs::OpenOptions::new();
        opt.write(true).create_new(true);
        opt.mode(0o600);
        loop {
            let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let part = dir.join(format!(".{base}.{}-{n}.part", std::process::id()));
            match opt.open(&part).await {
                Ok(f) => return Ok((f, part)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// Gives the whole file `part` the first free export name in dir. A link
    /// fails when the name is taken, so no other file is replaced.
    fn publish(part: &Path, dir: &Path, base: &str) -> std::io::Result<std::path::PathBuf> {
        let mut file = dir.join(format!("{base}.har"));
        let mut n = 2;
        loop {
            match std::fs::hard_link(part, &file) {
                Ok(()) => return Ok(file),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    file = dir.join(format!("{base}-{n}.har"));
                    n += 1;
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// part becomes the temporary file as soon as this call has made it.
    async fn download_to(
        sock: &Path,
        path: &str,
        dir: &Path,
        base: &str,
        part: &mut Option<std::path::PathBuf>,
    ) -> Result<(), String> {
        use tokio::io::AsyncWriteExt;
        let late = |_| "the host did not answer in time".to_string();
        let sent = send(sock, "GET", path, None);
        let resp = tokio::time::timeout(super::CALL_TIMEOUT, sent)
            .await
            .map_err(late)??;
        let status = resp.status().as_u16();
        let mut body = resp.into_body();
        if status != 200 {
            let b = body.collect().await.map_err(|e| e.to_string())?.to_bytes();
            return Err(super::reply_error(&Reply {
                status,
                body: String::from_utf8_lossy(&b).into_owned(),
            }));
        }
        let (mut out, made) = new_part(dir, base).await.map_err(|e| e.to_string())?;
        *part = Some(made);
        // The limit is for each piece: the whole can take long.
        while let Some(frame) = tokio::time::timeout(super::CALL_TIMEOUT, body.frame())
            .await
            .map_err(late)?
        {
            let frame = frame.map_err(|e| format!("the export stopped before its end: {e}"))?;
            if let Some(data) = frame.data_ref() {
                out.write_all(data).await.map_err(|e| e.to_string())?;
            }
        }
        out.flush().await.map_err(|e| e.to_string())
    }

    pub enum StreamEvent {
        Up,
        Data(String, serde_json::Value),
    }

    /// Reads the SSE stream until it ends. Returns Ok when the host closed it.
    pub async fn stream(sock: &Path, mut on: impl FnMut(StreamEvent)) -> Result<(), String> {
        let resp = send(sock, "GET", "/v1/events/stream", None).await?;
        if resp.status() != 200 {
            return Err(format!("stream status {}", resp.status()));
        }
        on(StreamEvent::Up);
        let mut body = resp.into_body();
        let mut buf = String::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|e| e.to_string())?;
            if let Some(data) = frame.data_ref() {
                buf.push_str(&String::from_utf8_lossy(data));
                for (name, data) in super::sse_events(&mut buf) {
                    on(StreamEvent::Data(name, data));
                }
            }
        }
        Ok(())
    }
}

/// Takes the complete SSE events out of buf and returns (event name, JSON
/// data). The name defaults to "message", as in SSE. Comments (keepalives)
/// are skipped; a partial event stays in buf.
pub fn sse_events(buf: &mut String) -> Vec<(String, serde_json::Value)> {
    let mut out = Vec::new();
    while let Some(end) = buf.find("\n\n") {
        let event: String = buf.drain(..end + 2).collect();
        let mut name = String::from("message");
        for line in event.lines() {
            if let Some(n) = line.strip_prefix("event: ") {
                name = n.to_string();
            } else if let Some(data) = line.strip_prefix("data: ") {
                if let Ok(v) = serde_json::from_str(data) {
                    out.push((name.clone(), v));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A whole export gets its name; one that the host breaks off, or
    /// refuses, leaves no file.
    #[tokio::test]
    async fn export_is_whole_or_absent() {
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = std::env::temp_dir().join(format!("gw-export-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("s.sock");
        let l = tokio::net::UnixListener::bind(&sock).unwrap();
        let head = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\n{}\r\n";
        let no =
            "HTTP/1.1 404 Not Found\r\ncontent-length: 25\r\n\r\n{\"error\":\"nothing there\"}";
        let whole = format!("{head}0\r\n\r\n");
        let answers = [whole.clone(), head.to_string(), no.to_string(), whole];
        let server = tokio::spawn(async move {
            for a in answers {
                let (mut s, _) = l.accept().await.unwrap();
                let mut b = vec![0u8; 4096];
                let _ = s.read(&mut b).await.unwrap();
                s.write_all(a.as_bytes()).await.unwrap();
            }
        });
        let base = export_base("../traffic node");
        assert_eq!(base, "_traffic_node");
        // Files of another export: they stay as they are.
        let part = dir.join("_traffic_node.har.part");
        let taken = dir.join("_traffic_node-2.har");
        std::fs::write(&part, "theirs").unwrap();
        std::fs::write(&taken, "theirs").unwrap();
        let get = || transport::download(&sock, "/v1/http/export?", &dir, &base);
        let file = get().await.unwrap();
        assert_eq!(file, dir.join("_traffic_node.har"));
        assert_eq!(std::fs::read(&file).unwrap(), b"{}");
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let e = get().await.unwrap_err();
        assert!(e.contains("stopped before its end"), "{e}");
        let e = get().await.unwrap_err();
        assert_eq!(e, "nothing there");
        // The two taken names are passed over.
        let third = get().await.unwrap();
        assert_eq!(third, dir.join("_traffic_node-3.har"));
        server.await.unwrap();
        assert_eq!(std::fs::read(&part).unwrap(), b"theirs");
        assert_eq!(std::fs::read(&taken).unwrap(), b"theirs");
        let left = std::fs::read_dir(&dir).unwrap().count();
        assert_eq!(
            left, 5,
            "the socket, the two exports and the two other files"
        );
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(check_request("GET", "/v1/http/export?exe=node").is_err());
    }

    /// The secret of a confirmed change goes with later changes, not with
    /// reads, and not to the UI.
    #[tokio::test]
    async fn grace_goes_with_changes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let sock = std::env::temp_dir().join(format!("gw-grace-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock);
        let l = tokio::net::UnixListener::bind(&sock).unwrap();
        let server = tokio::spawn(async move {
            let mut seen = Vec::new();
            for n in 0..4 {
                let (mut s, _) = l.accept().await.unwrap();
                let mut b = vec![0u8; 4096];
                let k = s.read(&mut b).await.unwrap();
                seen.push(String::from_utf8_lossy(&b[..k]).to_lowercase());
                let secret = if n == 0 {
                    "X-Greywatch-Confirm-Grace: s3cret\r\n"
                } else {
                    ""
                };
                let r = format!(
                    "HTTP/1.1 200 OK\r\n{secret}content-length: 2\r\nconnection: close\r\n\r\n{{}}"
                );
                s.write_all(r.as_bytes()).await.unwrap();
            }
            seen
        });
        let body = || Some("{}".to_string());
        let r = transport::call(&sock, "PUT", "/v1/settings", body())
            .await
            .unwrap();
        assert_eq!((r.status, r.body.as_str()), (200, "{}"));
        transport::call(&sock, "GET", "/v1/settings", None)
            .await
            .unwrap();
        transport::call(&sock, "PUT", "/v1/settings", body())
            .await
            .unwrap();
        transport::call(&sock, "PUT", "/v1/settings", body())
            .await
            .unwrap();
        let seen = server.await.unwrap();
        let has: Vec<bool> = seen
            .iter()
            .map(|r| r.contains("x-greywatch-confirm-grace: s3cret"))
            .collect();
        assert_eq!(has, [false, false, true, true]);
        let _ = std::fs::remove_file(&sock);
    }

    #[test]
    fn home_forms() {
        assert_eq!(canon_home("/Users/me").as_deref(), Some("/Users/me"));
        assert_eq!(canon_home("/home/me/").as_deref(), Some("/home/me"));
        assert_eq!(canon_home("/"), None);
        assert_eq!(canon_home("me"), None);
    }

    #[test]
    fn environment_notice() {
        let n = |kind: &str| serde_json::json!({ "ts": 1, "kind": kind });
        assert!(is_environment_changed(&n("environment_changed")));
        assert!(!is_environment_changed(&n("bypass_learned")));
        assert!(!is_environment_changed(&serde_json::json!({})));
    }

    #[test]
    fn requests_are_limited() {
        assert!(check_request("GET", "/v1/status").is_ok());
        assert!(check_request("PUT", "/v1/profiles").is_ok());
        assert!(check_request("POST", "/v1/grace/end").is_ok());
        assert!(check_request("DELETE", "/v1/status").is_err());
        assert!(check_request("GET", "/v2/x").is_err());
        assert!(check_request("GET", "/v1/../x").is_err());
        assert!(check_request("GET", "/v1/search?q=a b").is_err());
        assert!(check_request("GET", "http://evil/v1/").is_err());
        // The key unlock is the shell's own.
        assert!(check_request("GET", "/v1/unlock/challenge").is_err());
        assert!(check_request("GET", "/v1/confirm/challenge").is_err());
        assert!(check_request("GET", "/v1/%63onfirm/challenge").is_err());
        assert!(check_request("POST", "/v1/unlock").is_err());
        assert!(check_request("PUT", "/v1/unlock/key").is_err());
        // Encoded, as the host's router decodes it.
        assert!(check_request("PUT", "/v1/%75nlock/key").is_err());
        assert!(check_request("POST", "/v1/%75%6elock").is_err());
        assert!(check_request("GET", "/v1/%2e%2e/x").is_err());
        assert!(check_request("GET", "/v1/x%zz").is_err());
        assert!(check_request("GET", "/v1/conversations/claude%3Aabc?open=1").is_ok());
        assert!(check_request("GET", "/v1/search?q=%75nlock").is_ok());
        assert!(check_request("POST", "/v1/lock").is_ok());
        // AI: list, read and cancel runs, the call log; nothing else.
        assert!(check_request("GET", "/v1/ai/runs?limit=50&after=abc").is_ok());
        assert!(check_request("GET", "/v1/ai/runs/12").is_ok());
        assert!(check_request("POST", "/v1/ai/runs/12/cancel").is_ok());
        assert!(check_request("GET", "/v1/ai/calls?client=Claude%20Code").is_ok());
        assert!(check_request("POST", "/v1/ai/runs").is_err());
        assert!(check_request("PUT", "/v1/ai/runs/12").is_err());
        assert!(check_request("PUT", "/v1/ai/runs/1%32").is_err());
        assert!(check_request("GET", "/v1/ai/runs/x").is_err());
        assert!(check_request("GET", "/v1/ai/runs/").is_err());
        assert!(check_request("GET", "/v1/ai/runs/12/cancel").is_err());
        assert!(check_request("POST", "/v1/ai/calls").is_err());
        assert!(check_request("GET", "/v1/ai").is_err());
        assert!(check_request("GET", "/v1/ai/other").is_err());
        assert!(check_request("GET", "/v1/ai/threads?limit=50").is_ok());
        assert!(check_request("GET", "/v1/ai/threads/12").is_ok());
        assert!(check_request("GET", "/v1/ai/threads/x").is_err());
        assert!(check_request("POST", "/v1/ai/threads").is_err());
        assert!(check_request("PUT", "/v1/ai/threads/12").is_err());
        assert!(check_request("GET", "/v1/ai/threads/12/runs").is_err());
        assert!(check_request("POST", "/v1/ai/threads/12/runs").is_ok());
        assert!(check_request("POST", "/v1/ai/threads/x/runs").is_err());
        assert!(check_request("PUT", "/v1/ai/threads/12/runs").is_err());
        // The app ticket is the shell's own call (ai::app_ticket), not the UI's.
        assert!(check_request("POST", "/v1/ai/app-ticket").is_err());
        assert!(check_request("POST", "/v1/%61i/app-ticket").is_err());
        assert!(check_request("GET", "/v1/%61i/runs/1").is_ok());
        assert!(check_request("PUT", "/v1/%61i/runs/1").is_err());
    }

    #[test]
    fn layout_v2_routes() {
        assert!(check_request("GET", "/v1/summary?from=1700000000000").is_ok());
        assert!(check_request("GET", "/v1/summary").is_ok());
        assert!(check_request(
            "GET",
            "/v1/processes?from=1&q=node&sort=flows&order=desc&limit=200&after=abc"
        )
        .is_ok());
        assert!(check_request("GET", "/v1/processes/B1%3A1234%3A2?from=1").is_ok());
        assert!(check_request("GET", "/v1/processes/9F2C-41%3A88%3A1").is_ok());
        assert!(check_request("GET", "/v1/destinations?sort=flows&order=desc&q=api").is_ok());
        assert!(check_request("GET", "/v1/%64estinations").is_ok());
        // Read only, and no deeper paths.
        assert!(check_request("POST", "/v1/summary").is_err());
        assert!(check_request("PUT", "/v1/processes").is_err());
        assert!(check_request("POST", "/v1/processes/B1%3A1%3A1").is_err());
        assert!(check_request("PUT", "/v1/%64estinations").is_err());
        assert!(check_request("GET", "/v1/processes/").is_err());
        assert!(check_request("GET", "/v1/processes/a/b").is_err());
        assert!(check_request("GET", "/v1/processes/a%2Fb").is_err());
        assert!(check_request("GET", "/v1/summary/x").is_err());
        assert!(check_request("GET", "/v1/destinations/x").is_err());
        assert!(check_request("GET", "/v1/processes/%2e%2e").is_err());
    }

    #[test]
    fn agent_session_routes() {
        assert!(check_request(
            "GET",
            "/v1/sessions?from=1&q=claude&state=running&sort=started&order=desc&limit=200&after=abc"
        )
        .is_ok());
        assert!(check_request("GET", "/v1/sessions/B1%3A1234%3A2?from=1").is_ok());
        assert!(check_request("GET", "/v1/%73essions").is_ok());
        assert!(check_request("GET", "/v1/agents").is_ok());
        assert!(check_request("PUT", "/v1/agents").is_ok());
        assert!(check_request("PUT", "/v1/%61gents").is_ok());
        // Sessions are read only; no deeper paths.
        assert!(check_request("PUT", "/v1/sessions").is_err());
        assert!(check_request("POST", "/v1/sessions/B1%3A1%3A1").is_err());
        assert!(check_request("PUT", "/v1/sessions/B1%3A1%3A1").is_err());
        assert!(check_request("POST", "/v1/agents").is_err());
        assert!(check_request("GET", "/v1/sessions/").is_err());
        assert!(check_request("GET", "/v1/sessions/a/b").is_err());
        assert!(check_request("GET", "/v1/sessions/a%2Fb").is_err());
        assert!(check_request("GET", "/v1/sessions/%2e%2e").is_err());
        assert!(check_request("GET", "/v1/agents/x").is_err());
        assert!(check_request("PUT", "/v1/agents/claude-code").is_err());
    }

    #[test]
    fn rules_routes() {
        assert!(check_request("GET", "/v1/rules").is_ok());
        assert!(check_request("PUT", "/v1/rules/all").is_ok());
        assert!(check_request("POST", "/v1/rules/programs").is_ok());
        assert!(check_request("POST", "/v1/rules/preview").is_ok());
        assert!(check_request("PUT", "/v1/rules/programs/rules%3Aclaude").is_ok());
        assert!(check_request("DELETE", "/v1/rules/programs/rules%3Aclaude").is_ok());
        assert!(check_request("DELETE", "/v1/%72ules/programs/x").is_ok());
        // Nothing else, and DELETE only there.
        assert!(check_request("DELETE", "/v1/rules/programs").is_err());
        assert!(check_request("DELETE", "/v1/rules/all").is_err());
        assert!(check_request("DELETE", "/v1/profiles").is_err());
        assert!(check_request("DELETE", "/v1/status").is_err());
        assert!(check_request("PUT", "/v1/rules").is_err());
        assert!(check_request("POST", "/v1/rules/all").is_err());
        assert!(check_request("GET", "/v1/rules/programs").is_err());
        assert!(check_request("PUT", "/v1/rules/programs/").is_err());
        assert!(check_request("PUT", "/v1/rules/programs/a/b").is_err());
        assert!(check_request("PUT", "/v1/rules/programs/a%2Fb").is_err());
        assert!(check_request("DELETE", "/v1/rules/programs/%2e%2e").is_err());
        assert!(check_request("PATCH", "/v1/rules/all").is_err());
    }

    #[test]
    fn timeline_and_home_routes() {
        assert!(check_request(
            "GET",
            "/v1/sessions/B1%3A1234%3A2/timeline?from=1&limit=50&after=abc&content=1"
        )
        .is_ok());
        assert!(check_request("GET", "/v1/sessions/B1%3A1%3A1/%74imeline").is_ok());
        assert!(check_request("GET", "/v1/home?from=1700000000000").is_ok());
        assert!(check_request("GET", "/v1/home").is_ok());
        // Read only; no other sub-paths.
        assert!(check_request("POST", "/v1/sessions/B1%3A1%3A1/timeline").is_err());
        assert!(check_request("PUT", "/v1/sessions/B1%3A1%3A1/timeline").is_err());
        assert!(check_request("GET", "/v1/sessions//timeline").is_err());
        assert!(check_request("GET", "/v1/sessions/B1%3A1%3A1/other").is_err());
        assert!(check_request(
            "GET",
            "/v1/sessions/B1%3A1%3A1/timeline/overview?from=1&buckets=200"
        )
        .is_ok());
        assert!(check_request("POST", "/v1/sessions/B1%3A1%3A1/timeline/overview").is_err());
        assert!(check_request("GET", "/v1/sessions/B1%3A1%3A1/timeline/x").is_err());
        assert!(check_request("POST", "/v1/home").is_err());
        assert!(check_request("PUT", "/v1/home").is_err());
        assert!(check_request("GET", "/v1/home/x").is_err());
    }

    #[test]
    fn files_routes() {
        assert!(check_request("GET", "/v1/files/sensitive?from=1&q=ssh&category=ssh").is_ok());
        assert!(check_request("GET", "/v1/files/reads?q=%2FUsers").is_ok());
        assert!(check_request("GET", "/v1/%66iles/sensitive").is_ok());
        // Read only; no other sub-paths.
        assert!(check_request("PUT", "/v1/files/sensitive").is_err());
        assert!(check_request("POST", "/v1/files/reads").is_err());
        assert!(check_request("GET", "/v1/files").is_err());
        assert!(check_request("GET", "/v1/files/other").is_err());
        assert!(check_request("GET", "/v1/files/sensitive/x").is_err());
    }

    #[test]
    fn capture_routes() {
        assert!(check_request("GET", "/v1/capture").is_ok());
        assert!(check_request("PUT", "/v1/capture").is_ok());
        assert!(check_request("POST", "/v1/capture/app").is_ok());
        assert!(check_request("POST", "/v1/%63apture/app").is_ok());
        assert!(check_request("POST", "/v1/capture").is_err());
        assert!(check_request("GET", "/v1/capture/app").is_err());
        assert!(check_request("PUT", "/v1/capture/app").is_err());
        assert!(check_request("POST", "/v1/capture/app/x").is_err());
        assert!(check_request("GET", "/v1/capture/x").is_err());
    }

    #[test]
    fn sse_parsing() {
        let mut buf = String::from(": keepalive\n\nevent: change\ndata: {\"ts\":1,\"rows\":2}\n\nevent: change\ndata: {\"ts\"");
        let ev = sse_events(&mut buf);
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].0, "change");
        assert_eq!(ev[0].1["rows"], 2);
        let mut n = String::from("event: notice\ndata: {\"kind\":\"bypass_learned\"}\n\n");
        let ev = sse_events(&mut n);
        assert_eq!(ev[0].0, "notice");
        assert_eq!(ev[0].1["kind"], "bypass_learned");
        assert_eq!(buf, "event: change\ndata: {\"ts\"");
    }
}
