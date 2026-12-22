//! AI analysis: the shell starts the `greywatch-ai`
//! helper that ships next to the app (a Tauri sidecar), keeps the model
//! settings in the app's config dir and the model's API key in the OS
//! credential store (Keychain, Secret Service).
//!
//! The API key goes only to the helper's stdin: never to the UI, a file,
//! a log or the local API.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::ipc::Channel;
use tauri::{AppHandle, Manager, State};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::oneshot;

const HELPER: &str = "greywatch-ai";

/// The credential store entry of the model's API key.
const KEY_SERVICE: &str = "co.greywatch.desktop";
const KEY_USER: &str = "ai-api-key";
/// The model settings file in the app's config dir.
const CONFIG_FILE: &str = "ai.json";

/// How long the helper may take to create the run.
const START_TIMEOUT: Duration = Duration::from_secs(60);
/// How long the model list may take (the helper gives up after 30 s).
const MODELS_TIMEOUT: Duration = Duration::from_secs(45);
/// The tail of the helper's stderr kept for an error message.
const STDERR_TAIL: usize = 2048;

/// A command's error as the UI's ApiError: text and an API error code
/// (`ai_off`, `ai_token_cap`, …) when there is one.
#[derive(Debug, Serialize)]
pub struct AiError {
    error: String,
    code: String,
}

impl From<String> for AiError {
    fn from(error: String) -> Self {
        AiError {
            error,
            code: String::new(),
        }
    }
}

impl From<&str> for AiError {
    fn from(error: &str) -> Self {
        error.to_string().into()
    }
}

type Result<T> = std::result::Result<T, AiError>;

/// Runs started by this app that are still going: run id → stop signal.
#[derive(Default)]
pub struct Runs(Mutex<HashMap<i64, oneshot::Sender<()>>>);

// --- model settings --------------------------------------------------------

/// The model settings. Not in the store: the host must not learn where the
/// user's model is.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct AiConfig {
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub model: String,
}

impl AiConfig {
    fn check(&self) -> std::result::Result<(), String> {
        let u = self.base_url.as_str();
        if !u.is_empty() {
            let rest = u
                .strip_prefix("https://")
                .or_else(|| u.strip_prefix("http://"))
                .ok_or("the base URL must start with http:// or https://")?;
            if rest.is_empty() || rest.starts_with('/') {
                return Err("the base URL has no host".into());
            }
            if u.len() > 2048 || u.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err("the base URL must be one URL without spaces".into());
            }
            if u.contains('?') || u.contains('#') {
                return Err("the base URL must not have a query or fragment".into());
            }
        }
        if self.model.len() > 256 || self.model.chars().any(char::is_control) {
            return Err("the model name is not valid".into());
        }
        Ok(())
    }
}

fn config_path(app: &AppHandle) -> std::result::Result<PathBuf, String> {
    let dir = app.path().app_config_dir().map_err(|e| e.to_string())?;
    Ok(dir.join(CONFIG_FILE))
}

async fn load_config(app: &AppHandle) -> std::result::Result<AiConfig, String> {
    match tokio::fs::read(config_path(app)?).await {
        Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("{CONFIG_FILE}: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(AiConfig::default()),
        Err(e) => Err(format!("{CONFIG_FILE}: {e}")),
    }
}

#[tauri::command]
pub async fn ai_config_get(app: AppHandle) -> Result<AiConfig> {
    Ok(load_config(&app).await?)
}

#[tauri::command]
pub async fn ai_config_set(app: AppHandle, base_url: String, model: String) -> Result<AiConfig> {
    let cfg = AiConfig {
        base_url: base_url.trim().trim_end_matches('/').to_string(),
        model: model.trim().to_string(),
    };
    cfg.check()?;
    let path = config_path(&app)?;
    if let Some(dir) = path.parent() {
        tokio::fs::create_dir_all(dir)
            .await
            .map_err(|e| e.to_string())?;
    }
    // Write and rename: a crash never leaves half a file.
    let tmp = path.with_extension("json.tmp");
    let body = serde_json::to_vec_pretty(&cfg).map_err(|e| e.to_string())?;
    tokio::fs::write(&tmp, body)
        .await
        .map_err(|e| e.to_string())?;
    tokio::fs::rename(&tmp, &path)
        .await
        .map_err(|e| e.to_string())?;
    Ok(cfg)
}

// --- API key (OS credential store) -----------------------------------------

fn key_entry() -> std::result::Result<keyring::Entry, String> {
    keyring::Entry::new(KEY_SERVICE, KEY_USER).map_err(|e| format!("credential store: {e}"))
}

/// The stored key, or "" when there is none (local models need none).
async fn read_key() -> std::result::Result<String, String> {
    blocking(|| match key_entry()?.get_password() {
        Ok(k) => Ok(k),
        Err(keyring::Error::NoEntry) => Ok(String::new()),
        Err(e) => Err(format!("credential store: {e}")),
    })
    .await
}

/// Credential stores block (D-Bus, Keychain prompts): off the async threads.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> std::result::Result<T, String> + Send + 'static,
) -> std::result::Result<T, String> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn ai_key_set(key: String) -> Result<()> {
    let key = key.trim().to_string();
    if key.is_empty() || key.len() > 8192 || key.chars().any(char::is_control) {
        return Err("the API key is empty or not valid".into());
    }
    Ok(blocking(move || {
        key_entry()?
            .set_password(&key)
            .map_err(|e| format!("credential store: {e}"))
    })
    .await?)
}

#[tauri::command]
pub async fn ai_key_clear() -> Result<()> {
    Ok(blocking(|| match key_entry()?.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(format!("credential store: {e}")),
    })
    .await?)
}

/// Whether a key is stored. The key itself never goes to the UI.
#[tauri::command]
pub async fn ai_key_present() -> Result<bool> {
    Ok(!read_key().await?.is_empty())
}

// --- the helper ------------------------------------------------------------

/// The helper ships next to the app's executable (Tauri's externalBin:
/// the desktop app's Contents/MacOS, /usr/bin on Linux; target/<profile>
/// in a dev build).
fn helper_path() -> std::result::Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("own path: {e}"))?;
    let p = exe.parent().ok_or("own path has no folder")?.join(HELPER);
    if !p.is_file() {
        return Err(format!("the AI helper is missing: {}", p.display()));
    }
    Ok(p)
}

fn helper(sub: &str) -> std::result::Result<Command, String> {
    let mut c = Command::new(helper_path()?);
    c.arg(sub)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    Ok(c)
}

/// Writes the request on the child's stdin and closes it.
async fn send_stdin(child: &mut Child, req: &Value) -> std::result::Result<(), String> {
    let mut stdin = child.stdin.take().ok_or("helper stdin")?;
    let mut body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    body.push(b'\n');
    let r = stdin.write_all(&body).await;
    // The request holds the API key: do not keep it around.
    body.fill(0);
    r.map_err(|e| format!("helper stdin: {e}"))
}

/// Collects the tail of the child's stderr (it must be read, or a chatty
/// helper blocks on a full pipe).
fn stderr_tail(child: &mut Child) -> tokio::task::JoinHandle<String> {
    let err = child.stderr.take();
    tokio::spawn(async move {
        let Some(mut err) = err else {
            return String::new();
        };
        let mut tail = Vec::new();
        let mut buf = [0u8; 4096];
        while let Ok(n) = err.read(&mut buf).await {
            if n == 0 {
                break;
            }
            tail.extend_from_slice(&buf[..n]);
            if tail.len() > STDERR_TAIL {
                tail.drain(..tail.len() - STDERR_TAIL);
            }
        }
        String::from_utf8_lossy(&tail).trim().to_string()
    })
}

fn helper_failed(what: &str, stderr: &str) -> String {
    if stderr.is_empty() {
        format!("the AI helper {what}")
    } else {
        format!("the AI helper {what}: {stderr}")
    }
}

/// One earlier turn of an Ask chat, as the UI shows it. The helper checks
/// with the API that its run is in the chat and whether it had content.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryTurn {
    run_id: i64,
    #[serde(default)]
    prompt: String,
    #[serde(default)]
    answer: String,
}

/// Bounds on a follow-up's history (the UI sends at most 10 turns, ~24 KB).
const MAX_HISTORY_TURNS: usize = 20;
const MAX_HISTORY_BYTES: usize = 256 << 10;

/// A follow-up: the chat (a run id of it) and its earlier turns.
fn check_history(thread: Option<i64>, history: &[HistoryTurn]) -> std::result::Result<(), String> {
    if thread.is_some_and(|t| t <= 0) {
        return Err("bad chat id".into());
    }
    if history.is_empty() {
        return Ok(());
    }
    if thread.is_none() {
        return Err("history needs the chat".into());
    }
    if history.len() > MAX_HISTORY_TURNS {
        return Err("too many earlier turns".into());
    }
    let size: usize = history
        .iter()
        .map(|t| t.prompt.len() + t.answer.len())
        .sum();
    if size > MAX_HISTORY_BYTES || history.iter().any(|t| t.run_id <= 0) {
        return Err("the earlier turns are not valid".into());
    }
    Ok(())
}

/// The run request for the helper's stdin.
async fn run_request(
    app: &AppHandle,
    prompt: &str,
    model: &str,
    allow_content: bool,
    thread: Option<i64>,
    history: &[HistoryTurn],
) -> std::result::Result<Value, String> {
    check_history(thread, history)?;
    let cfg = load_config(app).await?;
    if cfg.base_url.is_empty() {
        return Err("no model server: set the base URL in Settings → AI".into());
    }
    let model = if model.trim().is_empty() {
        cfg.model.as_str()
    } else {
        model.trim()
    };
    if model.is_empty() {
        return Err("no model: pick one, or set a default in Settings → AI".into());
    }
    if prompt.trim().is_empty() {
        return Err("the prompt is empty".into());
    }
    let mut req = json!({
        "prompt": prompt,
        "model": model,
        "base_url": cfg.base_url,
        "api_key": read_key().await?,
        "allow_content": allow_content,
        "trigger": "app",
        "app_ticket": app_ticket().await?,
    });
    if let Some(t) = thread {
        req["thread"] = json!(t);
        req["history"] = json!(history);
    }
    Ok(req)
}

/// A one-time ticket that lets the helper this shell starts create a run
/// with trigger app (`POST /v1/ai/app-ticket`). The API refuses trigger app
/// without one, so a terminal agent that runs the helper cannot put its
/// answers among the app's chat turns. Only this
/// shell asks for it: the UI's api command refuses the route.
async fn app_ticket() -> std::result::Result<String, String> {
    let r = crate::api::shell_call("POST", "/v1/ai/app-ticket", None).await?;
    if r.status != 200 {
        return Err(format!(
            "the host refused the run ({}): {}",
            r.status, r.body
        ));
    }
    let v: Value = serde_json::from_str(&r.body).map_err(|e| e.to_string())?;
    v["ticket"]
        .as_str()
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .ok_or_else(|| "the host sent no app ticket".to_string())
}

/// Starts one analysis run. Every line the helper writes (`run`, `step`,
/// `done`, `error`) goes to `on_event`; a helper that ends without `done`
/// gets one from here. Returns the run id once the API created the run.
/// `thread` (a run id of the chat) and `history` (its earlier turns,
/// oldest first) make it a follow-up in an Ask chat.
#[tauri::command]
pub async fn ai_run(
    app: AppHandle,
    prompt: String,
    model: String,
    allow_content: bool,
    thread: Option<i64>,
    history: Option<Vec<HistoryTurn>>,
    on_event: Channel<Value>,
) -> Result<i64> {
    let history = history.unwrap_or_default();
    let req = run_request(&app, &prompt, &model, allow_content, thread, &history).await?;
    let runs = app.clone();
    let id = start_run(
        helper("run")?,
        &req,
        move |v| {
            let _ = on_event.send(v);
        },
        move |id, stop| {
            if let Ok(mut m) = runs.state::<Runs>().0.lock() {
                match stop {
                    Some(stop) => m.insert(id, stop),
                    None => m.remove(&id),
                };
            }
        },
    )
    .await?;
    // A follow-up joins its chat here: the API refuses that to the helper
    // (an AI client), so no other AI client can put its answers in a chat.
    if let Some(chat) = thread {
        if let Err(e) = attach(chat, id).await {
            // The run must not go on outside its chat.
            let _ = cancel_run(&app.state::<Runs>(), id).await;
            return Err(e);
        }
    }
    Ok(id)
}

/// Puts run `id` in the chat that holds run `chat` (app-only route).
async fn attach(chat: i64, id: i64) -> Result<()> {
    let body = json!({ "run_id": id }).to_string();
    let r = crate::api::api(
        "POST".into(),
        format!("/v1/ai/threads/{chat}/runs"),
        Some(body),
    )
    .await?;
    if r.status != 200 {
        return Err(api_error(
            r.status,
            &r.body,
            "the run could not join the chat",
        ));
    }
    Ok(())
}

/// An API error reply as an AiError.
fn api_error(status: u16, body: &str, what: &str) -> AiError {
    let v: Value = serde_json::from_str(body).unwrap_or_default();
    AiError {
        error: v["error"]
            .as_str()
            .map(|e| format!("{what}: {e}"))
            .unwrap_or_else(|| format!("{what}: status {status}")),
        code: v["code"].as_str().unwrap_or_default().to_string(),
    }
}

/// Runs the helper: writes req on its stdin, waits for the run's id, then
/// forwards its lines to emit until it ends. track(id, Some(stop)) registers
/// the running run (sending on stop kills the helper), track(id, None)
/// forgets it.
async fn start_run(
    mut cmd: Command,
    req: &Value,
    emit: impl Fn(Value) + Send + 'static,
    track: impl Fn(i64, Option<oneshot::Sender<()>>) + Send + 'static,
) -> Result<i64> {
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("start the AI helper: {e}"))?;
    let tail = stderr_tail(&mut child);
    send_stdin(&mut child, req).await?;
    let mut lines = BufReader::new(child.stdout.take().ok_or("helper stdout")?).lines();

    // The first line: the run's id, or why there is no run.
    let first = tokio::time::timeout(START_TIMEOUT, async {
        while let Ok(Some(l)) = lines.next_line().await {
            if let Ok(v) = serde_json::from_str::<Value>(&l) {
                match v.get("type").and_then(Value::as_str) {
                    Some("run") | Some("error") => return Some(v),
                    _ => {}
                }
            }
        }
        None
    })
    .await;
    let first = match first {
        Ok(Some(v)) => v,
        Ok(None) => {
            let _ = child.wait().await;
            return Err(helper_failed("ended", &tail.await.unwrap_or_default()).into());
        }
        Err(_) => {
            let _ = child.kill().await;
            return Err("the AI helper did not start the run in time".into());
        }
    };
    if first["type"] == "error" {
        let _ = child.wait().await;
        return Err(AiError {
            error: first["error"]
                .as_str()
                .unwrap_or("the run was not created")
                .to_string(),
            code: first["code"].as_str().unwrap_or_default().to_string(),
        });
    }
    let Some(id) = first["id"].as_i64() else {
        let _ = child.kill().await;
        return Err("the AI helper sent no run id".into());
    };
    emit(first);

    let (stop, mut stopped) = oneshot::channel();
    track(id, Some(stop));
    tokio::spawn(async move {
        let mut done = false;
        let mut killed = false;
        loop {
            tokio::select! {
                line = lines.next_line() => match line {
                    Ok(Some(l)) => {
                        if let Ok(v) = serde_json::from_str::<Value>(&l) {
                            done |= v["type"] == "done";
                            emit(v);
                        }
                    }
                    _ => break,
                },
                _ = &mut stopped, if !killed => {
                    killed = true;
                    let _ = child.start_kill();
                }
            }
        }
        let _ = child.wait().await;
        track(id, None);
        if !done {
            let (status, error) = if killed {
                ("cancelled", "the run was cancelled".to_string())
            } else {
                (
                    "failed",
                    helper_failed("ended", &tail.await.unwrap_or_default()),
                )
            };
            emit(json!({ "type": "done", "status": status, "error": error }));
        }
    });
    Ok(id)
}

/// Cancels a run: the API marks it cancelled (the helper's next report
/// gets 409 run_finished), then the helper this app started is stopped.
/// Returns the run's status.
#[tauri::command]
pub async fn ai_cancel(runs: State<'_, Runs>, run_id: i64) -> Result<String> {
    cancel_run(&runs, run_id).await
}

async fn cancel_run(runs: &Runs, run_id: i64) -> Result<String> {
    if run_id <= 0 {
        return Err("bad run id".into());
    }
    let r = crate::api::api("POST".into(), format!("/v1/ai/runs/{run_id}/cancel"), None).await;
    if let Some(stop) = runs.0.lock().map_err(|e| e.to_string())?.remove(&run_id) {
        let _ = stop.send(());
    }
    let r = r?;
    let v: Value = serde_json::from_str(&r.body).unwrap_or_default();
    if r.status != 200 {
        return Err(AiError {
            error: v["error"]
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| format!("status {}: {}", r.status, r.body)),
            code: v["code"].as_str().unwrap_or_default().to_string(),
        });
    }
    Ok(v["status"].as_str().unwrap_or_default().to_string())
}

/// The models of the saved base URL (with the stored key).
#[tauri::command]
pub async fn ai_models(app: AppHandle) -> Result<Vec<String>> {
    let cfg = load_config(&app).await?;
    if cfg.base_url.is_empty() {
        return Err("set and save the base URL first".into());
    }
    let req = json!({ "base_url": cfg.base_url, "api_key": read_key().await? });
    let mut child = helper("models")?
        .spawn()
        .map_err(|e| format!("start the AI helper: {e}"))?;
    let tail = stderr_tail(&mut child);
    send_stdin(&mut child, &req).await?;
    let mut out = child.stdout.take().ok_or("helper stdout")?;
    let mut body = Vec::new();
    let read = tokio::time::timeout(MODELS_TIMEOUT, out.read_to_end(&mut body)).await;
    if read.is_err() {
        let _ = child.kill().await;
        return Err("the model server did not answer in time".into());
    }
    let _ = child.wait().await;
    let v: Value = serde_json::from_slice(&body).unwrap_or_default();
    if let Some(models) = v.get("models").and_then(Value::as_array) {
        return Ok(models
            .iter()
            .filter_map(|m| m.as_str().map(str::to_string))
            .collect());
    }
    match v.get("error").and_then(Value::as_str) {
        Some(e) => Err(e.to_string().into()),
        None => Err(helper_failed("failed", &tail.await.unwrap_or_default()).into()),
    }
}

// --- MCP setup -------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct McpCommand {
    /// The helper's absolute path.
    path: String,
    /// For Claude Code: `claude mcp add greywatch -- <path> mcp`.
    claude_code: String,
    /// For Claude Desktop, Cursor and other `mcpServers` JSON configs.
    json: String,
}

#[tauri::command]
pub fn ai_mcp_command() -> Result<McpCommand> {
    Ok(mcp_command(&stable_helper_path(&helper_path()?)))
}

/// The helper's path for agent configs. On macOS the desktop app is inside
/// the host bundle (Greywatch.app/Contents/Helpers/GreywatchUI.app), and the host has a
/// symlink to the helper at Greywatch.app/Contents/MacOS/greywatch-ai: the
/// path of the releases before the one app, so old configs stay correct.
/// That path is given when it is there; else the helper's own path.
fn stable_helper_path(helper: &Path) -> PathBuf {
    // helper = <host>/Contents/Helpers/<ui>.app/Contents/MacOS/greywatch-ai
    let host_contents = helper.ancestors().nth(5);
    let nested = helper
        .ancestors()
        .nth(4)
        .is_some_and(|p| p.file_name().is_some_and(|n| n == "Helpers"));
    if let (true, Some(contents)) = (nested, host_contents) {
        let link = contents.join("MacOS").join(HELPER);
        if link.is_file() {
            return link;
        }
    }
    helper.to_path_buf()
}

fn mcp_command(path: &Path) -> McpCommand {
    let p = path.display().to_string();
    let config = json!({ "mcpServers": { "greywatch": { "command": p, "args": ["mcp"] } } });
    McpCommand {
        claude_code: format!("claude mcp add greywatch -- {} mcp", shell_quote(&p)),
        json: serde_json::to_string_pretty(&config).unwrap_or_default(),
        path: p,
    }
}

/// Quotes a path for the user's shell when it needs it ("/Users/a b").
fn shell_quote(s: &str) -> String {
    let plain = s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "/\\._-+:,@".contains(c));
    if plain && !s.is_empty() {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_is_checked() {
        let c = |u: &str, m: &str| {
            AiConfig {
                base_url: u.into(),
                model: m.into(),
            }
            .check()
        };
        assert!(c("", "").is_ok());
        assert!(c("http://127.0.0.1:11434", "llama3").is_ok());
        assert!(c("https://litellm.example.com/v1", "gpt-4o").is_ok());
        assert!(c("ftp://x", "").is_err());
        assert!(c("https://", "").is_err());
        assert!(c("https:///x", "").is_err());
        assert!(c("https://a b", "").is_err());
        assert!(c("https://a?key=1", "").is_err());
        assert!(c("https://a#x", "").is_err());
        assert!(c("https://a", "m\n").is_err());
        assert!(c("https://a", &"m".repeat(300)).is_err());
    }

    /// A fake helper: a shell script that reads the request and prints script output.
    fn fake(name: &str, body: &str) -> Command {
        use std::os::unix::fs::PermissionsExt;
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/gw-ai-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\nread -r req\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        // Run it through sh, not exec: on Linux, exec of a file that another
        // test's forked child still holds open for writing fails with
        // ETXTBSY (tests run in parallel). sh only reads the script.
        let mut c = Command::new("/bin/sh");
        c.arg(path);
        c.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        c
    }

    /// Runs start_run; returns its result, the lines it emitted and the
    /// tracked runs (id, registered) in order.
    async fn run(
        cmd: Command,
        stop_after_start: bool,
    ) -> (Result<i64>, Vec<Value>, Vec<(i64, bool)>) {
        use std::sync::{Arc, Mutex};
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let tracked = Arc::new(Mutex::new(Vec::new()));
        let stops = Arc::new(Mutex::new(Vec::new()));
        let (t, s) = (tracked.clone(), stops.clone());
        let r = start_run(
            cmd,
            &json!({ "prompt": "p", "api_key": "k" }),
            move |v| {
                let _ = tx.send(v);
            },
            move |id, stop| {
                t.lock().unwrap().push((id, stop.is_some()));
                if let Some(stop) = stop {
                    s.lock().unwrap().push(stop);
                }
            },
        )
        .await;
        if stop_after_start {
            if let Some(stop) = stops.lock().unwrap().pop() {
                let _ = stop.send(());
            }
        }
        let mut lines = Vec::new();
        if r.is_ok() {
            // Until the last line (done); the channel closes with the task.
            while let Some(v) = tokio::time::timeout(Duration::from_secs(10), rx.recv())
                .await
                .expect("the run did not end")
            {
                lines.push(v);
            }
        }
        let tracked = tracked.lock().unwrap().clone();
        (r, lines, tracked)
    }

    #[tokio::test]
    async fn run_streams_lines() {
        let (r, lines, tracked) = run(
            fake(
                "ok",
                r#"case "$req" in *'"api_key":"k"'*) ;; *) exit 9 ;; esac
echo '{"type":"run","id":7}'
echo 'not json'
echo '{"type":"step","event":{"type":"text","text":"hi"}}'
echo '{"type":"done","status":"succeeded"}'"#,
            ),
            false,
        )
        .await;
        assert_eq!(r.unwrap(), 7);
        let types: Vec<_> = lines.iter().map(|v| v["type"].as_str().unwrap()).collect();
        assert_eq!(types, ["run", "step", "done"]);
        assert_eq!(lines[2]["status"], "succeeded");
        assert_eq!(tracked, [(7, true), (7, false)]);
    }

    #[tokio::test]
    async fn run_not_created() {
        let (r, _, tracked) = run(
            fake(
                "off",
                r#"echo '{"type":"error","error":"AI access is off","code":"ai_off"}'; exit 1"#,
            ),
            false,
        )
        .await;
        let e = r.unwrap_err();
        assert_eq!(
            (e.error.as_str(), e.code.as_str()),
            ("AI access is off", "ai_off")
        );
        assert!(tracked.is_empty());
        let (r, _, _) = run(fake("dies", "echo boom >&2; exit 3"), false).await;
        assert_eq!(r.unwrap_err().error, "the AI helper ended: boom");
    }

    #[tokio::test]
    async fn run_cancel_and_crash() {
        // exec: the kill reaches the process that holds stdout.
        let (r, lines, tracked) = run(
            fake("slow", r#"echo '{"type":"run","id":3}'; exec sleep 30"#),
            true,
        )
        .await;
        assert_eq!(r.unwrap(), 3);
        assert_eq!(lines.last().unwrap()["status"], "cancelled");
        assert_eq!(tracked, [(3, true), (3, false)]);
        let (_, lines, _) = run(
            fake(
                "crash",
                r#"echo '{"type":"run","id":4}'; echo 'panic: x' >&2; exit 2"#,
            ),
            false,
        )
        .await;
        let done = lines.last().unwrap();
        assert_eq!(
            (done["type"].as_str(), done["status"].as_str()),
            (Some("done"), Some("failed"))
        );
        assert_eq!(done["error"], "the AI helper ended: panic: x");
    }

    #[test]
    fn history_is_checked() {
        let turn = |id: i64, n: usize| HistoryTurn {
            run_id: id,
            prompt: "p".into(),
            answer: "a".repeat(n),
        };
        assert!(check_history(None, &[]).is_ok());
        assert!(check_history(Some(3), &[]).is_ok());
        assert!(check_history(Some(3), &[turn(1, 10), turn(2, 10)]).is_ok());
        assert!(check_history(Some(0), &[]).is_err());
        assert!(check_history(None, &[turn(1, 10)]).is_err());
        assert!(check_history(Some(3), &[turn(0, 10)]).is_err());
        assert!(check_history(Some(3), &[turn(1, MAX_HISTORY_BYTES)]).is_err());
        let many: Vec<_> = (1..=21).map(|i| turn(i, 1)).collect();
        assert!(check_history(Some(3), &many).is_err());
        // The shape the helper reads: run_id, prompt, answer.
        let v: Value = serde_json::to_value(turn(4, 1)).unwrap();
        assert_eq!(v, json!({ "run_id": 4, "prompt": "p", "answer": "a" }));
        let t: HistoryTurn = serde_json::from_value(json!({ "run_id": 9 })).unwrap();
        assert_eq!((t.run_id, t.prompt.as_str()), (9, ""));
    }

    #[test]
    fn api_errors_keep_the_code() {
        let e = api_error(
            409,
            r#"{"error":"run 4 is in another chat","code":"not_attachable"}"#,
            "x",
        );
        assert_eq!(
            (e.error.as_str(), e.code.as_str()),
            ("x: run 4 is in another chat", "not_attachable")
        );
        let e = api_error(502, "bad gateway", "x");
        assert_eq!((e.error.as_str(), e.code.as_str()), ("x: status 502", ""));
    }

    #[test]
    fn stable_helper_paths() {
        let dir = std::env::temp_dir().join(format!("gw-helper-path-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let host = dir.join("Greywatch.app/Contents");
        let ui = host.join("Helpers/GreywatchUI.app/Contents/MacOS");
        std::fs::create_dir_all(&ui).unwrap();
        std::fs::create_dir_all(host.join("MacOS")).unwrap();
        let helper = ui.join(HELPER);
        std::fs::write(&helper, b"x").unwrap();
        // No file at the host's path: the helper's own path.
        assert_eq!(stable_helper_path(&helper), helper);
        let link = host.join("MacOS").join(HELPER);
        std::fs::write(&link, b"x").unwrap();
        assert_eq!(stable_helper_path(&helper), link);
        // Not in a Helpers folder (for example a dev build): unchanged.
        let plain = dir.join("usr/bin");
        std::fs::create_dir_all(&plain).unwrap();
        let h = plain.join(HELPER);
        std::fs::write(&h, b"x").unwrap();
        assert_eq!(stable_helper_path(&h), h);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_commands() {
        let m = mcp_command(Path::new(
            "/Applications/Greywatch.app/Contents/MacOS/greywatch-ai",
        ));
        assert_eq!(
            m.claude_code,
            "claude mcp add greywatch -- /Applications/Greywatch.app/Contents/MacOS/greywatch-ai mcp"
        );
        let v: Value = serde_json::from_str(&m.json).unwrap();
        assert_eq!(
            v["mcpServers"]["greywatch"]["command"],
            "/Applications/Greywatch.app/Contents/MacOS/greywatch-ai"
        );
        assert_eq!(v["mcpServers"]["greywatch"]["args"], json!(["mcp"]));
        let q = shell_quote("/Users/a b/it's/greywatch-ai");
        assert_eq!(q, r"'/Users/a b/it'\''s/greywatch-ai'");
    }
}
