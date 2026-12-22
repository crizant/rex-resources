use std::env;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

const REX_SUBPROCESS_TIMEOUT: Duration = Duration::from_secs(6);
const POLL_INTERVAL: Duration = Duration::from_millis(25);
const MACOS_APP_SUPPORT_REX: &str =
    "Library/Application Support/com.superlogical.rex/RexServer/Versions/Current/Rex Server.app/Contents/MacOS/rex";

const SNAPSHOT_LUA: &str = r#"
local status = rex.call("server.status")
local version = rex.call("server.version")
local host_id = (status and status.host_id) or ""
local server_pid = status and status.pid or nil
local rex_version = (version and version.rex_version) or ""

local attached, attach_err = rex.call("session.attach_all", { event_scope = "session" })
if not attached then
  error("session.attach_all failed: " .. tostring(attach_err), 0)
end

local sessions_out = {}
for _, s in ipairs(attached.sessions or {}) do
  local sid = s.session_id
  local view = rex.call("session.view", { session_id = sid })
  local listed = rex.call("session.list_blocks", { session_id = sid })

  if view or listed then
    local windows_out = {}
    local placed_by_id = {}
    local view_blocks = {}
    local active_window_id = view and view.active_window_id or nil

    for wi, w in ipairs((view and view.windows) or {}) do
      local wid = w.window_id or ""
      local wlabel = w.label or ""
      local focused = w.focused_block_id
      local is_active = (active_window_id ~= nil and active_window_id == wid)
      windows_out[#windows_out + 1] = {
        window_id = wid,
        label = wlabel,
        index = wi,
        focused_block_id = focused,
        is_active = is_active,
      }
      for _, layer in ipairs(w.layers or {}) do
        local lid = layer.layer_id
        local lkind = layer.kind
        local lstate = layer.state
        for _, b in ipairs(layer.blocks or {}) do
          local bid = b.block_id
          if bid then
            placed_by_id[bid] = {
              window_id = wid,
              window_label = wlabel,
              window_index = wi,
              layer_id = lid,
              layer_kind = lkind,
              layer_state = lstate,
              is_focused = (focused ~= nil and focused == bid),
              is_active_window = is_active,
            }
            view_blocks[#view_blocks + 1] = {
              block_id = bid,
              label = b.label or "",
              creator_name = b.creator_name or "",
              flavor = b.flavor or "",
              host_id = b.host_id or "",
              placement = "placed",
              window_id = wid,
            }
          end
        end
      end
    end

    local source_blocks = (listed and listed.blocks) or view_blocks
    local blocks_out = {}
    for _, b in ipairs(source_blocks) do
      local bid = b.block_id
      if bid then
        local placed = placed_by_id[bid]
        local bhost = b.host_id or ""
        local is_local = (host_id == "" or bhost == "" or bhost == host_id)
        local creator = b.creator_name or ""
        local label = b.label or ""
        local proc_info = nil
        local term_title = nil

        if is_local and creator == "com.superlogical.terminal" then
          local p = rex.call("com.superlogical.terminal.process", {
            session_id = sid,
            block_id = bid,
            args = {},
          })
          if p then
            proc_info = p
          end
          if label == "" or label == "shell" then
            local t = rex.call("com.superlogical.terminal.title", {
              session_id = sid,
              block_id = bid,
              args = {},
            })
            if t and t.title and t.title ~= "" then
              term_title = t.title
            end
          end
        end

        blocks_out[#blocks_out + 1] = {
          block_id = bid,
          label = label,
          creator_name = creator,
          flavor = b.flavor or "",
          host_id = bhost,
          is_local = is_local,
          placement = b.placement or (placed and "placed" or "detached"),
          window_id = (placed and placed.window_id) or b.window_id,
          window_label = placed and placed.window_label or "",
          window_index = placed and placed.window_index or nil,
          layer_id = placed and placed.layer_id or nil,
          layer_kind = placed and placed.layer_kind or nil,
          layer_state = placed and placed.layer_state or nil,
          is_focused = (placed and placed.is_focused) or false,
          is_active_window = (placed and placed.is_active_window) or false,
          terminal_title = term_title,
          process = proc_info,
        }
      end
    end

    sessions_out[#sessions_out + 1] = {
      session_id = sid,
      label = (view and view.label) or s.label or "",
      active_window_id = active_window_id,
      revision = (view and view.revision) or 0,
      windows = windows_out,
      blocks = blocks_out,
    }
  end
end

return {
  host_id = host_id,
  rex_version = rex_version,
  server_pid = server_pid,
  sessions = sessions_out,
}
"#;

const JUMP_LUA: &str = r#"
local req = rex.args or {}
local target_session_id = req.target_session_id
local target_window_id = req.target_window_id
local target_block_id = req.target_block_id

if not target_session_id or not target_block_id then
  return { ok = false, session_switched = false, error = "missing target session or block" }
end

local attached, attach_err = rex.call("session.attach_all", { event_scope = "session" })
if not attached then
  return { ok = false, session_switched = false, error = tostring(attach_err) }
end

if req.own_layer_kind == "floating"
  and req.own_layer_id and req.own_layer_id ~= ""
  and req.own_session_id == target_session_id
  and req.own_window_id ~= nil and req.own_window_id == target_window_id
  and req.own_block_id ~= target_block_id
then
  rex.call("session.set_layer_state", {
    session_id = req.own_session_id,
    layer_id = req.own_layer_id,
    state = "minimized",
  })
end

local focused, focus_err = rex.call("session.focus_block", {
  session_id = target_session_id,
  block_id = target_block_id,
})
if not focused then
  return { ok = false, session_switched = false, error = tostring(focus_err) }
end

local session_switched = false
local switch_note = nil
if req.own_session_id == nil or req.own_session_id == "" or req.own_session_id ~= target_session_id then
  local listed = rex.call("client.list", { kinds = { "app" } })
  local apps = listed and listed.clients or nil
  if apps and apps[1] and apps[1].client_id then
    local sel_args = { session_id = target_session_id }
    if target_window_id and target_window_id ~= "" then
      sel_args.window_id = target_window_id
    end
    local perf, perf_err = rex.call("client.perform", {
      client_id = apps[1].client_id,
      action = "session.select",
      args = sel_args,
      origin = "cli",
      timeout_ms = 2000,
    })
    if perf then
      session_switched = true
    else
      switch_note = tostring(perf_err)
    end
  else
    switch_note = "no connected Rex app client for cross-session switch"
  end
else
  session_switched = true
end

return {
  ok = true,
  session_switched = session_switched,
  switch_note = switch_note,
}
"#;

/// Accepts JSON arrays `[...]`, empty objects `{}` (produced by Lua's empty
/// tables via `rex do`), and `null`.
pub fn deserialize_lua_vec<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct LuaVecVisitor<T>(std::marker::PhantomData<T>);

    impl<'de, T> Visitor<'de> for LuaVecVisitor<T>
    where
        T: Deserialize<'de>,
    {
        type Value = Vec<T>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a JSON array, empty object, or null")
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(Vec::new())
        }

        fn visit_none<E>(self) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(Vec::new())
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0));
            while let Some(elem) = seq.next_element()? {
                items.push(elem);
            }
            Ok(items)
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            if map.next_key::<de::IgnoredAny>()?.is_some() {
                return Err(de::Error::custom(
                    "expected empty object or array for Lua list",
                ));
            }
            Ok(Vec::new())
        }
    }

    deserializer.deserialize_any(LuaVecVisitor(std::marker::PhantomData))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RexSnapshot {
    #[serde(default)]
    pub host_id: String,
    #[serde(default)]
    pub rex_version: String,
    #[serde(default)]
    pub server_pid: Option<u32>,
    #[serde(default, deserialize_with = "deserialize_lua_vec")]
    pub sessions: Vec<RexSession>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RexSession {
    pub session_id: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub active_window_id: Option<String>,
    #[serde(default)]
    pub revision: u64,
    #[serde(default, deserialize_with = "deserialize_lua_vec")]
    pub windows: Vec<RexWindow>,
    #[serde(default, deserialize_with = "deserialize_lua_vec")]
    pub blocks: Vec<RexBlock>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RexWindow {
    pub window_id: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub index: usize,
    #[serde(default)]
    pub focused_block_id: Option<String>,
    #[serde(default)]
    pub is_active: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RexBlock {
    pub block_id: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub creator_name: String,
    #[serde(default)]
    pub flavor: String,
    #[serde(default)]
    pub host_id: String,
    #[serde(default = "default_true")]
    pub is_local: bool,
    #[serde(default)]
    pub placement: String,
    #[serde(default)]
    pub window_id: Option<String>,
    #[serde(default)]
    pub window_label: String,
    #[serde(default)]
    pub window_index: Option<usize>,
    #[serde(default)]
    pub layer_id: Option<String>,
    #[serde(default)]
    pub layer_kind: Option<String>,
    #[serde(default)]
    pub layer_state: Option<String>,
    #[serde(default)]
    pub is_focused: bool,
    #[serde(default)]
    pub is_active_window: bool,
    #[serde(default)]
    pub terminal_title: Option<String>,
    #[serde(default)]
    pub process: Option<RexTerminalProcess>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RexTerminalProcess {
    #[serde(default)]
    pub child: Option<RexProcessInfo>,
    #[serde(default)]
    pub foreground: Option<RexProcessInfo>,
    #[serde(default, deserialize_with = "deserialize_lua_vec")]
    pub ancestors: Vec<RexProcessInfo>,
    #[serde(default)]
    pub home: Option<String>,
    #[serde(default)]
    pub last_exit: Option<RexExitInfo>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RexProcessInfo {
    pub pid: u32,
    #[serde(default)]
    pub user_id: u32,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub argv0: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub invoked_path: Option<String>,
    #[serde(default)]
    pub script: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RexExitInfo {
    pub exit_code: i64,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JumpRequest {
    pub target_session_id: String,
    pub target_window_id: Option<String>,
    pub target_block_id: String,
    pub own_session_id: Option<String>,
    pub own_window_id: Option<String>,
    pub own_block_id: Option<String>,
    pub own_layer_id: Option<String>,
    pub own_layer_kind: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JumpOutcome {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub session_switched: bool,
    #[serde(default)]
    pub switch_note: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

pub fn resolve_rex_bin(override_path: Option<&Path>) -> Option<PathBuf> {
    if let Some(path) = override_path {
        if path.is_file() {
            return Some(path.to_path_buf());
        }
    }
    if let Some(env_bin) = env::var_os("REX_BIN") {
        let candidate = PathBuf::from(env_bin);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    if let Some(bin_dir) = env::var_os("REX_BIN_DIR") {
        let candidate = PathBuf::from(bin_dir).join("rex");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join("rex");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    if let Some(home) = env::var_os("HOME") {
        let candidate = PathBuf::from(home).join(MACOS_APP_SUPPORT_REX);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

pub fn parse_snapshot_json(json: &str) -> Result<RexSnapshot, String> {
    let trimmed = json.trim();
    if trimmed.is_empty() {
        return Err("rex returned empty snapshot output".to_string());
    }
    serde_json::from_str(trimmed).map_err(|err| format!("failed to parse rex snapshot JSON: {err}"))
}

pub fn parse_jump_json(json: &str) -> Result<JumpOutcome, String> {
    let trimmed = json.trim();
    if trimmed.is_empty() {
        return Err("rex returned empty jump output".to_string());
    }
    serde_json::from_str(trimmed).map_err(|err| format!("failed to parse rex jump JSON: {err}"))
}

pub fn fetch_snapshot(rex_bin: &Path, shutdown: &AtomicBool) -> Result<RexSnapshot, String> {
    let output = run_rex_do(rex_bin, SNAPSHOT_LUA, None, shutdown)?;
    parse_snapshot_json(&output)
}

pub fn jump_to_block(
    rex_bin: &Path,
    request: &JumpRequest,
    shutdown: &AtomicBool,
) -> Result<JumpOutcome, String> {
    let args_json =
        serde_json::to_string(request).map_err(|err| format!("serialize jump args: {err}"))?;
    let output = run_rex_do(rex_bin, JUMP_LUA, Some(&args_json), shutdown)?;
    parse_jump_json(&output)
}

fn run_rex_do(
    rex_bin: &Path,
    lua_code: &str,
    args_json: Option<&str>,
    shutdown: &AtomicBool,
) -> Result<String, String> {
    let mut cmd = Command::new(rex_bin);
    cmd.args(["--autostart=false", "--timeout", "5s", "do", "-e", lua_code]);
    if let Some(args) = args_json {
        cmd.args(["--args", args]);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|err| format!("failed to run {}: {err}", rex_bin.display()))?;

    let stdout_handle = child.stdout.take().map(spawn_pipe_reader);
    let stderr_handle = child.stderr.take().map(spawn_pipe_reader);

    let status = wait_interruptible(&mut child, shutdown, REX_SUBPROCESS_TIMEOUT)?;
    let stdout = join_reader(stdout_handle);
    let stderr = join_reader(stderr_handle);

    if !status.success() {
        let err_msg = stderr.trim();
        let detail = if err_msg.is_empty() {
            format!("rex exited with status {status}")
        } else {
            err_msg.lines().next().unwrap_or(err_msg).to_string()
        };
        return Err(detail);
    }

    Ok(stdout)
}

fn spawn_pipe_reader<R: Read + Send + 'static>(mut pipe: R) -> JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = pipe.read_to_end(&mut buf);
        buf
    })
}

fn join_reader(handle: Option<JoinHandle<Vec<u8>>>) -> String {
    match handle.and_then(|h| h.join().ok()) {
        Some(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        None => String::new(),
    }
}

fn wait_interruptible(
    child: &mut Child,
    shutdown: &AtomicBool,
    timeout: Duration,
) -> Result<std::process::ExitStatus, String> {
    let deadline = Instant::now() + timeout;
    loop {
        if shutdown.load(Ordering::SeqCst) {
            let _ = child.kill();
            let _ = child.wait();
            return Err("cancelled during shutdown".to_string());
        }
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("rex CLI request timed out".to_string());
                }
                thread::sleep(POLL_INTERVAL);
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed waiting on rex CLI: {err}"));
            }
        }
    }
}

pub enum RexCommand {
    RefreshNow,
    Jump(JumpRequest),
    SetPaused(bool),
    Shutdown,
}

pub enum RexEvent {
    Topology(Result<RexSnapshot, String>),
    JumpDone(Result<JumpOutcome, String>),
}

pub struct RexWorker {
    cmd_tx: Sender<RexCommand>,
    evt_rx: Receiver<RexEvent>,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl RexWorker {
    pub fn spawn(rex_bin_override: Option<PathBuf>, topology_interval: Duration) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel();
        let (evt_tx, evt_rx) = mpsc::channel();
        let shutdown = Arc::new(AtomicBool::new(false));
        let worker_shutdown = Arc::clone(&shutdown);

        let handle = thread::Builder::new()
            .name("rex-worker".to_string())
            .spawn(move || {
                worker_loop(
                    rex_bin_override,
                    topology_interval,
                    cmd_rx,
                    evt_tx,
                    worker_shutdown,
                );
            })
            .expect("failed to spawn rex-worker thread");

        Self {
            cmd_tx,
            evt_rx,
            shutdown,
            handle: Some(handle),
        }
    }

    pub fn send(&self, cmd: RexCommand) {
        let _ = self.cmd_tx.send(cmd);
    }

    pub fn try_recv(&self) -> Option<RexEvent> {
        self.evt_rx.try_recv().ok()
    }

    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = self.cmd_tx.send(RexCommand::Shutdown);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for RexWorker {
    fn drop(&mut self) {
        self.stop();
    }
}

fn worker_loop(
    rex_bin_override: Option<PathBuf>,
    topology_interval: Duration,
    cmd_rx: Receiver<RexCommand>,
    evt_tx: Sender<RexEvent>,
    shutdown: Arc<AtomicBool>,
) {
    let mut cached_bin = resolve_rex_bin(rex_bin_override.as_deref());
    let mut paused = false;
    let mut next_refresh = Instant::now();

    while !shutdown.load(Ordering::SeqCst) {
        let now = Instant::now();
        if !paused && now >= next_refresh {
            let bin = match cached_bin.as_ref() {
                Some(path) if path.is_file() => Some(path.clone()),
                _ => {
                    cached_bin = resolve_rex_bin(rex_bin_override.as_deref());
                    cached_bin.clone()
                }
            };
            let result = match bin {
                Some(ref path) => fetch_snapshot(path, &shutdown),
                None => Err("rex CLI not found (set --rex-bin or REX_BIN)".to_string()),
            };
            if shutdown.load(Ordering::SeqCst) {
                break;
            }
            if evt_tx.send(RexEvent::Topology(result)).is_err() {
                break;
            }
            next_refresh = Instant::now() + topology_interval;
        }

        let wait_timeout = if paused {
            Duration::from_millis(200)
        } else {
            next_refresh
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(200))
        };

        match cmd_rx.recv_timeout(wait_timeout) {
            Ok(RexCommand::Shutdown) | Err(RecvTimeoutError::Disconnected) => break,
            Ok(RexCommand::SetPaused(p)) => {
                paused = p;
                if !paused {
                    next_refresh = Instant::now();
                }
            }
            Ok(RexCommand::RefreshNow) => {
                next_refresh = Instant::now();
            }
            Ok(RexCommand::Jump(req)) => {
                let bin = match cached_bin.as_ref() {
                    Some(path) if path.is_file() => Some(path.clone()),
                    _ => {
                        cached_bin = resolve_rex_bin(rex_bin_override.as_deref());
                        cached_bin.clone()
                    }
                };
                let outcome = match bin {
                    Some(ref path) => jump_to_block(path, &req, &shutdown),
                    None => Err("rex CLI not found (set --rex-bin or REX_BIN)".to_string()),
                };
                if shutdown.load(Ordering::SeqCst) {
                    break;
                }
                if evt_tx.send(RexEvent::JumpDone(outcome)).is_err() {
                    break;
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_empty_lua_table_objects_as_empty_vecs() {
        let json = r#"{
            "host_id": "299e7fa4-c498-4a1e-82a8-2add619589a1",
            "rex_version": "1.0.1",
            "server_pid": 1238,
            "sessions": {}
        }"#;
        let snap = parse_snapshot_json(json).unwrap();
        assert_eq!(snap.rex_version, "1.0.1");
        assert_eq!(snap.server_pid, Some(1238));
        assert!(snap.sessions.is_empty());
    }

    #[test]
    fn parses_multi_window_floating_detached_and_exited_blocks() {
        let json = r#"{
            "host_id": "host-local",
            "rex_version": "1.0.1",
            "server_pid": 1238,
            "sessions": [
                {
                    "session_id": "session:aaa",
                    "label": "work",
                    "active_window_id": "window:1",
                    "revision": 12,
                    "windows": [
                        { "window_id": "window:1", "label": "editor", "index": 1, "focused_block_id": "block:1", "is_active": true }
                    ],
                    "blocks": [
                        {
                            "block_id": "block:1",
                            "label": "dev",
                            "creator_name": "com.superlogical.terminal",
                            "flavor": "com.superlogical.terminal.shell",
                            "host_id": "host-local",
                            "is_local": true,
                            "placement": "placed",
                            "window_id": "window:1",
                            "window_label": "editor",
                            "window_index": 1,
                            "layer_id": "layer:1",
                            "layer_kind": "tiled",
                            "is_focused": true,
                            "is_active_window": true,
                            "process": {
                                "child": { "pid": 100, "user_id": 0, "name": "login", "argv0": "login" },
                                "ancestors": [
                                    { "pid": 101, "user_id": 501, "name": "zsh", "argv0": "-zsh" }
                                ],
                                "foreground": { "pid": 102, "user_id": 501, "name": "python3", "script": "/tmp/run.py" },
                                "last_exit": null
                            }
                        },
                        {
                            "block_id": "block:2",
                            "label": "logs",
                            "creator_name": "com.superlogical.terminal",
                            "placement": "detached",
                            "is_local": true,
                            "process": {
                                "ancestors": {},
                                "last_exit": { "exit_code": 0 }
                            }
                        }
                    ]
                },
                {
                    "session_id": "session:empty",
                    "label": "empty",
                    "windows": {},
                    "blocks": {}
                }
            ]
        }"#;

        let snap = parse_snapshot_json(json).unwrap();
        assert_eq!(snap.sessions.len(), 2);
        let work = &snap.sessions[0];
        assert_eq!(work.windows.len(), 1);
        assert_eq!(work.blocks.len(), 2);
        let dev = &work.blocks[0];
        assert!(dev.is_focused);
        assert_eq!(
            dev.process
                .as_ref()
                .unwrap()
                .foreground
                .as_ref()
                .unwrap()
                .script
                .as_deref(),
            Some("/tmp/run.py")
        );
        let logs = &work.blocks[1];
        assert_eq!(logs.placement, "detached");
        assert_eq!(
            logs.process
                .as_ref()
                .unwrap()
                .last_exit
                .as_ref()
                .unwrap()
                .exit_code,
            0
        );
        assert!(logs.process.as_ref().unwrap().ancestors.is_empty());
        assert!(snap.sessions[1].windows.is_empty());
        assert!(snap.sessions[1].blocks.is_empty());
    }

    #[test]
    fn rejects_empty_or_malformed_json() {
        assert!(parse_snapshot_json("").is_err());
        assert!(parse_snapshot_json("{bad").is_err());
        assert!(parse_snapshot_json(r#"{"sessions":{"a":1}}"#).is_err());
    }

    #[test]
    fn parses_jump_outcome() {
        let ok = parse_jump_json(r#"{"ok":true,"session_switched":false,"switch_note":"refused"}"#)
            .unwrap();
        assert!(ok.ok);
        assert!(!ok.session_switched);
        assert_eq!(ok.switch_note.as_deref(), Some("refused"));

        let err = parse_jump_json(r#"{"ok":false,"session_switched":false,"error":"not_found"}"#)
            .unwrap();
        assert!(!err.ok);
        assert_eq!(err.error.as_deref(), Some("not_found"));
    }
}
