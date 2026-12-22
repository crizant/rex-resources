use std::env;
use std::io::{BufRead, BufReader, Read};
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
const WATCHER_DEBOUNCE_SEC: f64 = 0.25;
const WATCHER_RETRY_MIN: Duration = Duration::from_secs(1);
const WATCHER_RETRY_MAX: Duration = Duration::from_secs(5);
pub const MAX_WARNINGS: usize = 32;
const MACOS_APP_SUPPORT_REX: &str =
    "Library/Application Support/com.superlogical.rex/RexServer/Versions/Current/Rex Server.app/Contents/MacOS/rex";

const COLLECT_TOPOLOGY_LUA: &str = r#"
local MAX_WARNINGS = 32
local function collect_snapshot(sessions_hint, title_cache, self_block_id)
  local warnings_out = {}
  local overflow_warnings = 0
  local function add_warning(msg)
    if #warnings_out < MAX_WARNINGS then
      warnings_out[#warnings_out + 1] = tostring(msg)
    else
      overflow_warnings = overflow_warnings + 1
    end
  end

  local status, status_err = rex.call("server.status")
  if not status then
    add_warning("server.status failed: " .. tostring(status_err))
  end
  local version, version_err = rex.call("server.version")
  if not version then
    add_warning("server.version failed: " .. tostring(version_err))
  end
  local host_id = (status and status.host_id) or ""
  local server_pid = status and status.pid or nil
  local rex_version = (version and version.rex_version) or ""
  local topology_complete = (status ~= nil)

  local clients_out = {}
  local listed_clients = rex.call("client.list", { kinds = { "app" } })
  if listed_clients then
    for _, c in ipairs(listed_clients.clients or {}) do
      local info = c.info or {}
      local principal = c.principal or {}
      clients_out[#clients_out + 1] = {
        client_id = c.client_id or "",
        platform = info.platform or "",
        transport = principal.transport or "",
        connection_state = c.connection_state or "",
        session_ids = c.session_ids or {},
      }
    end
  end

  local session_list = sessions_hint
  if not session_list then
    local listed_sessions, ls_err = rex.call("session.list")
    if listed_sessions then
      session_list = listed_sessions.sessions or {}
    else
      topology_complete = false
      add_warning("session.list failed: " .. tostring(ls_err))
      session_list = {}
    end
  end

  local own_session_id = nil
  local own_layer_state = nil
  local sessions_out = {}

  for _, s in ipairs(session_list) do
    local sid = s.session_id
    local session_partial = false
    local view, view_err = rex.call("session.view", { session_id = sid })
    if not view then
      session_partial = true
      add_warning("session.view failed for " .. tostring(sid) .. ": " .. tostring(view_err))
    end
    local listed, list_err = rex.call("session.list_blocks", { session_id = sid })
    if not listed then
      session_partial = true
      add_warning("session.list_blocks failed for " .. tostring(sid) .. ": " .. tostring(list_err))
    end
    local blocks_complete = (view ~= nil and listed ~= nil)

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
              owner = b.owner,
              is_focused = (focused ~= nil and focused == bid),
              is_active_window = is_active,
            }
            view_blocks[#view_blocks + 1] = {
              block_id = bid,
              label = b.label or "",
              creator_name = b.creator_name or "",
              flavor = b.flavor or "",
              host_id = b.host_id or "",
              owner = b.owner,
              placement = "placed",
              window_id = wid,
            }
          end
        end
      end
    end

    -- Merge union of list_blocks and session.view blocks so neither partial source drops blocks.
    local merged_blocks = {}
    local seen_blocks = {}
    for _, b in ipairs((listed and listed.blocks) or {}) do
      local bid = b.block_id
      if bid and not seen_blocks[bid] then
        seen_blocks[bid] = true
        merged_blocks[#merged_blocks + 1] = b
      end
    end
    for _, b in ipairs(view_blocks) do
      local bid = b.block_id
      if bid and not seen_blocks[bid] then
        seen_blocks[bid] = true
        merged_blocks[#merged_blocks + 1] = b
      end
    end

    local blocks_out = {}
    for _, b in ipairs(merged_blocks) do
      local bid = b.block_id
      if bid then
        local placed = placed_by_id[bid]
        if self_block_id and self_block_id ~= "" and bid == self_block_id then
          own_session_id = sid
          own_layer_state = placed and placed.layer_state or nil
        end
        local bhost = b.host_id or ""
        local is_local = (host_id == "" or bhost == "" or bhost == host_id)
        local creator = b.creator_name or ""
        local label = b.label or ""
        local owner = b.owner or (placed and placed.owner) or nil
        local proc_info = nil
        local proc_error = nil
        local term_title = nil

        if is_local and creator == "com.superlogical.terminal" then
          local p, perr = rex.call("com.superlogical.terminal.process", {
            session_id = sid,
            block_id = bid,
            args = {},
          })
          if p then
            proc_info = p
          else
            proc_error = tostring(perr or "terminal.process returned no data")
            session_partial = true
            add_warning("terminal.process failed for " .. tostring(bid) .. ": " .. proc_error)
          end
          if label == "" or label == "shell" then
            if title_cache and title_cache[bid] ~= nil then
              if title_cache[bid] ~= "" then
                term_title = title_cache[bid]
              end
            else
              local t = rex.call("com.superlogical.terminal.title", {
                session_id = sid,
                block_id = bid,
                args = {},
              })
              local title_val = (t and t.title) or ""
              if title_cache then
                title_cache[bid] = title_val
              end
              if title_val ~= "" then
                term_title = title_val
              end
            end
          end
        end

        blocks_out[#blocks_out + 1] = {
          block_id = bid,
          label = label,
          creator_name = creator,
          flavor = b.flavor or "",
          host_id = bhost,
          owner = owner,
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
          process_error = proc_error,
        }
      end
    end

    sessions_out[#sessions_out + 1] = {
      session_id = sid,
      label = (view and view.label) or s.label or "",
      active_window_id = active_window_id,
      revision = (view and view.revision) or 0,
      partial = session_partial,
      blocks_complete = blocks_complete,
      windows = windows_out,
      blocks = blocks_out,
    }
  end

  if overflow_warnings > 0 then
    warnings_out[#warnings_out + 1] = "... and " .. tostring(overflow_warnings) .. " more warnings"
  end

  return {
    host_id = host_id,
    rex_version = rex_version,
    server_pid = server_pid,
    topology_complete = topology_complete,
    clients = clients_out,
    sessions = sessions_out,
    warnings = warnings_out,
  }, own_session_id, own_layer_state
end
"#;

const SNAPSHOT_LUA_TAIL: &str = r#"
local attached, attach_err = rex.call("session.attach_all", { event_scope = "session" })
if not attached then
  error("session.attach_all failed: " .. tostring(attach_err), 0)
end
local snap = collect_snapshot(attached.sessions or {}, nil, nil)
return snap
"#;

const WATCHER_LUA_TAIL: &str = r#"
local args = rex.args or {}
local interval_sec = tonumber(args.interval_sec) or 3.0
if interval_sec < 0.5 then
  interval_sec = 0.5
end
local debounce_sec = tonumber(args.debounce_sec) or 0.25
local self_block_id = args.self_block_id or ""

local attached, attach_err = rex.call("session.attach_all", { event_scope = "all" })
if not attached then
  error("session.attach_all failed: " .. tostring(attach_err), 0)
end

local title_cache = {}
local need_attach = false
local own_session_id = nil
local suspended = false
local pending_timer = nil

local function emit_snapshot()
  local sessions_hint = nil
  if need_attach then
    local att = rex.call("session.attach_all", { event_scope = "all" })
    if att then
      sessions_hint = att.sessions or {}
      need_attach = false
    end
  end
  local snap, found_sid, found_state = collect_snapshot(sessions_hint, title_cache, self_block_id)
  if found_sid then
    own_session_id = found_sid
  end
  local was_suspended = suspended
  suspended = (found_state == "minimized")
  -- Avoid waking the monitor while it remains hidden; emit immediately on restore.
  if was_suspended and suspended then
    return
  end
  local encoded, enc_err = rex.json.encode(snap)
  if not encoded then
    error("rex.json.encode failed: " .. tostring(enc_err), 0)
  end
  io.write(encoded .. "\n")
  io.stdout:flush()
end

local function schedule_emit()
  if pending_timer and pending_timer:active() then
    return
  end
  pending_timer = rex.after(debounce_sec, function()
    pending_timer = nil
    emit_snapshot()
  end)
end

-- Initial emit immediately after attaching.
local init_snap, init_sid, init_state = collect_snapshot(attached.sessions or {}, title_cache, self_block_id)
own_session_id = init_sid
suspended = (init_state == "minimized")
local init_encoded, init_enc_err = rex.json.encode(init_snap)
if not init_encoded then
  error("rex.json.encode failed: " .. tostring(init_enc_err), 0)
end
io.write(init_encoded .. "\n")
io.stdout:flush()

rex.on("terminal.title_changed", function(ctx, ev)
  if ctx and ctx.block_id then
    title_cache[ctx.block_id] = (ev and ev.title) or ""
  end
end)

rex.on("block_closed", function(ctx, ev)
  local bid = (ev and ev.block_id) or (ctx and ctx.block_id)
  if bid then
    title_cache[bid] = nil
  end
  if not suspended then
    schedule_emit()
  end
end)

rex.on("session_created", function()
  need_attach = true
  if not suspended then
    schedule_emit()
  end
end)

rex.on("session_destroyed", function(_ctx, ev)
  if ev and ev.session_id and ev.session_id == own_session_id then
    own_session_id = nil
    suspended = false
  end
  if not suspended then
    schedule_emit()
  end
end)

rex.on("session_view_changed", function(ctx)
  if suspended then
    if own_session_id and ctx and ctx.session_id == own_session_id then
      schedule_emit()
    end
    return
  end
  schedule_emit()
end)

for _, evt in ipairs({
  "window_created",
  "window_closed",
  "window_label_changed",
  "active_window_changed",
  "block_created",
  "session_label_changed",
  "client_joined",
  "client_left",
  "client_changed",
}) do
  rex.on(evt, function()
    if not suspended then
      schedule_emit()
    end
  end)
end

rex.every(interval_sec, function()
  if suspended then
    return
  end
  emit_snapshot()
end)
"#;

const JUMP_LUA: &str = r#"
local req = rex.args or {}
local target_session_id = req.target_session_id
local target_window_id = req.target_window_id
local target_block_id = req.target_block_id

local has_block = (target_block_id ~= nil and target_block_id ~= "")
local has_window = (target_window_id ~= nil and target_window_id ~= "")
if not target_session_id or target_session_id == "" or (not has_block and not has_window) then
  return { ok = false, session_switched = false, cross_session = false, error = "missing target session, tab, or block" }
end

local attached, attach_err = rex.call("session.attach_all", { event_scope = "session" })
if not attached then
  return { ok = false, session_switched = false, cross_session = false, error = tostring(attach_err) }
end

if req.own_layer_kind == "floating"
  and req.own_layer_id and req.own_layer_id ~= ""
  and req.own_session_id == target_session_id
  and req.own_window_id ~= nil and req.own_window_id == target_window_id
  and (not has_block or req.own_block_id ~= target_block_id)
then
  rex.call("session.set_layer_state", {
    session_id = req.own_session_id,
    layer_id = req.own_layer_id,
    state = "minimized",
  })
end

local focused, focus_err
if has_block then
  focused, focus_err = rex.call("session.focus_block", {
    session_id = target_session_id,
    block_id = target_block_id,
  })
else
  focused, focus_err = rex.call("session.focus_window", {
    session_id = target_session_id,
    window_id = target_window_id,
  })
end
if not focused then
  return { ok = false, session_switched = false, cross_session = false, error = tostring(focus_err) }
end

local cross_session = (req.own_session_id == nil or req.own_session_id == "" or req.own_session_id ~= target_session_id)
local cross_tab = (not cross_session) and has_window and (req.own_window_id ~= target_window_id)
local session_switched = false
local client_selected = nil
local switch_note = nil

if cross_session or cross_tab then
  -- Client priority ranking is computed once in Rust (`select_app_clients`) and passed in
  -- `req.ranked_client_ids`. Fall back to live `client.list` order when empty.
  local candidates = {}
  local seen = {}
  for _, cid in ipairs(req.ranked_client_ids or {}) do
    if cid and cid ~= "" and not seen[cid] then
      seen[cid] = true
      candidates[#candidates + 1] = cid
    end
  end

  local list_err = nil
  if #candidates == 0 then
    local listed
    listed, list_err = rex.call("client.list", { kinds = { "app" } })
    for _, client in ipairs((listed and listed.clients) or {}) do
      local cid = client.client_id
      if cid and cid ~= "" and client.connection_state ~= "lost" and not seen[cid] then
        seen[cid] = true
        candidates[#candidates + 1] = cid
      end
    end
  end

  if #candidates == 0 then
    switch_note = list_err and tostring(list_err) or "no connected Rex app client for navigation"
  else
    local sel_args = { session_id = target_session_id }
    if has_window then
      sel_args.window_id = target_window_id
    end
    local last_err = nil
    for _, cid in ipairs(candidates) do
      local perf, perf_err = rex.call("client.perform", {
        client_id = cid,
        action = "session.select",
        args = sel_args,
        origin = "cli",
        timeout_ms = 2000,
      })
      if perf then
        session_switched = true
        client_selected = cid
        last_err = nil
        break
      else
        last_err = tostring(perf_err)
      end
    end
    if last_err then
      switch_note = last_err
    end
  end
else
  session_switched = true
end

return {
  ok = true,
  session_switched = session_switched,
  cross_session = cross_session,
  client_selected = client_selected,
  switch_note = switch_note,
}
"#;

fn snapshot_lua() -> String {
    format!("{COLLECT_TOPOLOGY_LUA}\n{SNAPSHOT_LUA_TAIL}")
}

fn watcher_lua() -> String {
    format!("{COLLECT_TOPOLOGY_LUA}\n{WATCHER_LUA_TAIL}")
}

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
    #[serde(default)]
    pub topology_complete: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_lua_vec")]
    pub clients: Vec<RexClientCandidate>,
    #[serde(default, deserialize_with = "deserialize_lua_vec")]
    pub sessions: Vec<RexSession>,
    #[serde(default, deserialize_with = "deserialize_lua_vec")]
    pub warnings: Vec<String>,
}

impl RexSnapshot {
    pub fn is_topology_complete(&self) -> bool {
        self.topology_complete.unwrap_or(true)
    }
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
    #[serde(default)]
    pub partial: bool,
    #[serde(default)]
    pub blocks_complete: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_lua_vec")]
    pub windows: Vec<RexWindow>,
    #[serde(default, deserialize_with = "deserialize_lua_vec")]
    pub blocks: Vec<RexBlock>,
}

impl RexSession {
    pub fn is_blocks_complete(&self) -> bool {
        self.blocks_complete.unwrap_or(!self.partial)
    }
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
    #[serde(default)]
    pub owner: Option<String>,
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
    #[serde(default)]
    pub process_error: Option<String>,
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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RexClientCandidate {
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub transport: String,
    #[serde(default)]
    pub connection_state: String,
    #[serde(default, deserialize_with = "deserialize_lua_vec")]
    pub session_ids: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JumpRequest {
    pub target_session_id: String,
    pub target_window_id: Option<String>,
    pub target_block_id: Option<String>,
    pub target_owner_client_id: Option<String>,
    pub own_session_id: Option<String>,
    pub own_window_id: Option<String>,
    pub own_block_id: Option<String>,
    pub own_layer_id: Option<String>,
    pub own_layer_kind: Option<String>,
    pub own_owner_client_id: Option<String>,
    pub preferred_client_id: Option<String>,
    #[serde(default)]
    pub ranked_client_ids: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JumpOutcome {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub session_switched: bool,
    #[serde(default)]
    pub cross_session: bool,
    #[serde(default)]
    pub client_selected: Option<String>,
    #[serde(default)]
    pub switch_note: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

/// Deterministic ranking of connected app clients matching `JUMP_LUA`.
pub fn select_app_clients<'a>(
    clients: &'a [RexClientCandidate],
    req: &JumpRequest,
) -> Vec<&'a str> {
    let mut ranked: Vec<(u8, usize, &str)> = clients
        .iter()
        .enumerate()
        .filter(|(_, c)| !c.client_id.is_empty() && c.connection_state != "lost")
        .map(|(idx, c)| (client_rank(c, req), idx, c.client_id.as_str()))
        .collect();
    ranked.sort_by_key(|&(rank, idx, _)| (rank, idx));
    ranked.into_iter().map(|(_, _, id)| id).collect()
}

fn client_rank(client: &RexClientCandidate, req: &JumpRequest) -> u8 {
    let is_macos = client.platform == "macos";
    let is_local_unix = is_macos && client.transport == "unix";
    let has_session = |sid: Option<&str>| {
        sid.is_some_and(|s| !s.is_empty() && client.session_ids.iter().any(|id| id == s))
    };

    if req
        .preferred_client_id
        .as_deref()
        .is_some_and(|id| !id.is_empty() && id == client.client_id)
    {
        1
    } else if req
        .own_owner_client_id
        .as_deref()
        .is_some_and(|id| !id.is_empty() && id == client.client_id)
    {
        2
    } else if req
        .target_owner_client_id
        .as_deref()
        .is_some_and(|id| !id.is_empty() && id == client.client_id)
    {
        3
    } else if is_local_unix && has_session(req.own_session_id.as_deref()) {
        4
    } else if is_local_unix && has_session(Some(&req.target_session_id)) {
        5
    } else if is_local_unix {
        6
    } else if is_macos {
        7
    } else {
        8
    }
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
    let lua = snapshot_lua();
    let output = run_rex_do(rex_bin, &lua, None, shutdown)?;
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
    Jump(Box<JumpRequest>),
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
    pub fn spawn(
        rex_bin_override: Option<PathBuf>,
        topology_interval: Duration,
        self_block_id: Option<String>,
    ) -> Self {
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
                    self_block_id,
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

enum WatcherMsg {
    Snapshot(Result<RexSnapshot, String>),
    Closed(String),
}

struct WatcherProcess {
    child: Child,
    msg_rx: Receiver<WatcherMsg>,
    stdout_handle: Option<JoinHandle<()>>,
    stderr_handle: Option<JoinHandle<String>>,
}

impl WatcherProcess {
    fn spawn(
        rex_bin: &Path,
        watcher_script: &str,
        topology_interval: Duration,
        self_block_id: Option<&str>,
    ) -> Result<Self, String> {
        let args_json = serde_json::json!({
            "interval_sec": topology_interval.as_secs_f64(),
            "debounce_sec": WATCHER_DEBOUNCE_SEC,
            "self_block_id": self_block_id.unwrap_or(""),
        })
        .to_string();

        let mut cmd = Command::new(rex_bin);
        cmd.args([
            "--autostart=false",
            "--timeout",
            "5s",
            "do",
            "--all",
            "-e",
            watcher_script,
            "--args",
            &args_json,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .map_err(|err| format!("failed to start rex watcher {}: {err}", rex_bin.display()))?;

        let (msg_tx, msg_rx) = mpsc::channel();
        let stdout_handle = child.stdout.take().map(|stdout| {
            let tx = msg_tx.clone();
            thread::Builder::new()
                .name("rex-watcher-out".to_string())
                .spawn(move || {
                    let mut reader = BufReader::new(stdout);
                    let mut line = String::new();
                    loop {
                        line.clear();
                        match reader.read_line(&mut line) {
                            Ok(0) => {
                                let _ = tx.send(WatcherMsg::Closed(
                                    "rex watcher closed stdout".to_string(),
                                ));
                                break;
                            }
                            Ok(_) => {
                                let trimmed = line.trim();
                                if trimmed.is_empty() || !trimmed.starts_with('{') {
                                    continue;
                                }
                                let parsed = parse_snapshot_json(trimmed);
                                if tx.send(WatcherMsg::Snapshot(parsed)).is_err() {
                                    break;
                                }
                            }
                            Err(err) => {
                                let _ = tx.send(WatcherMsg::Closed(format!(
                                    "rex watcher read error: {err}"
                                )));
                                break;
                            }
                        }
                    }
                })
                .expect("failed to spawn rex-watcher-out thread")
        });

        let stderr_handle = child.stderr.take().map(|mut stderr| {
            thread::Builder::new()
                .name("rex-watcher-err".to_string())
                .spawn(move || {
                    let mut buf = [0u8; 1024];
                    let mut captured = Vec::new();
                    loop {
                        match stderr.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                // Keep stderr bounded so a noisy server cannot grow memory unboundedly.
                                if captured.len() < 4096 {
                                    let room = 4096 - captured.len();
                                    captured.extend_from_slice(&buf[..n.min(room)]);
                                }
                            }
                        }
                    }
                    String::from_utf8_lossy(&captured).into_owned()
                })
                .expect("failed to spawn rex-watcher-err thread")
        });

        Ok(Self {
            child,
            msg_rx,
            stdout_handle,
            stderr_handle,
        })
    }

    fn try_recv(&self) -> Result<WatcherMsg, mpsc::TryRecvError> {
        self.msg_rx.try_recv()
    }

    fn stop_and_last_error(&mut self) -> Option<String> {
        let _ = self.child.kill();
        let status = self.child.wait().ok();
        if let Some(h) = self.stdout_handle.take() {
            let _ = h.join();
        }
        let stderr = self
            .stderr_handle
            .take()
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        let first_line = stderr
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with("listening:"));
        if let Some(line) = first_line {
            Some(line.to_string())
        } else {
            status
                .filter(|s| !s.success())
                .map(|s| format!("rex watcher exited with status {s}"))
        }
    }
}

impl Drop for WatcherProcess {
    fn drop(&mut self) {
        let _ = self.stop_and_last_error();
    }
}

fn resolve_cached_bin(
    cached_bin: &mut Option<PathBuf>,
    override_path: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(path) = cached_bin.as_ref() {
        if path.is_file() {
            return Some(path.clone());
        }
    }
    *cached_bin = resolve_rex_bin(override_path);
    cached_bin.clone()
}

fn worker_loop(
    rex_bin_override: Option<PathBuf>,
    topology_interval: Duration,
    self_block_id: Option<String>,
    cmd_rx: Receiver<RexCommand>,
    evt_tx: Sender<RexEvent>,
    shutdown: Arc<AtomicBool>,
) {
    let watcher_script = watcher_lua();
    let mut cached_bin = resolve_rex_bin(rex_bin_override.as_deref());
    let mut cached_clients: Vec<RexClientCandidate> = Vec::new();
    let mut watcher: Option<WatcherProcess> = None;
    let mut paused = false;
    let mut retry_delay = WATCHER_RETRY_MIN;
    let mut next_spawn = Instant::now();

    while !shutdown.load(Ordering::SeqCst) {
        if !paused && watcher.is_none() && Instant::now() >= next_spawn {
            match resolve_cached_bin(&mut cached_bin, rex_bin_override.as_deref()) {
                Some(ref path) => match WatcherProcess::spawn(
                    path,
                    &watcher_script,
                    topology_interval,
                    self_block_id.as_deref(),
                ) {
                    Ok(proc) => {
                        watcher = Some(proc);
                    }
                    Err(err) => {
                        if evt_tx.send(RexEvent::Topology(Err(err))).is_err() {
                            break;
                        }
                        next_spawn = Instant::now() + retry_delay;
                        retry_delay = (retry_delay * 2).min(WATCHER_RETRY_MAX);
                    }
                },
                None => {
                    if evt_tx
                        .send(RexEvent::Topology(Err(
                            "rex CLI not found (set --rex-bin or REX_BIN)".to_string(),
                        )))
                        .is_err()
                    {
                        break;
                    }
                    next_spawn = Instant::now() + retry_delay;
                    retry_delay = (retry_delay * 2).min(WATCHER_RETRY_MAX);
                }
            }
        }

        let mut watcher_failed: Option<String> = None;
        if let Some(w) = watcher.as_mut() {
            loop {
                match w.try_recv() {
                    Ok(WatcherMsg::Snapshot(Ok(snap))) => {
                        retry_delay = WATCHER_RETRY_MIN;
                        cached_clients.clone_from(&snap.clients);
                        if evt_tx.send(RexEvent::Topology(Ok(snap))).is_err() {
                            return;
                        }
                    }
                    Ok(WatcherMsg::Snapshot(Err(err))) => {
                        if evt_tx.send(RexEvent::Topology(Err(err))).is_err() {
                            return;
                        }
                    }
                    Ok(WatcherMsg::Closed(reason)) => {
                        watcher_failed = w.stop_and_last_error().or(Some(reason));
                        break;
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        watcher_failed = w
                            .stop_and_last_error()
                            .or_else(|| Some("rex watcher disconnected".to_string()));
                        break;
                    }
                }
            }
        }

        if let Some(err) = watcher_failed {
            watcher = None;
            if shutdown.load(Ordering::SeqCst) {
                break;
            }
            if evt_tx.send(RexEvent::Topology(Err(err))).is_err() {
                break;
            }
            next_spawn = Instant::now() + retry_delay;
            retry_delay = (retry_delay * 2).min(WATCHER_RETRY_MAX);
        }

        let recv_result = if paused {
            match cmd_rx.recv() {
                Ok(cmd) => Ok(cmd),
                Err(_) => Err(RecvTimeoutError::Disconnected),
            }
        } else {
            let wait_timeout = if watcher.is_some() {
                Duration::from_millis(50)
            } else {
                next_spawn
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(100))
            };
            cmd_rx.recv_timeout(wait_timeout)
        };

        match recv_result {
            Ok(RexCommand::Shutdown) | Err(RecvTimeoutError::Disconnected) => break,
            Ok(RexCommand::SetPaused(p)) => {
                paused = p;
                if paused {
                    if let Some(mut w) = watcher.take() {
                        let _ = w.stop_and_last_error();
                    }
                } else {
                    retry_delay = WATCHER_RETRY_MIN;
                    next_spawn = Instant::now();
                }
            }
            Ok(RexCommand::RefreshNow) => {
                if !paused && watcher.is_none() {
                    retry_delay = WATCHER_RETRY_MIN;
                    next_spawn = Instant::now();
                }
            }
            Ok(RexCommand::Jump(mut req)) => {
                req.ranked_client_ids = select_app_clients(&cached_clients, &req)
                    .into_iter()
                    .map(str::to_owned)
                    .collect();
                let outcome = match resolve_cached_bin(&mut cached_bin, rex_bin_override.as_deref())
                {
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

    if let Some(mut w) = watcher.take() {
        let _ = w.stop_and_last_error();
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
            "sessions": {},
            "warnings": {}
        }"#;
        let snap = parse_snapshot_json(json).unwrap();
        assert_eq!(snap.rex_version, "1.0.1");
        assert_eq!(snap.server_pid, Some(1238));
        assert!(snap.sessions.is_empty());
        assert!(snap.warnings.is_empty());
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
                        { "window_id": "window:1", "label": "editor", "index": 1, "focused_block_id": "block:1", "is_active": true },
                        { "window_id": "window:2", "label": "", "index": 2, "focused_block_id": "block:3", "is_active": false }
                    ],
                    "blocks": [
                        {
                            "block_id": "block:1",
                            "label": "dev",
                            "creator_name": "com.superlogical.terminal",
                            "flavor": "com.superlogical.terminal.shell",
                            "host_id": "host-local",
                            "owner": "client:mac",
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
                            "block_id": "block:float",
                            "label": "scratch",
                            "creator_name": "com.superlogical.terminal",
                            "host_id": "host-local",
                            "owner": "client:mac",
                            "is_local": true,
                            "placement": "placed",
                            "window_id": "window:1",
                            "window_label": "editor",
                            "window_index": 1,
                            "layer_id": "layer:float",
                            "layer_kind": "floating",
                            "is_focused": false,
                            "is_active_window": true,
                            "process": { "child": { "pid": 110, "user_id": 501, "name": "fish" }, "last_exit": null }
                        },
                        {
                            "block_id": "block:3",
                            "label": "tests",
                            "creator_name": "com.superlogical.terminal",
                            "host_id": "host-local",
                            "owner": "client:mac",
                            "is_local": true,
                            "placement": "placed",
                            "window_id": "window:2",
                            "window_label": "",
                            "window_index": 2,
                            "layer_id": "layer:2",
                            "layer_kind": "tiled",
                            "is_focused": true,
                            "is_active_window": false,
                            "process": { "child": { "pid": 200, "user_id": 501, "name": "cargo" }, "last_exit": null }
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
                    "session_id": "session:bbb",
                    "label": "background",
                    "active_window_id": "window:b1",
                    "windows": [
                        { "window_id": "window:b1", "label": "api", "index": 1, "focused_block_id": "block:b1", "is_active": true }
                    ],
                    "blocks": [
                        {
                            "block_id": "block:b1",
                            "label": "server",
                            "creator_name": "com.superlogical.terminal",
                            "host_id": "host-local",
                            "is_local": true,
                            "placement": "placed",
                            "window_id": "window:b1",
                            "window_label": "api",
                            "window_index": 1,
                            "layer_kind": "tiled",
                            "is_focused": true,
                            "is_active_window": true
                        }
                    ]
                }
            ]
        }"#;

        let snap = parse_snapshot_json(json).unwrap();
        assert_eq!(snap.sessions.len(), 2);
        let work = &snap.sessions[0];
        assert_eq!(work.windows.len(), 2);
        assert!(work.windows[0].is_active);
        assert!(!work.windows[1].is_active);
        assert_eq!(work.blocks.len(), 4);
        assert_eq!(work.blocks[0].owner.as_deref(), Some("client:mac"));
        assert_eq!(work.blocks[1].layer_kind.as_deref(), Some("floating"));
        assert_eq!(work.blocks[2].window_id.as_deref(), Some("window:2"));
        assert!(!work.blocks[2].is_active_window);
        assert_eq!(work.blocks[3].placement, "detached");
        assert_eq!(
            work.blocks[3]
                .process
                .as_ref()
                .unwrap()
                .last_exit
                .as_ref()
                .unwrap()
                .exit_code,
            0
        );
        assert_eq!(snap.sessions[1].windows.len(), 1);
        assert_eq!(snap.sessions[1].blocks.len(), 1);
    }

    #[test]
    fn parses_partial_snapshot_warnings_and_process_errors() {
        let json = r#"{
            "host_id": "host-local",
            "warnings": [
                "session.view failed for session:broken: timeout",
                "terminal.process failed for block:p1: permission denied"
            ],
            "sessions": [
                {
                    "session_id": "session:broken",
                    "label": "broken",
                    "partial": true,
                    "windows": {},
                    "blocks": [
                        {
                            "block_id": "block:p1",
                            "label": "shell",
                            "creator_name": "com.superlogical.terminal",
                            "placement": "placed",
                            "is_local": true,
                            "process": null,
                            "process_error": "permission denied"
                        }
                    ]
                }
            ]
        }"#;
        let snap = parse_snapshot_json(json).unwrap();
        assert_eq!(snap.warnings.len(), 2);
        assert!(snap.sessions[0].partial);
        assert_eq!(
            snap.sessions[0].blocks[0].process_error.as_deref(),
            Some("permission denied")
        );
    }

    #[test]
    fn selects_app_clients_by_priority_and_skips_lost() {
        let clients = vec![
            RexClientCandidate {
                client_id: "client:ios".to_string(),
                platform: "ios".to_string(),
                transport: "tailscale".to_string(),
                connection_state: "connected".to_string(),
                session_ids: vec!["session:target".to_string()],
            },
            RexClientCandidate {
                client_id: "client:lost-pref".to_string(),
                platform: "macos".to_string(),
                transport: "unix".to_string(),
                connection_state: "lost".to_string(),
                session_ids: vec!["session:own".to_string()],
            },
            RexClientCandidate {
                client_id: "client:mac-other".to_string(),
                platform: "macos".to_string(),
                transport: "unix".to_string(),
                connection_state: "connected".to_string(),
                session_ids: vec![],
            },
            RexClientCandidate {
                client_id: "client:mac-target".to_string(),
                platform: "macos".to_string(),
                transport: "unix".to_string(),
                connection_state: "connected".to_string(),
                session_ids: vec!["session:target".to_string()],
            },
            RexClientCandidate {
                client_id: "client:mac-own".to_string(),
                platform: "macos".to_string(),
                transport: "unix".to_string(),
                connection_state: "connected".to_string(),
                session_ids: vec!["session:own".to_string()],
            },
            RexClientCandidate {
                client_id: "client:owner".to_string(),
                platform: "macos".to_string(),
                transport: "unix".to_string(),
                connection_state: "connected".to_string(),
                session_ids: vec![],
            },
        ];

        let req = JumpRequest {
            target_session_id: "session:target".to_string(),
            own_session_id: Some("session:own".to_string()),
            own_owner_client_id: Some("client:owner".to_string()),
            preferred_client_id: Some("client:lost-pref".to_string()),
            ..JumpRequest::default()
        };

        let ordered = select_app_clients(&clients, &req);
        assert_eq!(
            ordered,
            vec![
                "client:owner",
                "client:mac-own",
                "client:mac-target",
                "client:mac-other",
                "client:ios",
            ]
        );
    }

    #[test]
    fn rejects_empty_or_malformed_json() {
        assert!(parse_snapshot_json("").is_err());
        assert!(parse_snapshot_json("{bad").is_err());
        assert!(parse_snapshot_json(r#"{"sessions":{"a":1}}"#).is_err());
    }

    #[test]
    fn parses_jump_outcome() {
        let ok = parse_jump_json(
            r#"{"ok":true,"session_switched":false,"cross_session":true,"client_selected":"client:1","switch_note":"refused"}"#,
        )
        .unwrap();
        assert!(ok.ok);
        assert!(!ok.session_switched);
        assert!(ok.cross_session);
        assert_eq!(ok.client_selected.as_deref(), Some("client:1"));
        assert_eq!(ok.switch_note.as_deref(), Some("refused"));

        let err = parse_jump_json(r#"{"ok":false,"session_switched":false,"error":"not_found"}"#)
            .unwrap();
        assert!(!err.ok);
        assert_eq!(err.error.as_deref(), Some("not_found"));
    }

    #[test]
    fn parses_completeness_flags_and_clients_and_defaults_legacy_fixtures() {
        let json = r#"{
            "host_id": "host-local",
            "topology_complete": false,
            "clients": [
                {
                    "client_id": "client:mac",
                    "platform": "macos",
                    "transport": "unix",
                    "connection_state": "connected",
                    "session_ids": {}
                }
            ],
            "sessions": [
                {
                    "session_id": "session:1",
                    "label": "s1",
                    "partial": true,
                    "blocks_complete": false,
                    "windows": {},
                    "blocks": {}
                },
                {
                    "session_id": "session:2",
                    "label": "s2",
                    "partial": true,
                    "windows": {},
                    "blocks": {}
                }
            ],
            "warnings": {}
        }"#;
        let snap = parse_snapshot_json(json).unwrap();
        assert!(!snap.is_topology_complete());
        assert_eq!(snap.clients.len(), 1);
        assert_eq!(snap.clients[0].client_id, "client:mac");
        assert!(snap.clients[0].session_ids.is_empty());
        assert!(!snap.sessions[0].is_blocks_complete());
        // Legacy fixture omitting blocks_complete falls back to !partial.
        assert!(!snap.sessions[1].is_blocks_complete());
    }
}
