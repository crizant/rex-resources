-- rex-resources: Lightweight resource monitor plugin for Superlogical Rex.
--
-- Manual installation:
--   1. Place this file at ~/.config/rex/rex-resources.lua
--   2. In ~/.config/rex/init.lua add:
--        require("rex-resources")
--      Or with custom options and a shortcut:
--        require("rex-resources").setup({
--          key = "alt+cmd+r",
--          -- binary = "/path/to/rex-resources",
--          -- bounds = { 0.08, 0.08, 0.84, 0.84 },
--          -- args = { "--refresh-ms", "1000" },
--        })
--   3. Run: rex config check && rex config reload

local ACTION_NAME = "resources_open_monitor"
local TERMINAL_CREATOR = "com.superlogical.terminal"
local SHELL_FLAVOR = "com.superlogical.terminal.shell"

local config = {
  binary = "rex-resources",
  label = "rex-resources",
  bounds = { 0.08, 0.08, 0.84, 0.84 },
  args = {},
}

local function basename(path)
  if type(path) ~= "string" then
    return ""
  end
  return path:match("([^/]+)$") or path
end

local function is_monitor_process(proc, bin_name)
  if type(proc) ~= "table" then
    return false
  end
  if proc.child and proc.child.name == bin_name then
    return true
  end
  if proc.foreground and proc.foreground.name == bin_name then
    return true
  end
  return false
end

local function find_monitor_in_view(session_id, view)
  if type(view) ~= "table" then
    return nil
  end
  local bin_name = basename(config.binary)
  local active_window_id = view.active_window_id
  for _, window in ipairs(view.windows or {}) do
    local is_active_window = (active_window_id ~= nil and active_window_id == window.window_id)
    local focused_block_id = window.focused_block_id
    for _, layer in ipairs(window.layers or {}) do
      for _, block in ipairs(layer.blocks or {}) do
        local matched = (block.label == config.label)
        if not matched and layer.kind == "floating" and block.creator_name == TERMINAL_CREATOR then
          local proc = rex.call(TERMINAL_CREATOR .. ".process", {
            session_id = session_id,
            block_id = block.block_id,
            args = {},
          })
          matched = is_monitor_process(proc, bin_name)
        end
        if matched and block.block_id then
          return {
            session_id = session_id,
            window_id = window.window_id,
            layer_id = layer.layer_id,
            layer_kind = layer.kind,
            layer_state = layer.state,
            block_id = block.block_id,
            is_active_window = is_active_window,
            is_focused = (focused_block_id ~= nil and focused_block_id == block.block_id),
          }
        end
      end
    end
  end
  return nil
end

local function find_existing_monitor(preferred_session_id)
  if preferred_session_id then
    local view = rex.call("session.view", { session_id = preferred_session_id })
    local found = find_monitor_in_view(preferred_session_id, view)
    if found then
      return found, preferred_session_id
    end
  end

  local listed = rex.call("session.list")
  if type(listed) ~= "table" then
    return nil, nil
  end

  local first_session_id = nil
  for _, session in ipairs(listed.sessions or {}) do
    local sid = session.session_id
    if sid and first_session_id == nil then
      first_session_id = sid
    end
    if sid and sid ~= preferred_session_id then
      local view = rex.call("session.view", { session_id = sid })
      local found = find_monitor_in_view(sid, view)
      if found then
        return found, first_session_id
      end
    end
  end

  return nil, first_session_id
end

local function maybe_select_target(ctx, found)
  local needs_select = (ctx.session_id ~= found.session_id) or (not found.is_active_window)
  if needs_select and ctx.client_id ~= nil then
    local sel_args = { session_id = found.session_id }
    if found.window_id ~= nil then
      sel_args.window_id = found.window_id
    end
    pcall(rex.client.queue, "session.select", sel_args)
  end
end

local function result_for(found, action, reused)
  return {
    action = action,
    block_id = found.block_id,
    session_id = found.session_id,
    window_id = found.window_id,
    layer_id = found.layer_id,
    reused = reused,
  }
end

local function focus_or_restore(ctx, found, action)
  if found.layer_kind == "floating" and found.layer_id then
    local ok, err = rex.call("session.set_layer_state", {
      session_id = found.session_id,
      layer_id = found.layer_id,
      state = "normal",
      focus = true,
    })
    if not ok then
      error("failed to restore rex-resources layer: " .. tostring(err), 0)
    end
  else
    local ok, err = rex.call("session.focus_block", {
      session_id = found.session_id,
      block_id = found.block_id,
    })
    if not ok then
      error("failed to focus rex-resources pane: " .. tostring(err), 0)
    end
  end

  maybe_select_target(ctx, found)
  return result_for(found, action, true)
end

local function hide_or_close(found)
  if found.layer_kind == "floating" and found.layer_id then
    local ok = rex.call("session.set_layer_state", {
      session_id = found.session_id,
      layer_id = found.layer_id,
      state = "minimized",
    })
    if ok then
      return result_for(found, "minimized", true)
    end
    -- Fallback when minimizing fails (e.g., last visible layer in the window).
    local closed, close_err = rex.call("session.close_layer", {
      session_id = found.session_id,
      layer_id = found.layer_id,
    })
    if not closed then
      error("failed to close rex-resources layer: " .. tostring(close_err), 0)
    end
    return result_for(found, "closed", true)
  end

  local closed, close_err = rex.call("block.close", {
    session_id = found.session_id,
    block_id = found.block_id,
  })
  if not closed then
    error("failed to close rex-resources pane: " .. tostring(close_err), 0)
  end
  return result_for(found, "closed", true)
end

local function toggle_existing(ctx, found)
  if found.layer_state == "minimized" then
    return focus_or_restore(ctx, found, "restored")
  end

  local same_session = (ctx.session_id == nil and found.session_id == nil)
    or (ctx.session_id == found.session_id)
  local currently_focused = same_session
    and found.is_active_window
    and (found.is_focused or (ctx.block_id ~= nil and ctx.block_id == found.block_id))

  if currently_focused then
    return hide_or_close(found)
  end

  return focus_or_restore(ctx, found, "focused")
end

local function build_command()
  local cmd = { config.binary }
  for _, arg in ipairs(config.args or {}) do
    cmd[#cmd + 1] = tostring(arg)
  end
  return cmd
end

local function open_new_monitor(target_session_id)
  local options = {
    command = build_command(),
  }
  -- Only bypass the login shell for absolute paths; relative names resolve via shell PATH.
  if config.binary:sub(1, 1) == "/" then
    options.shell = "none"
  end

  local layout = rex.layout.block({
    flavor = SHELL_FLAVOR,
    label = config.label,
    options = options,
  })

  local created, err = rex.call("session.new_layer", {
    session_id = target_session_id,
    bounds = config.bounds,
    focus = true,
    layout = layout,
  })
  if created then
    return {
      action = "opened",
      block_id = created.block_ids and created.block_ids[1] or nil,
      session_id = target_session_id,
      layer_id = created.layer_id,
      reused = false,
    }
  end

  -- Fallback when the session has no windows yet (new_layer returns conflict).
  local win, win_err = rex.call("session.new_window", {
    session_id = target_session_id,
    layout = layout,
  })
  if not win then
    error(
      "failed to open rex-resources: " .. tostring(err) .. " (fallback window failed: " .. tostring(win_err) .. ")",
      0
    )
  end
  return {
    action = "opened",
    block_id = win.block_ids and win.block_ids[1] or nil,
    session_id = target_session_id,
    window_id = win.window_id,
    reused = false,
  }
end

rex.action({
  name = ACTION_NAME,
  title = "Resources: Open Monitor",
  category = "Resources",
  description = "Toggle rex-resources floating monitor (open, focus, minimize, or restore)",
  keywords = "cpu memory rss monitor process top htop resources toggle",
  run = function(ctx, _args)
    ctx = ctx or {}
    local found, first_session_id = find_existing_monitor(ctx.session_id)
    if found then
      return toggle_existing(ctx, found)
    end

    local target_session_id = ctx.session_id or first_session_id
    if not target_session_id then
      error("no Rex session available to open rex-resources", 0)
    end
    return open_new_monitor(target_session_id)
  end,
})

local M = {
  action_name = ACTION_NAME,
}

function M.setup(opts)
  if type(opts) ~= "table" then
    return M
  end
  if type(opts.binary) == "string" and opts.binary ~= "" then
    config.binary = opts.binary
  end
  if type(opts.label) == "string" and opts.label ~= "" then
    config.label = opts.label
  end
  if type(opts.bounds) == "table" and #opts.bounds == 4 then
    config.bounds = opts.bounds
  end
  if type(opts.args) == "table" then
    config.args = opts.args
  end
  if type(opts.key) == "string" and opts.key ~= "" then
    rex.bind(opts.key, ACTION_NAME)
  end
  return M
end

return M
