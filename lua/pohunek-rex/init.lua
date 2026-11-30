-- Pohunek sessions in Rex: thin glue over the `pohunek-rex` binary.
--
-- Nothing here decides anything. The binary reads Pohunek, sorts the picker and
-- builds the labels and the attach argv; this file calls it and applies the ops
-- it prints.

local M = {}

-- Every value comes from setup, which has no defaults (plan D-6).
local REQUIRED_KEYS = {
  "bin",
  "pohunek",
  "exec_timeout_s",
  "pager",
  "mode_key",
  "rex_bin",
  "log_dir",
}

local cfg

local function check_cfg(given)
  local missing = {}
  for _, key in ipairs(REQUIRED_KEYS) do
    if given[key] == nil then
      table.insert(missing, key)
    end
  end
  if #missing > 0 then
    error("pohunek-rex: setup is missing " .. table.concat(missing, ", "), 0)
  end
  if type(given.exec_timeout_s) ~= "number" or given.exec_timeout_s >= 30 then
    error("pohunek-rex: setup needs exec_timeout_s below 30, the limit of one Rex action", 0)
  end
end

-- Runs the binary and returns the JSON it printed. `stdin` is a string written
-- to the child, and is how the Rex session list reaches `open`.
local function run(args, stdin)
  local argv = { cfg.bin, "--pohunek-bin", cfg.pohunek }
  for _, arg in ipairs(args) do
    table.insert(argv, arg)
  end

  local r, err = rex.exec(argv, { stdin = stdin, timeout = cfg.exec_timeout_s })
  if r == nil then
    error(err or "pohunek-rex: rex.exec failed", 0)
  end
  if not r.ok then
    error(r.stderr ~= "" and r.stderr or r.stdout, 0)
  end

  local decoded, decode_err = rex.json.decode(r.stdout)
  if decoded == nil then
    error(decode_err or "pohunek-rex: output is not JSON", 0)
  end
  return decoded
end

-- The layout of an attach pane: `pohunek attach <id>` without a shell, so the
-- foreground command line is the one a Rex resume rule matches [plan D-4].
local function term(argv)
  return rex.layout.block{
    flavor = "com.superlogical.terminal.shell",
    options = { command = argv, shell = "none" },
  }
end

-- `session.view` answers { label, session_id, active_window_id, revision,
-- windows = { { window_id, label, focused_block_id, layers } } }, as
-- `rex api describe session.view` reports for Rex 0.1.0-preview.25.
local function find_window(view, label)
  for _, window in ipairs(view.windows or {}) do
    if window.label == label then
      return window.window_id
    end
  end
  return nil
end

-- A connection must attach to a session before it can use it, or the call fails
-- with `conflict` [rexdocs: Attaching to Sessions]. `session.attach` answers
-- `{ view, client_id }`, where `view` is the snapshot `session.view` returns, so
-- a session this connection does not hold yet is attached here, which is also
-- where the client is moved right after.
local function view_of(session_id)
  local view, view_err = rex.session.view{ session_id = session_id }
  if view ~= nil then
    return view
  end

  local attached, attach_err = rex.session.attach{ session_id = session_id }
  if attached == nil or attached.view == nil then
    error(
      "pohunek-rex: session.view failed: "
        .. tostring(view_err)
        .. ", and session.attach failed: "
        .. tostring(attach_err),
      0
    )
  end
  return attached.view
end

-- Asks the client to show a session, which a new session does not do by
-- itself. Not every run has a client (a CLI run has none), so this is best
-- effort.
local function select_session(session_id)
  local ok, err = pcall(rex.client.queue, "session.select", { session_id = session_id })
  if not ok then
    rex.log("warn", "pohunek-rex: no client to focus: " .. tostring(err))
  end
end

local function apply(op)
  if op.op == "CreateSession" then
    local created, err = rex.call("session.create", {
      label = op.label,
      initial_windows = {
        { window_label = op.window_label, layout = term(op.argv) },
      },
    })
    if created == nil then
      error("pohunek-rex: session.create failed: " .. tostring(err), 0)
    end
    select_session(created.session_id)
  elseif op.op == "FocusOrNewWindow" then
    local view = view_of(op.rex_session_id)
    local window_id = find_window(view, op.window_label)
    if window_id ~= nil then
      local _, focus_err = rex.session.focus_window{
        session_id = op.rex_session_id,
        window_id = window_id,
      }
      if focus_err ~= nil then
        error("pohunek-rex: focus_window failed: " .. tostring(focus_err), 0)
      end
    else
      local _, new_err = rex.session.new_window{
        session_id = op.rex_session_id,
        window_label = op.window_label,
        layout = term(op.argv),
      }
      if new_err ~= nil then
        error("pohunek-rex: new_window failed: " .. tostring(new_err), 0)
      end
    end
    select_session(op.rex_session_id)
  else
    error("pohunek-rex: unknown op " .. tostring(op.op), 0)
  end
end

-- A question without an answer ends the action. Closing a prompt on purpose is
-- silent; every other reason is worth a log line [rexdocs: When There Is No
-- Answer].
local function unanswered(what, why, detail)
  if why ~= "cancelled" then
    rex.log(
      "warn",
      "pohunek-rex: " .. what .. ": " .. tostring(why) .. " " .. tostring(detail or "")
    )
  end
end

-- The action takes a session id so a script or the CLI can run it with nobody
-- there to answer the picker.
local function action_sessions(_, args)
  local session_id = args.session_id
  if session_id == nil then
    local picker = run({ "sessions" })
    local why, detail
    session_id, why, detail = rex.ui.pick{
      title = picker.title,
      placeholder = "Filter sessions",
      items = picker.items,
    }
    if session_id == nil then
      unanswered("nothing picked", why, detail)
      return
    end
  end

  -- `session.list` answers { sessions = { { session_id, label } } }; the binary
  -- reads either that or a bare array, and an entry keyed `id`.
  local rex_sessions, list_err = rex.call("session.list")
  if rex_sessions == nil then
    error("pohunek-rex: session.list failed: " .. tostring(list_err), 0)
  end

  local opened = run({ "open", session_id }, rex.json.encode{ rex_sessions = rex_sessions })
  for _, op in ipairs(opened.ops) do
    apply(op)
  end
end

local function action_doctor()
  local report = run({ "doctor" })
  local items = {}
  for _, check in ipairs(report.checks) do
    table.insert(items, {
      id = check.name,
      title = check.name,
      subtitle = check.detail,
      detail = check.ok and "ok" or "FAILED",
    })
  end
  rex.ui.pick{
    title = "Pohunek: doctor",
    placeholder = "Escape closes the checks",
    items = items,
  }
end

-- Picks a runtime, a project, a branch and a name, then starts the session in a
-- new tab. The tab runs `pohunek-rex new`, which asks for the prompt there, so
-- creating the session never waits inside an action (plan A2).
local function action_new()
  local runtimes = run({ "runtimes" })
  local agent, why, detail = rex.ui.pick{
    title = runtimes.title,
    placeholder = "Filter runtimes",
    items = runtimes.items,
  }
  if agent == nil then
    unanswered("no runtime", why, detail)
    return
  end

  local projects = run({ "projects" })
  local project
  project, why, detail = rex.ui.pick{
    title = projects.title,
    placeholder = "Filter projects",
    items = projects.items,
  }
  if project == nil then
    unanswered("no project", why, detail)
    return
  end

  -- "-" is the project the binary prints for "No project".
  local branch
  branch, why, detail = rex.ui.input{ title = "Branch (empty: no worktree)" }
  if branch == nil then
    unanswered("no branch", why, detail)
    return
  end

  local name
  name, why, detail = rex.ui.input{ title = "Session name (empty: default)" }
  if name == nil then
    unanswered("no name", why, detail)
    return
  end

  local argv = { cfg.bin, "--pohunek-bin", cfg.pohunek, "new", "--agent", agent }
  if project ~= "-" then
    table.insert(argv, "--project")
    table.insert(argv, project)
  end
  if branch ~= "" then
    table.insert(argv, "--branch")
    table.insert(argv, branch)
  end
  if name ~= "" then
    table.insert(argv, "--name")
    table.insert(argv, name)
  end
  table.insert(argv, "--rex-bin")
  table.insert(argv, cfg.rex_bin)

  local label = name ~= "" and name or agent
  local created, err = rex.call("session.create", {
    label = label .. " (starting)",
    initial_windows = {
      { window_label = label, layout = term(argv) },
    },
  })
  if created == nil then
    error("pohunek-rex: session.create failed: " .. tostring(err), 0)
  end
  select_session(created.session_id)
end

function M.setup(given)
  check_cfg(given)
  cfg = given

  rex.action{
    name = "pohunek_sessions",
    title = "Pohunek: Sessions",
    description = "Pick a Pohunek session and attach it in a Rex tab.",
    args = { session_id = "string?" },
    run = action_sessions,
  }

  rex.action{
    name = "pohunek_new",
    title = "Pohunek: New Session",
    description = "Start a Pohunek session of any runtime in a new Rex tab.",
    run = action_new,
  }

  rex.action{
    name = "pohunek_doctor",
    title = "Pohunek: Doctor",
    description = "Show the checks that `pohunek-rex doctor` runs.",
    run = action_doctor,
  }

  -- A mode exists once a key is bound in it, and `once` leaves it after one
  -- shortcut [rexdocs: Key Modes].
  rex.bind(cfg.mode_key, "client.mode.enter", { name = "pohunek", once = true })
  rex.bind("pohunek/s", "pohunek_sessions")
  rex.bind("pohunek/n", "pohunek_new")
  rex.bind("pohunek/d", "pohunek_doctor")

  return M
end

return M
