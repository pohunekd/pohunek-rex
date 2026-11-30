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

-- The layout of an attach or action pane: a command without a shell, so the
-- foreground command line is the one a Rex resume rule matches [plan D-4].
-- `keep_open` leaves the pane on screen after the program exits, which the diff
-- pane needs to show its output.
local function term(argv, keep_open)
  local options = { command = argv, shell = "none" }
  if keep_open then
    options.exit = { on_completion = false }
  end
  return rex.layout.block{
    flavor = "com.superlogical.terminal.shell",
    options = options,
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
--
-- Every call here goes through `rex.call`, because Rex 0.1.0-preview.25 has no
-- `rex.session` helper table: `pairs(rex.session)` is empty and indexing it
-- returns nil, measured in a server-side action through `client.action`.
local function view_of(session_id)
  local view, view_err = rex.call("session.view", { session_id = session_id })
  if view ~= nil then
    return view
  end

  local attached, attach_err = rex.call("session.attach", { session_id = session_id })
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

local function apply(op, created)
  if op.op == "CreateSession" then
    local made, err = rex.call("session.create", {
      label = op.label,
      initial_windows = {
        { window_label = op.window_label, layout = term(op.argv) },
      },
    })
    if made == nil then
      error("pohunek-rex: session.create failed: " .. tostring(err), 0)
    end
    select_session(made.session_id)
    return made.session_id
  elseif op.op == "FocusOrNewWindow" then
    -- A batch that opens a whole tree names the session the first op creates
    -- as `$created`, because this crate had no id when it built the op.
    local session_id = op.rex_session_id
    if session_id == "$created" then
      if created == nil then
        error("pohunek-rex: op names $created before any session was created", 0)
      end
      session_id = created
    end

    local view = view_of(session_id)
    local window_id = find_window(view, op.window_label)
    if window_id ~= nil then
      local _, focus_err = rex.call("session.focus_window", {
        session_id = session_id,
        window_id = window_id,
      })
      if focus_err ~= nil then
        error("pohunek-rex: focus_window failed: " .. tostring(focus_err), 0)
      end
    else
      local _, new_err = rex.call("session.new_window", {
        session_id = session_id,
        window_label = op.window_label,
        layout = term(op.argv),
      })
      if new_err ~= nil then
        error("pohunek-rex: new_window failed: " .. tostring(new_err), 0)
      end
    end
    select_session(session_id)
    return session_id
  else
    error("pohunek-rex: unknown op " .. tostring(op.op), 0)
  end
end

-- Runs one op batch and applies it in order, because `open-tree` builds on the
-- session its first op creates.
local function apply_ops(args)
  -- `session.list` answers { sessions = { { session_id, label } } }; the binary
  -- reads either that or a bare array, and an entry keyed `id`.
  local rex_sessions, list_err = rex.call("session.list")
  if rex_sessions == nil then
    error("pohunek-rex: session.list failed: " .. tostring(list_err), 0)
  end

  local opened = run(args, rex.json.encode{ rex_sessions = rex_sessions })
  local created
  for _, op in ipairs(opened.ops) do
    created = apply(op, created)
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

-- Picks a session from the `kind` picker (`sessions` or `tree`), unless the
-- arguments already name one. Returns the id and the item's title, or nothing
-- when the question was closed.
local function pick_session(kind, given)
  if given ~= nil then
    return given, nil
  end

  local picker = run({ kind })
  local why, detail
  local session_id
  session_id, why, detail = rex.ui.pick{
    title = picker.title,
    placeholder = "Filter sessions",
    items = picker.items,
  }
  if session_id == nil then
    unanswered("nothing picked", why, detail)
    return nil
  end

  for _, item in ipairs(picker.items) do
    if item.id == session_id then
      return session_id, item.title
    end
  end
  return session_id, session_id
end

-- Picks a session and applies the ops of `subcommand` (`open` or `open-tree`).
local function pick_and_open(kind, subcommand, args)
  local session_id = pick_session(kind, args.session_id)
  if session_id == nil then
    return
  end

  apply_ops({ subcommand, session_id })
end

local function action_sessions(_, args)
  pick_and_open("sessions", "open", args)
end

-- The whole tree, indented: the picked session opens in its root's tab.
local function action_tree(_, args)
  pick_and_open("tree", "open", args)
end

-- A root and everything alive under it: one window per live session.
local function action_open_tree(_, args)
  pick_and_open("tree", "open-tree", args)
end

-- Sends a prompt to one session. The text goes to the binary on stdin, never
-- through argv [plan D-5].
local function action_prompt(_, args)
  local session_id = pick_session("sessions", args.session_id)
  if session_id == nil then
    return
  end

  local text = args.text
  if text == nil then
    local why, detail
    text, why, detail = rex.ui.input{ title = "Prompt" }
    if text == nil then
      unanswered("no prompt", why, detail)
      return
    end
  end

  run({ "send-prompt", session_id }, text)
end

-- The session's diff in a split beside this pane, through the configured pager.
local function action_diff(ctx, args)
  local session_id = pick_session("sessions", args.session_id)
  if session_id == nil then
    return
  end

  local argv = { cfg.bin, "--pohunek-bin", cfg.pohunek, "diff", session_id, "--pager" }
  for _, part in ipairs(cfg.pager) do
    table.insert(argv, part)
  end

  local request = {
    -- `session.new_split` requires the session, and the action context names it
    -- (measured: ctx carries session_id, block_id, client_id and origin).
    session_id = ctx.session_id,
    direction = "vertical",
    side = "after",
    layout = term(argv, true),
  }
  if request.session_id == nil then
    error("pohunek-rex: diff needs a session context to split a pane", 0)
  end
  -- Without a block to split beside, the server splits the focused block.
  if ctx.block_id ~= nil then
    request.anchor_id = ctx.block_id
  end

  local split, err = rex.call("session.new_split", request)
  if split == nil then
    error("pohunek-rex: new_split failed: " .. tostring(err), 0)
  end
end

-- Stops one session in the background: a stop may outlast the action, so the
-- binary writes its outcome to `log_dir/stop.jsonl` instead of this pane.
local function action_stop(_, args)
  local session_id, title = pick_session("sessions", args.session_id)
  if session_id == nil then
    return
  end

  -- A session named by the caller is already a deliberate choice.
  if args.session_id == nil then
    local answer, why, detail = rex.ui.pick{
      title = "Stop " .. tostring(title) .. "?",
      items = { "Stop", "Cancel" },
    }
    if answer == nil then
      unanswered("not stopped", why, detail)
      return
    end
    if answer ~= "Stop" then
      return
    end
  end

  local handle, err = rex.exec.start({
    cfg.bin,
    "--pohunek-bin",
    cfg.pohunek,
    "stop",
    session_id,
    "--log-file",
    cfg.log_dir .. "/stop.jsonl",
  }, { detach = true })
  if handle == nil then
    error("pohunek-rex: could not start stop: " .. tostring(err), 0)
  end
end

-- Renames one session; the name is what every later list, tree and tab shows.
local function action_rename(_, args)
  local session_id, title = pick_session("sessions", args.session_id)
  if session_id == nil then
    return
  end

  local name = args.name
  if name == nil then
    local why, detail
    name, why, detail = rex.ui.input{ title = "New name", value = title or "" }
    if name == nil then
      unanswered("no name", why, detail)
      return
    end
  end

  run({ "rename", session_id, name })
end

-- Opens the first blocked session; with none blocked there is nothing to do.
local function action_next_blocked()
  apply_ops({ "next-blocked" })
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
    name = "pohunek_tree",
    title = "Pohunek: Session Tree",
    description = "Pick a session from the spawned_by tree and attach it in its root's tab.",
    args = { session_id = "string?" },
    run = action_tree,
  }

  rex.action{
    name = "pohunek_open_tree",
    title = "Pohunek: Open Tree",
    description = "Pick a root and attach it with a window for every live session under it.",
    args = { session_id = "string?" },
    run = action_open_tree,
  }

  rex.action{
    name = "pohunek_prompt",
    title = "Pohunek: Send Prompt",
    description = "Pick a session and send it a prompt.",
    args = { session_id = "string?", text = "string?" },
    run = action_prompt,
  }

  rex.action{
    name = "pohunek_diff",
    title = "Pohunek: Diff",
    description = "Pick a session and show its worktree diff in a split beside this pane.",
    args = { session_id = "string?" },
    run = action_diff,
  }

  rex.action{
    name = "pohunek_stop",
    title = "Pohunek: Stop Session",
    description = "Pick a session and stop it in the background; the outcome lands in log_dir/stop.jsonl.",
    args = { session_id = "string?" },
    run = action_stop,
  }

  rex.action{
    name = "pohunek_rename",
    title = "Pohunek: Rename Session",
    description = "Pick a session and give it a new name.",
    args = { session_id = "string?", name = "string?" },
    run = action_rename,
  }

  rex.action{
    name = "pohunek_next_blocked",
    title = "Pohunek: Next Blocked",
    description = "Open the first session that waits for an answer.",
    run = action_next_blocked,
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
  rex.bind("pohunek/t", "pohunek_tree")
  rex.bind("pohunek/o", "pohunek_open_tree")
  rex.bind("pohunek/n", "pohunek_new")
  rex.bind("pohunek/p", "pohunek_prompt")
  rex.bind("pohunek/d", "pohunek_diff")
  rex.bind("pohunek/x", "pohunek_stop")
  rex.bind("pohunek/r", "pohunek_rename")
  rex.bind("pohunek/b", "pohunek_next_blocked")
  -- The plan gives `d` to the diff, so the doctor check moves to `h`.
  rex.bind("pohunek/h", "pohunek_doctor")

  -- A restarted Rex hands a pane its saved program back, and a resume rule is
  -- what says that program may be `pohunek attach <id>` again. Attach panes
  -- carry no flags (plan D-7), so the rule lists none.
  --
  -- Rex 0.1.0-preview.25 takes only `command` and `flags` here: it drops a rule
  -- that names `detect`, and it takes no `prefix` on `rex.match.id`. Measured
  -- on that build, the rule was in force yet `program_resume_records` stayed
  -- empty for an attach block and a restarted server put a plain shell in the
  -- window, so `detect` is what this needs and the rule is ready for it.
  rex.set("resume.trust.pohunek_attach", {
    command = { "pohunek", "attach", rex.match.id },
  })

  return M
end

return M
