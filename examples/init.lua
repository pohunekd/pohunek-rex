-- The pohunek-rex setup, as it goes into ~/.config/rex/init.lua.
-- Run `rex config reload` after pasting it.
require("pohunek-rex").setup{
  -- Absolute path of the `pohunek-rex` binary.
  bin = "/home/you/.cargo/bin/pohunek-rex",
  -- Absolute path of the `pohunek` CLI, which this module calls for JSON.
  -- `pohunek-rex doctor` checks that it is the same file PATH finds, because
  -- attach panes run `pohunek attach` by name.
  pohunek = "/home/you/.local/bin/pohunek",
  -- Seconds before a call gives up. Must stay below 30, the limit of one Rex
  -- action.
  exec_timeout_s = 20,
  -- The pager that shows a session diff, as program and arguments.
  pager = { "less", "-R" },
  -- The key that enters the one shot "pohunek" mode: then `s` opens the
  -- sessions picker and `d` the doctor.
  mode_key = "ctrl+p",
  -- Absolute path of the `rex` CLI, which relabels a tab after `new`.
  rex_bin = "/home/you/.local/bin/rex",
  -- Absolute path of the directory that holds the logs `stop` writes.
  log_dir = "/home/you/.local/state/pohunek-rex",
}
