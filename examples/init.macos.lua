-- The pohunek-rex setup on macOS, as it goes into ~/.config/rex/init.lua.
-- Run `rex config reload` after pasting it.
--
-- macOS needs no XDG_RUNTIME_DIR: `pohunekd` defaults its runtime dir to
-- /private/tmp/pohunek-<uid>, which is where this module and `pohunek-rex
-- doctor` look for the socket.
require("pohunek-rex").setup{
  -- Absolute path of the `pohunek-rex` binary. `cargo install` puts it here.
  bin = "/Users/<you>/.cargo/bin/pohunek-rex",
  -- Absolute path of the `pohunek` CLI. Homebrew installs it here on Apple
  -- silicon.
  -- `pohunek-rex doctor` checks that it is the same file PATH finds, because
  -- attach panes run `pohunek attach` by name.
  pohunek = "/opt/homebrew/bin/pohunek",
  -- Seconds before a call gives up. Must stay below 30, the limit of one Rex
  -- action.
  exec_timeout_s = 20,
  -- The pager that shows a session diff, as program and arguments.
  pager = { "less", "-R" },
  -- The key that enters the one shot "pohunek" mode: then `s` opens the
  -- sessions picker and `d` the doctor.
  mode_key = "ctrl+p",
  -- Absolute path of the `rex` CLI the Mac app bundles, which relabels a tab
  -- after `new`.
  rex_bin = "/Users/<you>/Library/Application Support/com.superlogical.rex/RexServer/Versions/Current/Rex Server.app/Contents/MacOS/rex",
  -- Absolute path of the directory that holds the logs `stop` writes.
  log_dir = "/Users/<you>/.local/state/pohunek-rex",
}
