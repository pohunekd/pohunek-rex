# Install locally

Local mode runs a Rex server on the same machine as `pohunekd`, as the same
user, so the Lua extension in that server reaches the Pohunek socket directly.
It adds the session pickers, the prompt, diff, stop and rename actions, and
attach tabs. That is the Lua extension, not the bridge: Rex.app does not list
Pohunek sessions as a host when both run on one machine.

The remote route, where Rex.app on a Mac reaches Pohunek on a Linux host through
the bridge, is a different install, described in the README.

## Requirements

- A Rex server and `pohunekd` on the same host, as the same user.
- The Rex server started at login as your personal server, **not from inside a
  Pohunek session**. Pohunek refuses `stop`, `rename`, `input` and `attach` to a
  caller that sits inside another session's process tree, and `pohunek-rex
  doctor` reports the `POHUNEK_SESSION_ID` that reveals it.
- A resolvable runtime dir, which is how Pohunek finds its socket:
  - **Linux:** `XDG_RUNTIME_DIR` must be set. The doctor fails without it.
  - **macOS:** it may be unset. `pohunekd` defaults to
    `/private/tmp/pohunek-<uid>`, and the doctor accepts that.
- `pohunek` on the PATH of the Rex server, because attach tabs run it by bare
  name. The doctor checks that PATH resolves it to the same file you configure.

## Install

Clone the pinned checkout as the README's Install section says, then install the
binary and copy the module from it:

```sh
git clone https://github.com/pohunekd/pohunek-rex.git
cd pohunek-rex
git switch --detach dcf6dd1b63c62b36e79ceaf6b73ed1e329fbfcca
cargo install --locked --path crates/pohunek-rex
cp -r lua/pohunek-rex ~/.config/rex/
```

That puts the binary in `~/.cargo/bin/pohunek-rex` (`/Users/<you>/.cargo/bin`
on macOS). `examples/init.macos.lua` was added after that pin, so on macOS copy
it from `main` as well:

```sh
git show origin/main:examples/init.macos.lua > examples/init.macos.lua
```

## Configure it

Rex reads `$XDG_CONFIG_HOME/rex/init.lua` or `~/.config/rex/init.lua`, on macOS
too. Paste the example for your platform into that file and fill in the absolute
paths of your machine:

- **Linux:** `examples/init.lua`.
- **macOS:** `examples/init.macos.lua`, which points at
  `/opt/homebrew/bin/pohunek`, the `rex` CLI inside the Mac app, and a home
  directory under `/Users/<you>`.

Then reload the configuration:

```sh
rex config reload
```

## macOS paths

- `pohunek-rex`: `~/.cargo/bin/pohunek-rex` (`/Users/<you>/.cargo/bin`), from
  `cargo install --path crates/pohunek-rex`.
- `pohunek`: `/opt/homebrew/bin/pohunek` on Apple silicon, installed by
  Homebrew. The doctor checks it is the same file PATH finds.
- `rex`: the CLI the app bundles,
  `/Users/<you>/Library/Application Support/com.superlogical.rex/RexServer/Versions/Current/Rex Server.app/Contents/MacOS/rex`.
  The module runs it to relabel a tab after `pohunek_new`.
- `log_dir`: any writable directory, for example
  `/Users/<you>/.local/state/pohunek-rex`. The `stop` action appends its outcome
  to `stop.jsonl` there.
- No `XDG_RUNTIME_DIR`: the socket lives under the `/private/tmp` fallback. The
  doctor reports that check `ok` and names the directory.

## Check it

Run the doctor from the environment the Rex server itself runs in, not from a
login shell, with `POHUNEK_*` unset:

```sh
pohunek-rex --pohunek-bin "$(command -v pohunek)" doctor
```

Every check must be `ok`. `pohunek_on_path` answers whether the Rex server can
see `pohunek`; if it cannot, an attach tab fails with `pohunek: command not
found`. `xdg_runtime_dir` answers whether the server can find the socket: set
`XDG_RUNTIME_DIR` on Linux, or confirm the `/private/tmp/pohunek-<uid>`
directory exists on macOS.
