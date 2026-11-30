# pohunek-rex

Pohunek sessions in [Rex](https://www.superlogical.com/rex/): pick a session in
the command palette and attach it in a Rex tab, and check that the two are set up
to talk to each other.

Pohunek is an agent session daemon: it runs agent sessions in PTYs and gives them
names, projects, branches and a spawner tree. Rex is a terminal workspace. This
project joins them, with the logic in Rust and a thin Lua module that the Rex
server loads.

`pohunek-rex` calls the `pohunek` CLI with `--json`, so it always matches the
installed daemon and needs no Pohunek crate. Attach tabs run `pohunek attach`,
so a tab behaves like any other `pohunek attach`: it repaints the session, takes
typing and detaches with `Ctrl-]`.

## Requirements

- A Rex server and `pohunekd` on the same host, as the same user, so that Rex
  tabs can reach the Pohunek socket.
- The Rex server started at login as your personal server, **not from inside a
  Pohunek session**. Pohunek refuses `stop`, `rename`, `input` and `attach` to a
  caller that sits inside another session's process tree, and `pohunek-rex
  doctor` reports the variable that reveals it.
- `XDG_RUNTIME_DIR` set, which is how Pohunek finds its socket.
- `pohunek` on the PATH of the Rex server, because attach tabs run it by bare
  name. `pohunek-rex doctor` checks that this is the same file as the `pohunek`
  you configure below.

## Install

```sh
cargo install --git https://github.com/pohunekd/pohunek-rex pohunek-rex
cp -r lua/pohunek-rex ~/.config/rex/
```

Then paste `examples/init.lua` into `~/.config/rex/init.lua`, fill in the
absolute paths of your machine, and reload the configuration:

```sh
rex config reload
```

## Actions and keys

| Action | Title | What it does |
| --- | --- | --- |
| `pohunek_sessions` | Pohunek: Sessions | Lists every Pohunek session, blocked first, then working, then idle, newest first inside each group. Picking one attaches it in a Rex tab; picking the same one again focuses that tab instead of opening a second. |
| `pohunek_new` | Pohunek: New Session | Asks for a runtime, a project, a branch and a name, then opens a tab that starts the session and attaches to it. |
| `pohunek_doctor` | Pohunek: Doctor | Shows the checks of `pohunek-rex doctor`. |

`mode_key` enters a one shot `pohunek` mode: `s` opens the sessions picker,
`n` starts a new session and `d` the doctor. Both pickers are also in the
command palette, and the sessions action takes an optional `session_id`, so it
can run without a person:

```sh
rex do ~/.config/rex/init.lua --action pohunek_sessions session_id=s-01M8NYQM0MYPR3BXMZ4FRBBZH8
```

A new session asks for its prompt **inside the new tab**, not in the palette:
type the text, then `Ctrl-D` on an empty line, and `Ctrl-D` alone to start
without a prompt. The prompt never travels in argv, so it stays out of `ps` and
out of the command line that Rex's resume rule reads, and it may be several
lines. Creating a session can take minutes, which no Rex action may, so the tab
runs `pohunek-rex new` and that program becomes `pohunek attach` when the
session exists.

A Pohunek session becomes a Rex session labelled `"<display name> [<short id>]"`,
where the short id is the first 12 characters of the Pohunek id. A child session
opens in its root's Rex session, because attaching is what a tab can do; the
subsession tree comes later.

Each Rex action has 30 seconds, so every call passes the configured
`exec_timeout_s` to `rex.exec`, and `setup` refuses a value of 30 or more.

## Resume after a restart

Attach tabs run `pohunek attach <id>` with no shell in front of it. That is the
command line a Rex resume rule matches, so a tab comes back after a Rex server
restart while the agent keeps its PID, and Pohunek's own reconnect brings the
screen back.

## Troubleshooting

```sh
pohunek-rex --pohunek-bin "$(command -v pohunek)" doctor
```

It prints one JSON object with five checks: that `--pohunek-bin` is executable,
that it is the same file PATH finds for `pohunek`, that `XDG_RUNTIME_DIR` is set,
that `POHUNEK_SESSION_ID` is absent, and that `pohunek session list` answers.

The other three commands are `sessions`, `runtimes` and `projects`, which print
the picker payloads, and `open <session-id>`, which reads `{"rex_sessions": ...}`
on stdin and prints the ops the Lua module applies. These print one JSON object
on stdout and exit 0; a failure prints one line on stderr and exits 1.

If a tab shows `pohunek: command not found`, the Rex server cannot see `pohunek`
on its PATH. If a tab closes at once, `pohunek attach` exited: run it by hand
with the session id the tab was labelled with. If a tab that was starting a
session failed, it prints the error and waits for `Enter` before it closes.

## Licence and NOTICE

MIT, see `LICENSE`. `NOTICE` lists every file copied from another project, with
its source and copyright. No file is copied yet.

## Development

```sh
cargo fmt --check
cargo build --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

CI runs the build and the clippy step on `ubuntu-latest`.
