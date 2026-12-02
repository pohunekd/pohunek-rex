# Install locally

Local mode runs a Rex server on the same machine as `pohunekd`, as the same
user, so the Lua extension in that server reaches the Pohunek socket directly.
It adds the session pickers, the prompt, diff, stop and rename actions, and
attach tabs. That is the Lua extension, not the bridge: Rex.app does not list
Pohunek sessions as a host when both run on one machine.

The remote route, where Rex.app on a Mac reaches Pohunek on a Linux host through
the bridge, is a different install, described in the README.

The Linux steps below have been run. Nothing in the macOS part has been run on
a Mac yet (unverified: the owner-assisted acceptance run is what records it;
`verify-macos` in CI only builds, clippy-checks and unit-tests `pohunek-rex` on
`macos-latest`). Every macOS claim that rests on that run says so.

## Requirements

- A Rex server and `pohunekd` on the same host, as the same user.
- The Rex server started at login as your personal server, **not from inside a
  Pohunek session**. Pohunek refuses `stop`, `rename`, `input` and `attach` to a
  caller that sits inside another session's process tree, and `pohunek-rex
  doctor` reports the `POHUNEK_SESSION_ID` that reveals it.
- A resolvable runtime dir, which is how Pohunek finds its socket:
  - **Linux:** `XDG_RUNTIME_DIR` must be set. The doctor fails without it.
  - **macOS:** it may be unset. `pohunekd` defaults to
    `/private/tmp/pohunek-<uid>`, and the doctor accepts that when the binary is
    built from `main` (the Install section below says why the pin cannot be
    used for the binary on macOS).
  - **Both:** a value that is set but empty fails, because `pohunekd` rejects an
    empty value rather than falling back.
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

That puts the binary in `~/.cargo/bin/pohunek-rex`.

**On macOS, build the binary from `main`, not from the pin.** The pinned
`pohunek-rex` predates the macOS runtime dir: its `xdg_runtime_dir` check fails
whenever `XDG_RUNTIME_DIR` is unset, which is the normal macOS case, so a Mac
user who installed the pin would see that check fail where this document says it
passes. `main` carries the change, so take the binary, the module and the
example from that checkout until the README pin moves:

```sh
git fetch origin
git switch --detach origin/main
cargo install --locked --path crates/pohunek-rex
cp -r lua/pohunek-rex ~/.config/rex/
```

`origin/main` is the remote-tracking branch this clone last fetched, so the
`git fetch` is part of the step: a plain `git switch --detach main` follows the
local `main`, which in a clone made before that change still points at the old
commit.

`--locked` uses the lock of the checkout you built; the README's `Cargo.lock`
hash is the pinned checkout's, and `main`'s lock differs because the macOS
runtime-dir default needs `libc` on macOS.

## Configure it

Rex reads `$XDG_CONFIG_HOME/rex/init.lua` or `~/.config/rex/init.lua`
(unverified on macOS: the Rex documentation gives that location for macOS and
Linux too, and `rex config check` prints the path the running `rex` reads, which
is what confirms it). Paste the example for your platform into that file and
fill in the absolute paths of your machine:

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
  Homebrew. The doctor checks it is the same file PATH finds. An Intel Mac keeps
  Homebrew under `/usr/local/bin`, which this document does not cover (unverified:
  no Intel Mac run is recorded, and `macos-latest` is arm64 only).
- `rex`: the CLI the app bundles,
  `/Users/<you>/Library/Application Support/com.superlogical.rex/RexServer/Versions/Current/Rex Server.app/Contents/MacOS/rex`
  (unverified: nobody has recorded this path from a Mac; `ls` of the app's
  `Versions/Current` directory confirms it). The module runs it to relabel a tab
  after `pohunek_new`.
- `log_dir`: any writable directory, for example
  `/Users/<you>/.local/state/pohunek-rex`. The `stop` action appends its outcome
  to `stop.jsonl` there.
- No `XDG_RUNTIME_DIR`: the socket lives under the `/private/tmp` fallback. The
  doctor reports that check `ok` and names the directory.

## Check it

Run the doctor from the environment the Rex server itself runs in, not from a
login shell, with `POHUNEK_*` unset. The direct way is the module's own
`pohunek_doctor` action: press the `mode_key` (`ctrl+p` in the examples), then
`h`. It runs `pohunek-rex doctor` with the `pohunek` you configured, inside the
server's environment, and shows the same JSON.

The command line form, when `pohunek` is on the PATH of the shell you run it
from:

```sh
pohunek-rex --pohunek-bin "$(command -v pohunek)" doctor
```

`$(command -v pohunek)` expands to an empty string when `pohunek` is not on
PATH, and `--pohunek-bin` is required, so in exactly that case the doctor stops
on a missing argument instead of checking anything. Pass the path you installed,
`/opt/homebrew/bin/pohunek` on Apple silicon, when that is where it is.

Every check must be `ok`. `pohunek_on_path` answers whether the Rex server can
see `pohunek`; if it cannot, an attach tab fails with `pohunek: command not
found`. `xdg_runtime_dir` answers whether the server can find the socket: set
`XDG_RUNTIME_DIR` on Linux, or confirm the `/private/tmp/pohunek-<uid>`
directory exists on macOS. What the pickers and attach tabs do once these checks
pass is the owner-assisted run: unverified on a Mac.

### If `pohunek_on_path` is not ok (unverified)

`pohunek_on_path` reads the PATH of the process that runs the check. The
`pohunek_doctor` action runs it inside the Rex server, and an attach pane is
`pohunek attach <id>` with nothing in front of it: `init.lua:60-65` sets
`shell = "none"`, and `ops.rs:17-23` is that command line. Both therefore see
the environment the server was started with, not the one a shell builds.

A shell you open in a Rex tab is a different process: it reads your startup
files and can find `pohunek` while the pane beside it cannot. So
`command -v pohunek` typed into a tab does not answer this check; a Homebrew
PATH in `~/.zprofile` and `eval "$(/opt/homebrew/bin/brew shellenv)"` do not
reach an attach pane, and fixing them does not fix this (unverified: nobody has
recorded the PATH of a Mac-app server or of an attach pane; the check below is
what shows it).

Two things call `pohunek` by bare name, not one. The pickers and the actions
pass the absolute `--pohunek-bin` you configured, so they are unaffected - but
`pohunek_new` creates the session through that absolute binary and then
exec-utes `pohunek attach <id>` by bare name (`crates/pohunek-rex/src/exec_attach.rs:11`,
called at `main.rs:354`) so that the pane's command line is exactly what a Rex
resume rule matches. A failing check therefore breaks the new-session flow too,
and it breaks it late: the session already exists by the time the exec fails, the
pane has no `keep_open`, and the error is likely invisible in the pane.

What the check needs is `/opt/homebrew/bin` on the PATH of the process the Mac
app starts. `launchctl(1)` documents one way to set that, and this document has
not run it on a Mac:

```sh
sudo launchctl config user path /opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin
```

What the man page says about it: only the system and user domains can be
configured, the value is the PATH of "all services within the target domain", a
service that sets its own PATH keeps it, and **a reboot is required for the
change to take effect**. Pass the whole PATH as above rather than appending to
`$(launchctl getenv PATH)` (unverified: nobody has recorded `launchctl getenv
PATH` output on a Mac at the default state; the reasoning is that an empty value
would make the append start with an empty entry, which `execvp` reads as the
current directory). Running the same command again with a different value is
believed to correct it, and each change costs a reboot (unverified: the man page
does not say either way, so treat a correction as a second reboot).

(unverified: whether the server a GUI app starts, which runs in the login domain
rather than the user domain, picks a user-domain value up, and whether `sudo`
writes that value for your user domain rather than root's. The check that
answers both is `pohunek_doctor` after the reboot: `pohunek_on_path` is the line
that says whether it worked.)
