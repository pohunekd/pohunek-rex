# Install locally

Local mode runs a Rex server on the same machine as `pohunekd`, as the same
user, so the Lua extension in that server reaches the Pohunek socket directly.
It adds the session pickers, the prompt, diff, stop and rename actions, and
attach tabs. That is the Lua extension, not the bridge: Rex.app does not list
Pohunek sessions as a host when both run on one machine.

The remote route, where Rex.app on a Mac reaches Pohunek on a Linux host through
the bridge, is a different install, described in the README.

The Linux steps below were run on Linux. Nothing in the macOS part has been run
on a Mac yet (unverified: the owner-assisted acceptance run is what records it;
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
git switch --detach main
cargo install --locked --path crates/pohunek-rex
cp -r lua/pohunek-rex ~/.config/rex/
```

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

`pohunek_on_path` is about two environments, and which one is missing
`/opt/homebrew/bin` decides what to fix (unverified: nobody has recorded the
PATH a Mac-app server sees or the PATH an attach tab sees; these are the checks
that show it).

- An attach tab runs `pohunek attach` through your login shell, so that tab sees
  the PATH your shell startup files set. Check it inside a Rex tab:
  `command -v pohunek` should print `/opt/homebrew/bin/pohunek`. If it does, the
  tab can start it and the doctor's complaint is about the other environment.
- `doctor`, and the `pohunek_doctor` action, run in the environment the server
  was started with. A server the Mac app starts does not read your shell startup
  files, so this is the environment a Homebrew PATH can be missing from. The
  module's own calls pass the absolute `pohunek` you configured, so a failing
  `pohunek_on_path` does not stop the pickers; the bare-name call in an attach
  tab is what it warns about.

What to fix, once the check above says which one it is. None of this was run on
a Mac, so it is a plan, not a recipe:

1. If the tab cannot find it, add Homebrew's shell setup to your shell startup
   file (`eval "$(/opt/homebrew/bin/brew shellenv)"`, the line Homebrew's
   installer writes into `~/.zprofile`), then open a new tab and check again.
2. If you want the server's own environment to have it too, give the session the
   app was started in a PATH that contains `/opt/homebrew/bin`: set it for the
   GUI session, for example with `launchctl config user path
   /opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin`, and sign in again. Check
   your macOS version's `launchctl` man page first: the option is
   version-dependent, and it changes the PATH of every program that session
   starts.
3. Re-run the `pohunek_doctor` action after either. `pohunek_on_path` is the
   check that says whether it worked.

The alternative, a second copy of `pohunek` in a directory that is already on
that PATH, has the same effect on a bare-name lookup but moves the update
problem to the copy; prefer the PATH.
