# pohunek-rex

![A boy in a flat cap and vest, holding a rope coil, stands beside a harnessed rex; codex, claude and hermes racks are hitched to a plough.](assets/rex-hero-1536x512.jpg)

Pohunek sessions in [Rex](https://www.superlogical.com/rex/).

Pohunek is an agent session daemon: it runs agent sessions in PTYs and gives them
names, projects, branches and a spawner tree. Rex is a terminal workspace. This
repository joins them, so a session that runs on a Linux host appears in Rex as a
terminal you can list, attach, type into and resize.

What works today, and where it runs:

| Shape | State | What runs where |
| --- | --- | --- |
| Rex.app on a Mac, `pohunekd` on a remote Linux host | Supported, and the path below | `pohunek-rex-host`, the host bridge, on the Linux host; Rex.app brought its own Rex server |
| A Rex server and `pohunekd` on the same Linux host | Supported, through the Lua extension | `pohunek-rex` and `lua/pohunek-rex` inside that Rex server |
| Rex and Pohunek both local on one Mac | Lua extension in place, unverified on a Mac (see [macOS local](#macos-local-what-works-and-what-does-not-yet)) | `pohunek-rex` and `lua/pohunek-rex` in the Mac app's own Rex server |

The bridge is what makes Rex.app usable against sessions that live somewhere
else: it serves the Rex host protocol on a Unix socket, so Rex.app reaches it
through an ordinary Rex ssh host entry, without a Rex plugin and without a Rex
server on the Pohunek host.

To let a coding agent do the host install, copy the prompt in
[docs/agent-install.md](docs/agent-install.md). The rest of this file is the
manual path, and the agent prompt follows the same commands.

## What this README was written against

Every command that builds or installs a version is tied to these pins. Nothing
here follows "latest", with one recorded exception: the macOS local install
builds from `origin/main` until the code pin below moves past the runtime-dir
change, and the row says so.

| Item | Pin | How a reader checks it |
| --- | --- | --- |
| This repository's code | commit `dcf6dd1b63c62b36e79ceaf6b73ed1e329fbfcca` (the merge of #26); the macOS local install builds from `origin/main` until this pin moves, see [docs/install-local.md](docs/install-local.md) | `git switch --detach dcf6dd1b63c62b36e79ceaf6b73ed1e329fbfcca` |
| Dependency tree | the `Cargo.lock` of the pinned checkout, sha256 `e8bcde9e55c7a29df362f8935fbec3a726943fa09398c58cb182dbfa2e58c25a` | `sha256sum Cargo.lock`, and `--locked` on every cargo command; a `main` checkout has its own lock, because the macOS runtime-dir default adds `libc` on macOS |
| Rust | `1.99.0` | `rust-toolchain.toml`; rustup selects it inside the checkout |
| Pohunek CLI and daemon | `0.45.0` (crate version) | `pohunek-client` and `pohunek-protocol` are pinned to revision `99514e6bc1965d6c8dad794aa69acb47b1503799` on `main`, 161 commits after tag `v0.45.0`, because no tag carries the aarch64 `st_nlink` fix (`08b138219`). Exit rule: the pin returns to a tag on the first Pohunek release whose tag contains `08b138219`. `doctor`'s `pohunekd` line prints the daemon version and protocol |
| Rex CLI and server | `0.1.0-preview.25`, API revision `24` | `rex --version` should print `0.1.0-preview.25` (unverified: nobody has recorded that run; it is what would confirm the version) and a Linux host gets Rex from Superlogical; `install` records the revision the lab server reports without comparing it (`install.rs:131-136`); `doctor`'s `rex api` line is the verified check, and it fails unless the recorded revision is `24` (`doctor.rs:546`) |
| The host bridge binary | release tag `v0.1.0`: `pohunek-rex-0.1.0-x86_64-unknown-linux-gnu.tar.gz` and `pohunek-rex-0.1.0-aarch64-unknown-linux-gnu.tar.gz`, each beside a `.sha256`; the `pohunek-rex-0.1.0-aarch64-apple-darwin.tar.gz` archive carries only `pohunek-rex`, not the bridge; until that tag is published, build from the commit above | `.github/workflows/release.yml` builds and attests the archives; the commands below download, checksum and attest them |

There is no crates.io release of the bridge: it is `publish = false`, so `cargo
install` cannot take it from there. The release workflow builds it for both
Linux architectures, and `pohunek-rex` for Apple Silicon, packs each binary with
`lua/pohunek-rex/`, `examples/`, `LICENSE` and `NOTICE` into
`pohunek-rex-<version>-<target>.tar.gz`, and publishes the archives with a
`.sha256` beside each and a build provenance attestation. The Linux archives are
built on Ubuntu 22.04 and need glibc 2.35 or newer. The first tag,
`v0.1.0`, is pushed only after the owner's release GO (plan decision D4), so
until then the binary you run is the one you built from the pinned commit; a
dry run of the workflow builds and attests every archive without publishing.
That GO is procedural: the workflow cannot require an approval until an owner
adds reviewers to its `release` environment, so what is enforced today is the
tag/version match, the main-reachability check and the draft, digest and
provenance checks (`docs/release.md` records both sides).

Verify a download on the Linux host. The attestation has to come from this
repository's release workflow at the tag, not from a dry run on a branch, which
is why both `--signer-workflow` and `--source-ref` are required:

```sh
gh release download v0.1.0 --repo pohunekd/pohunek-rex
sha256sum -c pohunek-rex-0.1.0-x86_64-unknown-linux-gnu.tar.gz.sha256
gh attestation verify pohunek-rex-0.1.0-x86_64-unknown-linux-gnu.tar.gz \
  --repo pohunekd/pohunek-rex \
  --signer-workflow pohunekd/pohunek-rex/.github/workflows/release.yml \
  --source-ref refs/tags/v0.1.0
```

`shasum -a 256 -c` replaces `sha256sum -c` on a Mac.

`doctor`'s `unit` check compares the unit's binary byte for byte with the build
running `doctor`, and `fresh` compares the unit's binary with the process
systemd reports, so a stale copy cannot pass. The GHOSTSNP snapshot is generated
on your host by a private lab Rex server, not downloaded; the API revision
`install` records beside it is the value that has to match.

Rex itself is downloaded from Superlogical. Its version is the pin that matters
here, not a hash: the bridge and the Lua module are written against API revision
`24`, which is Rex `0.1.0-preview.25`.

The documentation commits after the pinned commit change no code, so the
commands here and the code they exercise are the same either way. The macOS
local install is the one exception: the pinned doctor predates the macOS
runtime-dir change and fails that check on a Mac, so
[docs/install-local.md](docs/install-local.md) builds that binary from `main`
until the pin moves.

## The first five minutes: Rex.app on a Mac, Pohunek on a Linux host

This is the supported shape today. You build and run the host bridge on the Linux
host; Rex.app on the Mac reaches it over ssh. The Lua extension is a second,
same-host shape described further down.

### What you need on the Linux host

- Linux with systemd and logind. Every accepted connection is admitted before
  its first byte: the gate reads the peer's logind session and cgroup, so a host
  without libsystemd, or a container without logind, admits nobody.
- `pohunekd` `0.45.0` running as the same user, with `XDG_RUNTIME_DIR` set, which
  is how Pohunek finds its socket. `pohunek session list --json` must answer with
  a JSON object that has an `ok` value and no `err`.
- The `rex` CLI `0.1.0-preview.25` on the host, from Superlogical. `install` starts a
  private lab Rex server to generate the snapshot and records the API revision it
  reports, without comparing it; only `doctor`'s `rex api` line compares the recorded
  revision with `24`, so a wrong Rex usually installs cleanly and fails later in
  `doctor`. Without `rex` there is nothing to generate.
- Rust `1.99.0`, `git` and a C linker (`cc`); `cargo build` needs the linker. With
  rustup, `rust-toolchain.toml` selects the toolchain inside the checkout.
- An ssh login from a known remote address: the IP the Mac's ssh connection comes
  from. The gate refuses loopback, the host's own addresses and anything not on
  the allowlist, and logind must say the login came from `sshd`. A console login,
  or a shell started from one, is refused by design.
- The `ssh://` line `install` prints is the one to paste on the Mac. Only the socket
  path in it is real: the line is `ssh://<user>@<host>:<port>/run/user/<uid>/pohunek-rex/bridge.sock`
  with literal `<user>@<host>:<port>` placeholders, so fill in the user (`id -un`),
  the host and the sshd port before using it, for example
  `ssh://you@host:22/run/user/1000/pohunek-rex/bridge.sock`.

### Step 1: build the bridge from the pinned commit

```sh
git clone https://github.com/pohunekd/pohunek-rex.git
cd pohunek-rex
git switch --detach dcf6dd1b63c62b36e79ceaf6b73ed1e329fbfcca
cargo build --locked --release -p pohunek-rex-host
```

`--locked` keeps the dependency tree at the `Cargo.lock` above. Success is
`target/release/pohunek-rex-host` existing and `--help` printing the five
subcommands `probe`, `serve`, `install`, `doctor` and `help`.

### Step 2: install it

Put the binary where the unit will name it, and run `install` from that exact
path, because the unit's `ExecStart` is the binary `install` was run from:

```sh
install -D -m 0755 target/release/pohunek-rex-host ~/.local/bin/pohunek-rex-host
~/.local/bin/pohunek-rex-host install \
    --allow-remote-host 203.0.113.7 \
    --allow-remote-host 2001:db8::1 \
    --live-scope-timeout 5
```

Replace the two addresses with the IP the Mac's ssh login comes from; repeat
`--allow-remote-host` for more than one. `--rex` defaults to `rex` on `PATH`; pass
`--rex /absolute/path` when the CLI is elsewhere.

`install` writes the config and the unit under `~/.config/pohunek-rex-host/`, the
snapshot, its API revision record and the logs under
`~/.local/state/pohunek-rex-host/`, and the socket stays
`$XDG_RUNTIME_DIR/pohunek-rex/bridge.sock`. It never enables or starts the unit,
and it never writes into the systemd directory. A second `install` onto an
existing config is refused.

Success looks like a block that starts with `Installed:` and names the config,
snapshot, revision, log dir, socket and unit, then prints the `ssh://` line for
the Mac. If it fails with `the lab Rex server exited` or `failed to run ... server
run`, the `rex` CLI is not `0.1.0-preview.25` or is not on `PATH` (`install.rs:174`,
`:207`).
A wrong Rex version usually does not fail here: `install` records whatever
`api_revision` the lab server reports (`install.rs:131-136`), and `doctor`'s `rex api`
line is the check that fails when it is not `24` (`doctor.rs:546`).

### Step 3: link the unit, then enable it (by hand the owner runs all three; in the prompt the agent links and the owner enables)

```sh
systemctl --user link ~/.config/pohunek-rex-host/pohunek-rex-host.service
systemctl --user daemon-reload
systemctl --user enable --now pohunek-rex-host.service
```

`install` writes the unit into its own config directory and never into the
systemd unit directory (`install.rs:5-6`). The prompt in
[docs/agent-install.md](docs/agent-install.md) has the agent run `link` and
`daemon-reload` itself and stop before `enable --now`; this README and the prompt
agree on that boundary: in the prompt the agent links and the owner enables,
and when you do all of this by hand the owner runs all three commands:

### Step 4: prove it

```sh
~/.local/bin/pohunek-rex-host doctor --config ~/.config/pohunek-rex-host/config.toml
```

Success is exit 0, every check line starting with `ok`, and the last line

```text
ok: the deployment is ready
```

The lines that matter here are `admission` (logind is available and names your
allowlist), `unit` (the unit names `~/.local/bin/pohunek-rex-host` and that file
is this build), `service` (the unit is active), `fresh` (the running PID is that
binary), `pohunekd` (the daemon version and protocol), and `rex api` (the recorded
revision is `24`).

Run `doctor` after the `link` and `daemon-reload` in Step 3 but before
`enable --now`, and it is still able to pass: `socket` says `not started yet`,
`service` says the unit is linked but not enabled, and `fresh` says the unit is
not running. Those turn into the active lines after `enable --now`. `service`
does fail until the unit is linked, because systemd does not know the name
before that.

### Step 5: add the host in Rex.app on the Mac

On the Mac, add the bridge through the CLI the app bundles, then check it:

```sh
REX="/Users/<you>/Library/Application Support/com.superlogical.rex/RexServer/Versions/Current/Rex Server.app/Contents/MacOS/rex"
"$REX" hosts add pohunek ssh://<user>@<host>:<port>/run/user/<uid>/pohunek-rex/bridge.sock
"$REX" hosts check
```

Use the `ssh://` line `install` printed for the second command, with the three
placeholders filled in (user from `id -un`, host and sshd port from the owner);
report the filled-in line back. The two `rex hosts` commands themselves have not
been run against a live Rex.app in this repository's history (`docs/spike-d.md:291-292`
still lists the `hosts add` check as an open phase-2 condition); what would verify
them is running `"$REX" hosts add pohunek <filled-in ssh:// line>` and `"$REX" hosts check`
on the Mac and recording the output. Success, once verified, is `hosts check`
listing `pohunek` as `reachable`, and opening it in Rex.app listing
the Pohunek roots as sessions. Picking one attaches it in a window, and typing
goes into the session's PTY.

### The files, and the second install

With no `--prefix`, the config and the unit land in
`$XDG_CONFIG_HOME/pohunek-rex-host/` and the snapshot, API revision record and
logs in `$XDG_STATE_HOME/pohunek-rex-host/`. `--prefix DIR` puts everything under
`DIR` instead. The socket is always
`$XDG_RUNTIME_DIR/pohunek-rex/bridge.sock`, in a directory the bridge holds to
mode `0700`.

Run `install` from `target/release` and the unit names that path instead; either
is a deployment, as long as the file at the path stays the build you mean to
run. `doctor`'s `unit` check fails when it does not. To build a new binary without
changing the paths, overwrite the installed file and restart; the unit still
names the same path.

## macOS local: what works and what does not yet

Rex.app itself runs on macOS. The bridge does not:

- Works today: Rex.app on a Mac reaching a Linux host through the bridge, the
  path above. `pohunek-rex-host` builds and runs on Linux; admission reads logind
  and the peer's cgroup, and the unit is a systemd user unit.
- Does not work yet: the bridge on macOS. It needs libsystemd and logind for
  admission, `/proc` for the `fresh` check, and a systemd user unit; none of those
  exist on macOS. `install` and `serve` are not expected to run there.
- macOS: Rex and Pohunek both local on one Mac, through the Lua extension below.
  The module, the macOS example and the paths are in the repository, and the
  `verify-macos` job builds, clippy-checks and tests `pohunek-rex` on
  `macos-latest` (not a required check: `main` has no branch protection, and
  the runner is arm64 only, so Intel Macs are untested). That job does not
  start a Rex server, load the module or
  attach to a session, so the acceptance itself is unverified (unverified: no
  Mac run is recorded; the owner-assisted run in the pull request is what would
  record it). Each item, and what would verify it:
  - `pohunek-rex doctor`, run from the Mac app's own Rex server with
    `POHUNEK_*` unset, reports every check `ok`, `xdg_runtime_dir` included and
    naming `/private/tmp/pohunek-<uid>` (unverified: the `pohunek_doctor` action
    inside that server runs it and prints the JSON).
  - the pickers list the local sessions (unverified: `rex do pohunek_sessions`
    against that server, or `mode_key` then `s`, prints the list).
  - an attach tab takes typing and detaches with `Ctrl-]` (unverified: attaching
    to one session from the picker and pressing `Ctrl-]` is what confirms it).

  `examples/init.macos.lua` carries the macOS paths and
  [docs/install-local.md](docs/install-local.md) has the full steps, including
  what to check and the two candidate fixes when `pohunek_on_path` fails
  (unverified too). The pickers and attach tabs are the Lua extension, not the
  bridge: Rex.app does not list Pohunek sessions as a host on the Mac.

The bridge path above stays the way for Rex.app to reach Pohunek on another
machine.

## Let an agent install it

[docs/agent-install.md](docs/agent-install.md) is one copy-pasteable prompt for a
coding agent (Claude Code, Pi, Codex, and so on). It makes the agent check the
preconditions, build the pinned commit, run `install`, link the unit, prove the
result with `doctor`, and report. It stops before enabling the unit, which stays
the owner's step. Linking the unit (`systemctl --user link` + `daemon-reload`) is
the agent's step in the prompt, so the prompt and this file agree on that
boundary: in the prompt the agent links and the owner enables; by hand the owner
runs all three.

## The Lua extension: a Rex server and Pohunek on one host

This is the original shape: the Lua module runs inside a Rex server that shares a
host with `pohunekd`. `pohunek-rex` calls the `pohunek` CLI with `--json`, so it
always matches the installed daemon and needs no Pohunek crate. Attach tabs run
`pohunek attach`, so a tab behaves like any other `pohunek attach`: it repaints
the session, takes typing and detaches with `Ctrl-]`.

### Requirements

- A Rex server and `pohunekd` on the same host, as the same user, so that Rex
  tabs can reach the Pohunek socket.
- The Rex server started at login as your personal server, **not from inside a
  Pohunek session**. Pohunek refuses `stop`, `rename`, `input` and `attach` to a
  caller that sits inside another session's process tree, and `pohunek-rex
  doctor` reports the variable that reveals it.
- `XDG_RUNTIME_DIR` set on Linux, which is how Pohunek finds its socket. On
  macOS it may be unset: `pohunekd` falls back to `/private/tmp/pohunek-<uid>`,
  and `pohunek-rex doctor` accepts that, as long as the binary comes from `main`
  (the pinned doctor predates the change; see the Install steps below). A value
  that is set but empty fails on both platforms, because `pohunekd` rejects it.
- `pohunek` on the PATH of the Rex server, because attach tabs run it by bare
  name. `pohunek-rex doctor` checks that this is the same file as the `pohunek`
  you configure below. On macOS Homebrew installs it at
  `/opt/homebrew/bin/pohunek` on Apple silicon.

### Install

Install the binary and the module from the same pinned checkout, because the
module file has to be copied from it:

```sh
git clone https://github.com/pohunekd/pohunek-rex.git
cd pohunek-rex
git switch --detach dcf6dd1b63c62b36e79ceaf6b73ed1e329fbfcca
cargo install --locked --path crates/pohunek-rex
cp -r lua/pohunek-rex ~/.config/rex/
```

Then paste `examples/init.lua` into `~/.config/rex/init.lua`, fill in the
absolute paths of your machine, and reload the configuration:

```sh
rex config reload
```

On macOS, build the binary from `main` instead of the pin, because the pinned
`pohunek-rex doctor` predates the macOS runtime-dir change and reports
`xdg_runtime_dir` `ok:false` there. Switch with `git fetch origin` and
`git switch --detach origin/main` (a plain `main` follows this clone's local
branch, which predates that change in an older clone), then run the same
`cargo install --locked --path crates/pohunek-rex` and `cp -r
lua/pohunek-rex ~/.config/rex/` as above. That checkout also carries
`examples/init.macos.lua`, which points at the Homebrew `pohunek`
(`/opt/homebrew/bin/pohunek` on Apple silicon), the `rex` CLI inside the Mac app,
and a home directory under `/Users/<you>`; the example and those paths are
unverified on a Mac (unverified: the owner-assisted run; `ls` of the app's
`Versions/Current` directory confirms the `rex` path).
[docs/install-local.md](docs/install-local.md) has the full local steps.

### Actions and keys

| Action | Title | What it does |
| --- | --- | --- |
| `pohunek_sessions` | Pohunek: Sessions | Lists every Pohunek session, blocked first, then working, then idle, newest first inside each group. Picking one attaches it in a Rex tab; picking the same one again focuses that tab instead of opening a second. |
| `pohunek_tree` | Pohunek: Session Tree | Lists the sessions as the `spawned_by` tree, each child indented under its parent and marked with `›`, and naming how many sessions hang under it. Picking one attaches it in its root's tab. |
| `pohunek_open_tree` | Pohunek: Open Tree | The same tree, but picking a session opens its root's tab and one window for every live session under that root, labelled `"<parent> › <child> [<short id>]"`. |
| `pohunek_prompt` | Pohunek: Send Prompt | Asks for a prompt and sends it to the picked session, which is how an agent that waits for an answer gets one. The text reaches the CLI on stdin, never in argv. |
| `pohunek_diff` | Pohunek: Diff | Splits this pane and shows the picked session's worktree diff through the configured `pager`. The pane stays open after the pager exits, so the output is still there. |
| `pohunek_stop` | Pohunek: Stop Session | Asks `Stop <name>?` and then stops the session in the background, because a stop may take many minutes. The outcome is one JSON line in `<log_dir>/stop.jsonl`. |
| `pohunek_rename` | Pohunek: Rename Session | Asks for a new name, starting from the current one, and renames the session. |
| `pohunek_next_blocked` | Pohunek: Next Blocked | Opens the newest session whose activity is `blocked`, which is the one waiting for you. With none blocked it does nothing. |
| `pohunek_new` | Pohunek: New Session | Asks for a runtime, a project, a branch and a name, then opens a tab that starts the session and attaches to it. |
| `pohunek_doctor` | Pohunek: Doctor | Shows the checks of `pohunek-rex doctor`. |

`mode_key` enters a one shot `pohunek` mode:

| Key | Action |
| --- | --- |
| `s` | `pohunek_sessions` |
| `t` | `pohunek_tree` |
| `o` | `pohunek_open_tree` |
| `n` | `pohunek_new` |
| `p` | `pohunek_prompt` |
| `d` | `pohunek_diff` |
| `x` | `pohunek_stop` |
| `r` | `pohunek_rename` |
| `b` | `pohunek_next_blocked` |
| `h` | `pohunek_doctor` (the plan gives `d` to the diff, so the checks live on `h`) |

Every action is also in the command palette, and the session actions take an
optional `session_id`, so they can run without a person:

```sh
rex do ~/.config/rex/init.lua --action pohunek_prompt session_id=s-01M8NYQM0MYPR3BXMZ4FRBBZH8 text='carry on'
```

`pohunek_stop` appends one line per stop to `<log_dir>/stop.jsonl`, such as
`{"ts": 1796123456, "id": "s-01M8...", "ok": true}` or the same line with `err`
in place of `ok`. `ts` is seconds since the Unix epoch, and the directory is
created when it is missing.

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
`pohunek_tree` and `pohunek_open_tree` actions are how the subsession tree shows
up, and only a session whose `state` is `running` gets a window of its own.

Each Rex action has 30 seconds, so every call passes the configured
`exec_timeout_s` to `rex.exec`, and `setup` refuses a value of 30 or more.

### Resume after a restart

Attach tabs run `pohunek attach <id>` with no shell in front of it, and `setup`
installs the rule that lets Rex run that command again:

```lua
rex.set("resume.trust.pohunek_attach", {
  command = { "pohunek", "attach", rex.match.id },
})
```

Rex 0.1.0-preview.25 accepts that rule but not the two fields the fuller form
needs: `prefix` on `rex.match.id`, and `detect`, the field that makes a program
without a resume protocol of its own be recorded. Measured on that build: after
`rex server stop` and a start, the windows came back with a plain shell in them,
`program_resume_records` of the attach blocks was empty, `pohunek session list`
kept the same pids, and nothing was created a second time. On a Rex that has
`detect`, the rule becomes

```lua
rex.set("resume.trust.pohunek_attach", {
  command = { "pohunek", "attach", rex.match.id{ prefix = "s-" } },
  detect = true,
})
```

which also covers a tab that started as `pohunek-rex new …` and became
`pohunek attach`.

### Troubleshooting

```sh
pohunek-rex --pohunek-bin "$(command -v pohunek)" doctor
```

It prints one JSON object with five checks: that `--pohunek-bin` is executable,
that it is the same file PATH finds for `pohunek`, that the runtime dir
resolves (`XDG_RUNTIME_DIR`, or the `/private/tmp/pohunek-<uid>` default on
macOS, while an empty value fails on both), that `POHUNEK_SESSION_ID` is absent,
and that `pohunek session list` answers.

The other commands are `sessions`, `tree`, `runtimes` and `projects`, which print
the picker payloads, `open <session-id>`, which reads `{"rex_sessions": ...}`
on stdin and prints the ops the Lua module applies for one session,
`open-tree <session-id>` and `next-blocked`, which print the ops for a whole
subtree and for the newest blocked session, and the one-shot commands
`send-prompt`, `diff`, `stop` and `rename`, which act on one session. These
print one JSON object on stdout and exit 0; a failure prints one line on stderr
and exits 1.

If a tab shows `pohunek: command not found`, the Rex server cannot see `pohunek`
on its PATH. [docs/install-local.md](docs/install-local.md#if-pohunek_on_path-is-not-ok-unverified)
has what to check inside the server and the two candidate fixes, both
unverified on a Mac. If a tab closes at once, `pohunek attach` exited: run it by
hand with the session id the tab was labelled with. If a tab that was starting a
session failed, it prints the error and waits for `Enter` before it closes.

## The host bridge

`pohunek-rex-host` serves Pohunek sessions over the Rex **host protocol** on a
Unix socket, so Rex.app on another machine reaches them through an ordinary Rex
ssh host entry, without the Lua module. Build it from the checkout, or unpack it
from a release archive once `v0.1.0` is published (see the pins table above):

```sh
cargo build --locked --release -p pohunek-rex-host
target/release/pohunek-rex-host --help
```

Every accepted connection is admitted before its first byte: only a peer whose
logind session is an `sshd` login from an allowlisted remote address is served.
Every local peer is refused, agent sessions included. One limit remains: the
gate admits any process in an admitted login's scope, not only its session
leader, so a program a user leaves running from that login (a tmux server, a
command started from that shell) stays admitted for as long as the login is
`active`. The gate refuses the scope once the login is torn down.

### Config

`serve` reads one TOML file and refuses to start when a required key is missing
or invalid: there is no default for a security-relevant value.

| Key | Meaning |
| --- | --- |
| `socket` | Absolute path of the Unix socket the bridge listens on. |
| `log_dir` | Absolute directory for the JSON lines log (`bridge.jsonl`). |
| `snapshot_file` | Absolute path of the GHOSTSNP snapshot the data channel replays. |
| `allow_remote_host` | Non-empty list of remote IP literals an admitted ssh login may come from. |
| `live_scope_timeout_secs` | Seconds the live-session-scope check may wait for one connection (at least 1). |
| `pohunek_socket` | Pohunek daemon socket, or `auto` (the default) for `$XDG_RUNTIME_DIR/pohunek/daemon.sock`. |
| `fake` | `true` answers with the fixed spike session instead of Pohunek. A development aid; a deployment leaves it `false`. |
| `log_level` | `debug`, `info`, `warn` or `error`; defaults to `info`. `info` records one line per request. `debug` also records the kind of every `block.event`, with the names of its payload fields and never their values, and every HTTP request, which is what a diagnosis of Rex.app's own behaviour needs. |

### Enable it (by hand: the owner; in the prompt: the agent links, the owner enables)

The unit is written next to the config. The agent that follows
[docs/agent-install.md](docs/agent-install.md) runs the first two commands and
stops; `enable --now` is always the owner's. By hand, the owner runs all three:

```sh
systemctl --user link ~/.config/pohunek-rex-host/pohunek-rex-host.service
systemctl --user daemon-reload
systemctl --user enable --now pohunek-rex-host.service
```

### Check it

```sh
~/.local/bin/pohunek-rex-host doctor --config ~/.config/pohunek-rex-host/config.toml
```

`doctor` reports each check as an `ok` or `fail` line with a reason: the config,
the backend it selects (`fake = true` fails), the socket and its private
directory, the snapshot, a reach of the Pohunek daemon, the API revision
`install` recorded from the lab server against the one the bridge serves, and
the admission preconditions (`libsystemd.so.0` loadable, the allowlist non-empty
and canonical). It exits non-zero when any check fails.

Three of the checks are about the running service, because an installed
deployment and a running one are not the same thing:

- `unit` reads the unit file `install` wrote next to the config
  (`pohunek-rex-host.service` in the config's directory). Its `ExecStart` has to
  run `serve --config <the config being checked>`, the binary it names has to
  exist, and that binary has to be the build running `doctor`, compared byte for
  byte: build, skip the `install -m` line, restart, and the previous build keeps
  serving while every path-based check stays green. A missing unit file, another
  config, another build, or an `ExecStart` with no `--config` all fail.
- `service` asks systemd about the unit *name*. Until the unit is linked with
  `systemctl --user link` and `daemon-reload`, systemd knows no unit under that
  name and the check fails with those two commands; a unit that is linked but
  not enabled is `ok` with the `enable --now` hint, because a unit that is
  linked and left disabled cannot be told apart from one meant to stay manual.
  When systemd resolves a different file than the one next to this config - a
  lab prefix against the host service - it fails and names both paths. When the
  unit changed on disk without a `daemon-reload` it fails. Then it reads
  `UnitFileState`, `ActiveState` and `SubState`: `active` is `ok`; `activating`
  with `auto-restart` is a crash loop, which is the only `activating` this unit
  (`Type=simple`, `Restart=on-failure`) shows, so it fails with the restart
  count and the `journalctl` command; a unit that is enabled but not running,
  `masked`, or unparsable fails. Drop-ins are named, because this check does not
  read them.
- `fresh` takes the `MainPID` systemd reports and compares `/proc/<pid>/exe`
  with the binary the unit names. A path with a ` (deleted)` suffix means the
  file was replaced under the running process, so the service is a previous
  build and has to be restarted; another binary, or a unit systemd calls running
  with no main PID yet, is a failure too, and a unit that is not running has
  nothing stale to report. Comparing the process rather than the socket's mtime
  is what keeps `fresh` right after a `restart`, which returns at the fork, and
  after a `cp -p` of a new binary.

`install` never runs `doctor`: it writes the files and prints the commands that
link and enable the unit. So `doctor` runs after the install and after an
upgrade, and it reports the state it finds - including the state before the unit
has been linked and enabled.

### Upgrade it

The unit runs the binary at a fixed path and reads a config that `install`
already wrote, so an upgrade is the binary and a restart. Nothing else changes:
not the config, not the snapshot, not the recorded API revision, not the unit.

```sh
cd <the checkout>
git fetch origin
git switch --detach <new pin>
cargo build --locked --release -p pohunek-rex-host
install -D -m 0755 target/release/pohunek-rex-host ~/.local/bin/pohunek-rex-host
systemctl --user restart pohunek-rex-host.service
~/.local/bin/pohunek-rex-host doctor --config ~/.config/pohunek-rex-host/config.toml
```

`doctor` has to be all `ok`; `fresh` is the check that says whether the restart
happened, and `unit` says whether the binary you are checking is the one the
service runs, so run `doctor` from the binary you just installed (`unit`
compares bytes, so any copy of the same build will do). Close and reopen the
Pohunek window in Rex.app afterwards: the app opens its own data stream per
window, and the old stream belonged to the old binary. The bridge never writes
into the systemd unit directory, so the unit stays where `install` wrote it;
linking and enabling it is the step above, where by hand the owner runs all
three commands and in the prompt the agent links and the owner enables.

To move to a newer commit later, replace the `git switch` line with the new pin
and update the table at the top of this file: the rest of the upgrade is the
same.

### Rex.app host entry

On the Mac, add the bridge as a Rex host through the CLI the app bundles:

```sh
"/Users/<you>/Library/Application Support/com.superlogical.rex/RexServer/Versions/Current/Rex Server.app/Contents/MacOS/rex" \
    hosts add pohunek ssh://<user>@<host>:<port>/run/user/<uid>/pohunek-rex/bridge.sock
```

The path after the port is the socket on the Linux host, with the uid the host
reports (`id -u`); the `<user>@<host>:<port>` part is a placeholder to fill in.
`rex hosts check` has not been run against a live Rex.app in this repository's
history, so its `reachable` output is unverified; what would verify it is running
the bundled CLI's `hosts add` with a filled-in line and then `hosts check` on the
Mac. Once verified, `hosts check` must
show `pohunek` as `reachable`; opening it in Rex.app lists the Pohunek roots as
sessions.

### What Rex.app can do through this host

A Pohunek session is one Rex window with one terminal block, so the host answers
reads and the terminal's own methods, and refuses everything that would create,
close or reconfigure a Pohunek session. A refused call comes back with a message
that says what to do instead, because Rex.app shows it.

| Method | Answer |
| --- | --- |
| `session.list`, `session.view`, `session.bootstrap`, `session.attach`, `session.list_blocks`, `session.describe_block`, `session.own_block`, `target.resolve` | Served from the Pohunek tree. |
| `block.method` `format`, `size`, `title`, `pwd`, `process`, `program_status`, `set_theme` | Served; `process`, `program_status`, `pwd` and `title` report nothing, because the bridge does not map Pohunek's activity or process data yet. |
| `block.method` `write` | Served: bytes go to the session's data stream, or to `session.input` when no stream is open. |
| `block.method` `resize` | Served: resizes the Pohunek session and announces the new size on every open data stream of the block. |
| `block.method` `ports` | `{"status": "unsupported", "ports": [], "processes": []}`: the bridge cannot read the listening sockets of a Pohunek session, and the schema has a value for that. |
| `block.event` `focus` | A no-op. |
| `block.event` `key`, `paste` | Served: the event is encoded into the bytes a terminal writes and goes into the session through this client's own data stream, which typing needs (a `session.input` write would append a carriage return and submit the line). Cursor and function keys follow the program's own modes (application cursor keys), a paste is bracketed when the program asked for it and always has its control characters removed, and a released key writes nothing. A key whose text is more than one character has its control characters removed the same way, and is not bracketed. |
| `block.event` `mouse`, `wheel` | Served only while the program asks for mouse reporting (`ESC [ ? 1000 h` and friends); otherwise the click is the client's own selection and nothing is written. SGR, urxvt and the three-byte encoding are followed; only a vertical wheel is encoded. |
| `client.key` | Served: it is the path a Rex client types on, because a key binding may take the key first. The bridge has no scripts and no configuration file, so no binding exists and every key goes straight to the block, encoded exactly as a `key` event of `block.event` would be, and answered with `handled: false`. A key that is still part of a composition (a dead key or an input method preedit) writes nothing, and only the last key of a sequence reaches the block. |
| `session.focus_window`, `session.focus_block` | Answered locally: the bridge keeps no focus of its own, so it remembers the window for that client's `session.view` and returns the session's revision. |
| `server.status`, `server.whoami`, `server.version`, `hosts.list`, `block_creator.list`, `client.keymap` | Served from the bridge's own state: the bootstrap status object, the admitted peer, this build, an empty host list with its hash, one terminal creator, an empty keymap. |
| `session.new_split`, `session.new_window`, `session.new_block`, `session.create`, `session.destroy`, `session.close_*`, `session.move_*`, `session.set_*`, `hosts.put`, `server.config_reload`, `server.stop`, `com.superlogical.fs.*` | Refused. A split or a new tab would create a block on the host, and each Pohunek session is already one block: create the session on Linux with `pohunek session new` and it appears as its own window. |

## Resize, and what two clients do to one PTY

The Rex terminal stream carries the host's `resize` message right after the
snapshot and another each time the size changes. That second message is what
moves a Rex.app grid: a client that never receives one keeps drawing the size it
opened the stream with, so the terminal stays narrow while the PTY itself is
resized.

The size a stream opens with is read from the daemon when the stream opens, on
that stream's own task, not from the catalogue: attaching to a Pohunek session
resizes its PTY to the geometry the attach carries, so a size remembered from the
last refresh would move the terminal back every time a client opened a stream
after a resize. Rex.app does resize while its stream opens, and the owner's log
has two of those 26 and 57 ms before the same block's `data.welcome`. When the
daemon cannot be asked, the attach carries no geometry at all and the worker
keeps the size it has; the catalogue's size is then only what the new stream
draws with, and the next `resize` corrects it. The bridge therefore announces every applied resize on every data
stream of the block, placed between complete escape sequences and between
complete UTF-8 characters, so it cannot land inside a program's own sequence or
split a character.

A message that is due while a sequence is open waits for the next bytes that end
it, which is usually the same chunk. The wait is bounded by quiet time, not by
the time the message has been due: if the stream has been quiet for a second
while a sequence is open, the bridge cancels that sequence with CAN, the byte
that ends one without a final byte, and sends the size, so the grid does not stay
stale while the program is silent. A program that is still writing is never cut,
which matters because a long OSC 52, OSC 1337 or sixel payload can take longer
than that to reach a slow client; the bound is only reached once the bytes stop
coming. The rest of a cancelled sequence is drawn by the terminal as text, which
is the price of ending it; that only happens to a program that stopped writing in
the middle of one. Cancelling a sequence changes nothing about the terminal's own
state: the application cursor keys, the keypad mode, bracketed paste and the
other modes the program set stay exactly as they were, because the bridge only
ever writes the cancel byte and the size, never a mode change. A stream that
opens while a resize is in flight corrects itself right away: the bridge
remembers the last size it applied to each block, with a stamp, so a stream that
announced a size from before the resize learns about the newer one and draws it.
That memory is kept for the blocks the bridge touched rather than for the streams
showing them, because a stream that is still opening is not yet counted as one.

A Pohunek PTY has one size, shared by every client attached to it, exactly as it
is for two `pohunek attach` clients: the last `resize` wins and
`pohunek session list` shows that size. With two Rex.app windows on the same
block, or with a local `pohunek attach` open as well, the last client that asks
wins, and the bridge tells its own streams so both Rex grids follow. A resize
made by a client outside the bridge (`pohunek session resize`, or another
`pohunek attach`) is not pushed to Rex.app, because the daemon's attach stream
carries no size changes; Rex.app follows it the next time it asks for its own
size, which it does when its window changes.

### Typing in a Rex.app terminal

Rex.app sends a key on the path that gives key bindings the first chance at it:
`client.key`, with the fields the `key` object of the protocol names (the
physical key, the modifiers, the text it typed and the code point it types
without shift). A real Rex server runs that key past its configuration file and
the client's scripts first; this bridge has neither, so nothing can take it and
the key goes straight to the block, which is what the protocol says happens when
no function takes it. A key can also arrive as a `block.event` of type `key`,
which goes straight to the block; both paths use the same parser and encoder, so
a key types the same bytes whichever one it takes.

The bridge encodes it the way a terminal would, into the session through the
client's own data stream, so a key types exactly where a byte written by a script
would land. A key event never takes the `session.input` fallback: the daemon
appends a carriage return to what it writes, so a typed `r` would submit the
line. A client without a data stream is told to open one instead.

The encoding is complete for what a keyboard sends: printable text and UTF-8,
`Ctrl-`<key> including `Ctrl-C`, `Ctrl-D` and `Ctrl-Z`, `Alt` as a leading
escape, `Enter`, `Tab`, `Backspace`, `Escape`, and every cursor, edit, page and
function key, with every modifier combination. Two of them follow what the
program asked for, because a terminal tracks it: the cursor keys switch to the
`ESC O` form under application cursor keys (`ESC [ ? 1 h`) unless a modifier is
held, and a paste is wrapped in the bracketed-paste markers while the program
has them on (`ESC [ ? 2004 h`). A mouse or wheel event is written only while the
program asks for mouse reporting; otherwise the click is the client's own
selection. These expectations are not invented: they are the bytes a real Rex
terminal block in a lab wrote into a PTY for the same events, and the tests pin
them.

A paste is text somebody else chose, so it is filtered the way a terminal filters
it: no ESC and no control character other than tab, newline and carriage return,
which means a pasted `ESC [ 201 ~` cannot end the paste early and turn the rest
of itself into typed commands. A key event whose text is more than one character
is text somebody else chose too (a composition result, a drop or an input method
commit), so the same filter applies to it, whichever of `block.event` `key` and
`client.key` carried it: every character is typed and its control characters go.
It is not wrapped in the bracketed-paste markers, even while the program asks for
bracketed pastes: a terminal types a commit as text and does not bracket it, and
a program would otherwise treat every committed word as a paste. The filter
covers the multi-character text an unmodified key carries; a single-character
text, and a multi-character text with ctrl or alt, are keystrokes and keep their
own encoding. Each stream follows the program's modes in its own
tracker, because two streams of one block interleave their bytes, and a key is
encoded with the tracker of the stream its bytes travel on: another client's
stream opening or ending on the same block changes nothing about it. The
snapshot a stream opens with is history and is not replayed into the tracker.

What the bridge does not encode: a released key and a key that is still part of a
composition (a terminal writes nothing for either), and a horizontal wheel. A
keystroke that a key binding would turn into an action has no meaning here,
because there are no bindings: it is typed into the block like every other key.
Neither a key nor the text it typed is ever logged: a typed password is a key
event like any other, and the debug log keeps only the names of the fields it
arrived with. The same ownership rules as `pohunek attach` apply, because the
bytes travel the same path a client typed in: the admitted peer is the same
account, and a connection that is not attached to the session cannot type at all.

## What a request waits for

Every Rex request that names a session, a window or a block needs the daemon's
session list, and that list is not cheap to read: the daemon serialises every
session it knows, which on a working host is hundreds of them and hundreds of
kilobytes, and one read measured tens of milliseconds on a host with 316
sessions. The control connection answers one request at a time, so a keystroke
used to wait behind the list read of the mouse move before it, and Rex.app's own
mouse moves and status polls filled that queue.

The bridge keeps the list instead. One read becomes a snapshot: the sessions a
client sees, their windows, the block of each window, and the size of each
terminal. A background task keeps it fresh, woken by the Pohunek session events
the bridge already subscribes to and never reading more than once per half
second, and at least once every two seconds. A wake that arrives sooner than that
is not dropped: the task waits out the rest of the half second and reads then, so
a session event is followed by a read within one interval. A request reads the
snapshot, never runs a read of its own and never asks for one: what a client
polls for is not news, and treating those polls as a reason to read made the
bridge read the whole list twice a second while Rex.app was open. A request does
ask when it missed - a block the snapshot does not know, which a read would
find - and the first read happens before the socket opens, so even the first
request finds one. What that costs a client that only polls is staleness: a
change a Pohunek event announces is seen within one interval of the event, and a
change no event announces is seen within two seconds.

The clients are told from the snapshot that includes the event, never from one
taken before it, and only when that snapshot differs from the one before. A
refresh that found the same tree makes nobody redraw, and a client that reloads
on a session event sees the session the event was about. The event names the
sessions that actually changed - new, gone or different - and not the rest of
the tree: a session event carries one session id, so naming all of them made
every window in Rex.app reload for a change it did not show.

A snapshot is a moment old, and the bridge never lets that widen what a client may
do. A write, a resize, an attach and the bytes of a keystroke all go to the
daemon, which is the authority on whether the session still exists, so a session
that has just been removed cannot be written into even while the snapshot still
lists it. A block the snapshot does not know is refused and the refresher is asked
for a new read, so a block that was created a moment ago is refused for one refresh
and then served; a block the snapshot knows under another session is refused for
good. The admission gate reads the live pids straight from the daemon for the same
reason: a snapshot a moment behind must not decide who may connect.

The snapshot is bounded as well: at most 4096 sessions and 4096 blocks. A daemon
that reports more is not stored at all, the previous snapshot stays, and every
lookup of something the snapshot does not hold is refused rather than answered
from half a list. A bridge that cannot store its very first read refuses to
start and says how many sessions the daemon reports, because serving such a host
would mean reading the whole list in the request lane for every request, which is
the thing this bridge does not do. A read that fails after that keeps the last
snapshot and logs one warning per transition, not one per attempt; an old snapshot
can only show an old name or size, because every write, resize and attach still
goes to the daemon.

What the catalogue takes off the request lane, measured before the change on
the host above and expected after it, not measured after it: a keystroke was
53 ms and is now the write into its own data stream, a status poll was 117 ms
(two list reads) and is now the answer the source already holds, and a
`session.view` was 60 ms and is now a copy of the snapshot. The bridge side of
those numbers is the same in both cases: no daemon call is left in either path,
which is what the tests pin.

## Rex host spike

`crates/pohunek-rex-host` is the spike that serves Pohunek sessions through the
Rex host protocol, so a Rex server can list and attach them without the Lua
module. The deployment above is built on it; what it proved, how to run its
gates and what is still open is in [docs/spike-d.md](docs/spike-d.md).

## Development

```sh
cargo fmt --check
cargo build --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

CI runs the workspace build and clippy on `ubuntu-latest`, and the
`pohunek-rex` build, clippy and tests on `macos-latest`.

## Licence and NOTICE

MIT, see `LICENSE`. `NOTICE` lists every file copied from another project, with
its source and copyright. No file is copied yet.
