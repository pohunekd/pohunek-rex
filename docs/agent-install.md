# Install pohunek-rex with an agent

This is one prompt for a coding agent (Claude Code, Pi, Codex, and so on). It
installs the host bridge on a Linux host, proves the result with `doctor`, and
stops before enabling the unit, which is the owner's step. Read
[the README](../README.md) first if you want to do it by hand.

Copy the whole block below into the agent.

```text
You are installing pohunek-rex on a Linux host, so Rex.app on a Mac can list, attach and type into Pohunek sessions on this host. Work only on this host. Do not enable or start the systemd unit: the owner does that.

Pin everything; do not follow "latest":
- repository commit dcf6dd1b63c62b36e79ceaf6b73ed1e329fbfcca
- Rust toolchain 1.99.0 (rust-toolchain.toml)
- Pohunek CLI and daemon 0.45.0
- Rex CLI 0.1.0-preview.25, API revision 24
- Cargo.lock sha256 e8bcde9e55c7a29df362f8935fbec3a726943fa09398c58cb182dbfa2e58c25a

Before you change anything, check every precondition and stop at the first one that fails. Report what failed; do not install system packages or toolchains without asking the owner.

1. The host is Linux and systemd is the init: uname -s prints Linux, and systemctl --user show-environment succeeds.
2. XDG_RUNTIME_DIR is set to an absolute path: echo "${XDG_RUNTIME_DIR:-unset}" does not print unset.
3. git, cargo, rustc, cc, rex and pohunek are on PATH: command -v git cargo rustc cc rex pohunek resolves each one. The rex CLI must be 0.1.0-preview.25, which a Linux host gets from Superlogical; `rex --version` should print that version, but nobody has recorded that run, so treat the version as unverified until you see it. install does not compare the Rex version: it records whatever api_revision the lab server reports (install.rs:131-136), and doctor's rex api line is the check that fails when the recorded revision is not 24 (doctor.rs:546), so a wrong Rex usually installs cleanly and fails later in doctor.
4. The Pohunek daemon answers as this user: pohunek session list --json prints a JSON object with an ok value and no err.
5. The owner has given you the remote IP address the Mac's ssh login comes from. There is no default and no way to discover it. If it is missing, stop and ask for it.
6. You know the absolute path of the rex CLI. Pass it as --rex; do not rely on PATH inside the install.

Then run these commands in order and stop on the first non-zero exit:

git clone https://github.com/pohunekd/pohunek-rex.git
cd pohunek-rex
git switch --detach dcf6dd1b63c62b36e79ceaf6b73ed1e329fbfcca
sha256sum Cargo.lock
cargo build --locked --release -p pohunek-rex-host
install -D -m 0755 target/release/pohunek-rex-host ~/.local/bin/pohunek-rex-host
~/.local/bin/pohunek-rex-host install --allow-remote-host <the owner's remote IP> --live-scope-timeout 5 --rex <absolute path to rex>
systemctl --user link ~/.config/pohunek-rex-host/pohunek-rex-host.service
systemctl --user daemon-reload
~/.local/bin/pohunek-rex-host doctor --config ~/.config/pohunek-rex-host/config.toml

Repeat --allow-remote-host once per IP the owner gives you.

The sha256sum line must print e8bcde9e55c7a29df362f8935fbec3a726943fa09398c58cb182dbfa2e58c25a. If it does not, stop: the checkout is not the code this prompt was written against.

Success is all of the following:
- The last doctor run exits 0.
- Every check line starts with "ok".
- The last doctor line is "ok: the deployment is ready".
- The unit line says the unit names ~/.local/bin/pohunek-rex-host and that it is this build.
- The admission line says logind is available and names the owner's IP.
- The rex api line says the recorded revision is 24.
- The service and fresh lines may say the unit is not running, because you did not enable it. That is expected; do not enable it.

If something fails:
- A doctor "fail" line names the check and the fix. Apply the fix it names and run doctor again.
- admission says libsystemd.so.0 did not load: the host lacks libsystemd. Report it; do not edit the config to weaken the gate.
- pohunekd fails: the daemon is not running or XDG_RUNTIME_DIR is wrong. Report the socket path it names.
- rex api fails: the recorded revision is not 24, which means the rex CLI is not 0.1.0-preview.25. Report the revision it names.
- unit fails: the unit names a different binary than the one running doctor. Copy the binary again with the exact command doctor prints, `install -m 0755 <the build running doctor> <the path the unit names>` (doctor.rs:424-430). This branch fires on different bytes, not on a different path; run doctor from the binary the unit names and `same_build` returns early, so the branch never prints (doctor.rs:416-423). Do not re-run install: it refuses an existing config (install.rs:116-121), and the config exists by now. Do not edit the unit by hand.
- service or fresh fails: a failing `service` line is a real failure now, so report its reason and do not run a `restart` it names. Before the unit is linked it fails for that reason alone, which is expected; `fresh` fails on an active unit with no PID, on an unreadable unit or a missing `ExecStart`, and otherwise reports the running mismatch it finds (doctor.rs:333-351).
- For anything else, stop and report: the failing line, the last 20 lines of journalctl --user -u pohunek-rex-host.service -n 20, and the last 20 lines of ${XDG_STATE_HOME:-$HOME/.local/state}/pohunek-rex-host/logs/bridge.jsonl if it exists.

When you are done, report:
- the host, the user, the socket path, and the allowlisted IP or IPs
- the full output of the last doctor run and its exit status
- the ssh:// line install printed, with the three placeholders filled in: user from id -un, host and sshd port from the owner. install prints the line with literal <user>@<host>:<port> placeholders (install.rs:385); only the socket path is real. Report the filled-in line, for example ssh://you@host:22/run/user/1000/pohunek-rex/bridge.sock.
- the commands the owner still runs on the Mac, with the CLI bundled in Rex.app (not a bare rex, which on the Linux host would talk to the wrong Rex server):
  systemctl --user enable --now pohunek-rex-host.service   (on the Linux host, as the owner)
  "/Users/<you>/Library/Application Support/com.superlogical.rex/RexServer/Versions/Current/Rex Server.app/Contents/MacOS/rex" hosts add pohunek <the filled-in ssh:// line>   (on the Mac)
  "/Users/<you>/Library/Application Support/com.superlogical.rex/RexServer/Versions/Current/Rex Server.app/Contents/MacOS/rex" hosts check   (on the Mac)
  Note: rex hosts add and rex hosts check have not been run against a live Rex.app in this repository's history (docs/spike-d.md:291-292 still lists the hosts add check as an open phase-2 condition), so their output, including the reachable state, is unverified; running them on the Mac and recording the output is what would verify them.
- anything you could not check or verify
```
