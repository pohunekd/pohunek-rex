# Spike D: Pohunek as a Rex host

Timeboxed spike (three gates, three days). Task t-7cdaaf8a89cd, issue
[pohunekd/pohunek-rex#9](https://github.com/pohunekd/pohunek-rex/issues/9).

**Result: go.** All three gates passed on this host, against a real lab Rex
server and a real `pohunekd` 0.45.0. Rex.app on a Mac was not available, so
G1 and G2 were checked with the `rex` CLI on this host, which the plan's
fallback allows.

| Gate | Question | Result |
| --- | --- | --- |
| G1 | Does a real Rex client accept a stream we serve? | Pass |
| G2 | Do real Pohunek sessions work behind the bridge? | Pass |
| G3 | Does a live Pohunek tree change reach a connected Rex client? | Pass |

Environment:

| Item | Value |
| --- | --- |
| Rex | `0.1.0-preview.25` |
| Rex API revision | control `24`, server `24`, minimum `0` |
| Lab Rex server | `rex server run --listen unix:///mnt/m2_4t/t/pohunek-rex-d-only/run/rex-lab.sock --state-dir …/state/lab`, private runtime, state and config directories under `/mnt/m2_4t/t/pohunek-rex-d-only`, `POHUNEK_*` unset |
| Pohunek | CLI and daemon `0.45.0`, protocol `5..=5`, bridge linked to `pohunek-client`/`pohunek-protocol` tag `v0.45.0` |
| Bridge | `crates/pohunek-rex-host`, `publish = false` |

Everything captured from the lab server (control frames, the data handshake,
`GET /api/help`, `GET /llms.txt` and the GHOSTSNP snapshot) stayed in
`/mnt/m2_4t/t/pohunek-rex-d-only/` and is not committed. The bridge's
discovery documents in `crates/pohunek-rex-host/src/help.rs` are written by
hand for the methods it answers.

## What the probe found

`pohunek-rex-host probe --rex-socket <lab socket> --out <dir>` is a minimal
Rex client. Against the lab server it sent `hello`, called `session.create`
(one shell window), `session.attach`, `data.connect`, opened the data channel,
sent HELLO and saved WELCOME and the first frame.

Control channel:

- `GET /api/control`, WebSocket subprotocol `rex.control.v1`.
- The client sends one `hello` (`{"type":"hello"}` is enough), and the server
  answers a `welcome`:
  `{"type":"welcome","protocol":"rex.control.v1","limits":{"max_message_bytes":1048576},"client":{"id":"client:<uuid>","reconnect_token":"<22 chars>"},"api_server_revision":24}`.
- Requests are `{"type":"request","id":"<non-empty string>","method":…,"payload":…}`.
  The `id` is a **string**; a number closes the connection with WebSocket
  status 1002 `protocol error` before any response.
- Responses are `{"type":"response","id":…,"seq":<n>,"payload":…}` or
  `{"type":"response","id":…,"seq":<n>,"error":{"code","message","status"}}`.
- Events are `{"type":"event","seq":<n>,"payload":{"type":…,"payload":…}}`.

Data channel (terminal):

- `data.connect` returns `{"ticket":"<22 base64url characters of 16 bytes>","expires_in_ms":60000}`.
- `GET /api/data`, WebSocket subprotocol `rex.data.terminal.v1`. The client
  sends one binary HELLO: `0x01` and the 16 ticket bytes (17 bytes).
- WELCOME is exactly 32 bytes: `0x81`, a 16-byte reconnect token, three zero
  bytes, the resume window in milliseconds as `u32`, then the channel nonce as
  `u64`, all little-endian.
- The first frame is the GHOSTSNP snapshot followed, in the same frame, by
  in-band `ESC _ rex1;<nonce>;<json> ESC \` messages. Measured on the lab
  server with a default 80x24 shell:

| Item | Value |
| --- | --- |
| WELCOME | 32 bytes |
| First frame | 1275 bytes |
| Snapshot, header to the end of FINISH | 1157 bytes |
| Snapshot header | `GHOSTSNP` + `u16` version 1 (10 bytes) |
| Records | tag 1 (921 bytes), tag 2 (54), tag 3 (96), tag 7 (0), tag 5 (0), tag 4 (6), tag 6 FINISH (0) |
| End of the FINISH record | offset 1157; that is where Ghostty's `decodeExact` stops reading |
| First `rex1` APC | offset 1157, a `resize` message, 118 bytes with its terminator |
| Owner in the resize message | `null` before any client claims the block |

The bridge never encodes a snapshot. It loads the captured bytes up to the end
of FINISH (the config's `snapshot_file`), replays them, then sends its own
`resize` APC with its own channel nonce, and then whatever the block produces.

## G1: the Rex client accepts what we serve

`pohunek-rex-host serve` with `fake = true` in its config answers the control
channel with one fixed session (one window, one block), advertises the methods
it implements, and streams a fixed text after the snapshot.

Evidence (`/mnt/m2_4t/t/pohunek-rex-d-only/logs/g1-check.log`, `g1.jsonl`,
`capture-g1/`):

- `rex -S unix://<bridge> ls --json` lists
  `session:73342913-af24-45d3-be02-9fa1d1f57e4c` labelled `pohunek spike`.
- `rex -S unix://<bridge> api list -q` decodes the hand-written `help.all` and
  prints the 14 methods and the 9 terminal block methods.
- `rex api call -s <session> session.list_blocks` returns the one block.
- `rex block inspect <block> --json` reads `session.describe_block`.
- `rex -S unix://<bridge> capture -b <block>` printed `hello from pohunek` and
  exited 0.
- Our own probe client, pointed at the bridge, received WELCOME (32 bytes), a
  1157-byte GHOSTSNP snapshot whose FINISH record ends at 1157, the `resize`
  APC (118 bytes, a fresh nonce) and `hello from pohunek\r\n`.

Methods the Rex client called during that check (`g1.jsonl`): `session.list`,
`session.describe_block` (once per session listing and once before the block
call), `target.resolve`, `session.attach`, `session.view`,
`session.list_blocks`, `data.connect`, `block.method` with `format`, plus
`help.all` (through `rex api list`).

`data.connect` confirms that the CLI also opens a data connection for these
commands, not only the control channel.

## G2: real Pohunek sessions

`pohunek-rex-host serve` with `fake = false` replaces the fixed session with the
daemon:

- a Rex session is a Pohunek root (`session.list` with `top_level`);
- a Rex window is one Pohunek session of that root's tree (the `tree.rs`
  forest of `crates/pohunek-rex`, now a `lib` target and a path dependency);
- a Rex block is the terminal of one window;
- `data.connect` mints the ticket; the data channel then calls
  `session.attach` (with `initial_dimensions` from the last sized call) and
  `attach_raw_local`, sends the stored snapshot, its own `resize` APC, and then
  forwards the daemon's repaint and live bytes;
- `block.method` `write` writes the bytes on that attach stream;
- `block.method` `resize` calls `session.resize`.
- `block.method` `format` reads the screen through `session.read`.
- The control channel's `session.attach` only records the attachment in the
  bridge's own connection state. It reads `session.list` (through the backend's
  model) but never calls the daemon's `session.attach`: only a data connection
  attaches a Pohunek session, so Rex's control-side attach neither pins a PTY
  nor can be refused for rights.
- For a Pohunek block, `title` answers an empty string (the window label carries
  the name), `pwd` an empty object, `program_status` an empty record list and
  `process` a null child and foreground: the bridge does not map Pohunek's
  activity or process data yet.

Evidence (`logs/g2-check.log`, `g2.jsonl`, `capture-g2/`), with a probe
session the check created itself (`rex-d-probe-1`, shell runtime, a child of
the spike's own session, so it appears as a window of that root):

- `rex ls --json` lists 9 Pohunek roots, labelled `"<name> [<short id>]"`, for
  example `pohunek:manager [<short id>]` and
  `pohunekd/pohunek-rex#9 implement rex d [<short id>]`.
- `session.view` of that root lists the root plus its live descendants as
  windows, including `pohunekd/pohunek-rex#9 implement rex d › rex-d-probe-1`.
- `rex capture -b <block of that window>` shows the probe's real shell screen,
  prompt and all.
- A read-only data connection (`data.connect`, HELLO, no typing) leaves the
  session at its own size: `pohunek session list` reports the same `cols` and
  `rows` before and after, because every attach asks the daemon for the size the
  session already has.
- The same holds after a Rex client sized the block: a Rex `resize` to 111x41, a
  native `pohunek session resize` to 90x28, and then a read-only `rex capture`
  leave the session at 90x28. Only an explicit Rex `resize` changes it, and the
  block's `size` method reports the daemon's size (a native 70x20 block answers
  70x20).
- The probe then opened another data connection, received the snapshot, the
  `resize` APC and the daemon's repaint, and typed `echo rex-d-probe-typed\r`
  through `block.method` `write`. That write used the input slot of that
  client's own data connection (`g2.jsonl` has one `data.input` line), not the
  `session.input` fallback. The stream carried the echo as it was typed, and
  the next `rex capture` shows `rex-d-probe-typed` on the probe's screen.
- `rex block call -b <block> resize '{"columns":111,"rows":41}'` returned `{}`
  and `pohunek session list --json` then reports the probe session as
  `cols: 111, rows: 41`. A resize to `70000` columns is refused with
  `bad_request` instead of being truncated.
- Block methods the Rex client called in G2 (`g2.jsonl`): `format` (3),
  `resize` (1), `write` (1). Control methods: `session.attach` (13),
  `target.resolve` (12), `session.view` (9), `block.method` (5),
  `session.describe_block` (4), `session.list` (1), `session.list_blocks` (1),
  `data.connect` (1).

Two protocol facts worth keeping:

- Rex parses a session, window, block and layer ID as a **UUID**. Pohunek IDs
  (`s-01…`) are rejected by the CLI's decoder, so the bridge derives every Rex
  ID from the Pohunek ID with a fixed 128-bit hash (FNV-1a twice, shaped as a
  version 4 UUID). The mapping is stable across a bridge restart, which Rex's
  session restore needs.
- `help.all` reports `block_types[].flavors[]` as **strings** (full flavor
  names), while `block_creator.list` reports them as objects; a document with
  objects in `help.all` fails the CLI with
  `cannot unmarshal object into HelpDoc.block_types.0.flavors.0`.

## G3: live tree

The bridge subscribes to the daemon's events. On `session_created`,
`session_removed`, `session_updated` and `session_stopped` it raises a revision
and sends one `session_view_changed` per Rex session to every connected control
client. `session.view` and `session.bootstrap` report that same counter, so each
of them takes the next revision: a view taken after an event is numbered above
it, never below. The counter is persisted in a file next to the log
(`<log-file dir>/revision`) and continues after a bridge restart; a file the
bridge cannot parse stops it instead of restarting the tree at revision zero.

Event shape the client receives:

```json
{"type":"event","seq":12,"payload":{
  "type":"session_event","payload":{
    "session_id":"session:<uuid>",
    "event":{"type":"session_view_changed","payload":{"revision":10}}}}}
```

Evidence (`logs/g3-check.log`, `g3.jsonl`, `capture-g3/events.jsonl`), one run
of the check that shipped with the spike:

- `session.view` reported revision 2 and the state file held 2.
- A `rex -S unix://<bridge> events -s <session> --json` client was then
  connected while one shell session the check created itself (`rex-d-probe-2`)
  was created and stopped by exact id.
- The client received 50 `session_view_changed` events carrying revisions 4, 5,
  6, 7 and 8. The bridge log shows what raised them: `session_created` (4),
  `session_updated` (5, 6, 7) and `session_stopped` (8); `agent_state` and
  `background_state` events arrive too but raise nothing.
- A `session.view` taken after the watch ended reported revision 10 and left
  the state file at 10: the view and the events count from the same counter, so
  a view is always numbered above the last event.
- The state file is the only persisted state, so the next bridge starts above
  revision 10 instead of at zero.

## What was not proven

- **Rex.app.** Not available on a Mac from this host, so no Rex.app screen
  render, no key events, no `client.keymap` consumption and no remote
  `ssh://user@host/path` host entry were exercised. Both gates used the plan's
  CLI fallback (`rex -S unix://…`).
- **GHOSTSNP encoding.** The bridge replays captured bytes; it cannot build a
  snapshot. Everything a client sees after the replay comes from the daemon's
  own repaint, which works because `pohunek attach` starts with one full
  repaint. A proper implementation still needs a decision: keep replaying a
  captured blank snapshot, or write an encoder (the plan's open question 3).
- **Rex.app key input.** Only `com.superlogical.terminal.write` was used
  (`block.method` `write`). Whether Rex.app sends `client.key` or
  `block.event` key events for normal typing was not observed.
- **`session_updated` volume.** Every Pohunek event raises the revision and
  fans out one event per Rex session. That is fine for 9 sessions; it is not a
  scalable design (see risks).
- **Rights and admission.** The bridge answers on a 0600 Unix socket and checks
  nothing else, so every process of the same user - including every agent
  session on the host - acts with the bridge's one Pohunek identity. The
  bridge advertises no `admission` for its listener and does not have one
  (see the confused-deputy risk below).

**Slice 1 of phase 2 closed the rights part of this.** The bridge now runs an
admission gate in front of every accepted connection, control and data alike,
and decides it before the first byte: the peer must be the owner's uid inside a
logind session scope that logind attests as an sshd login from an allowlisted
remote address, and the scope must hold no live Pohunek session. A local peer
is refused with a logged reason, and the refused Rex methods answer with an
explicit error instead of `method_not_found`. **Slice 2 made this a
deployment:** `serve` reads one TOML config file (socket, log dir, snapshot,
allowlist, live-scope bound) instead of flags, `install` writes that config,
the snapshot and the user unit, and `doctor` checks a finished install. The
README documents the config, the owner's `systemctl --user enable --now`, and
the Rex.app host entry. The commands below are the spike's original run, so a
local client is refused by design now.

**Known limit.** A process forked by a long-lived server (tmux, screen, a
`nohup`'d job with a command channel) that was born inside an admitted ssh
login scope inherits that scope's logind record: it is admitted, and it stays
admitted after the login is torn down, because `KillUserProcesses=no` leaves
the scope in `State=closing` and the gate checks neither the session state nor
the scope's leader. **Slice 2 closed the state half of this:** a healthy live
ssh login was measured to be `State=active`, and `closing` means teardown, so
the gate now refuses a peer whose logind session is in `closing`. A fork that
outlives its login is no longer admitted.

## Risks

| Risk | What the spike showed | Mitigation |
| --- | --- | --- |
| Rex beta API drift | The lab server is `0.1.0-preview.25`, API revision 24, and documents itself through `/llms.txt` and `/api/help` | Keep the bridge's parsing tolerant, and pin the revision it advertises |
| No GHOSTSNP encoder | Replaying captured bytes worked for both gates | Decide between replaying a blank snapshot and writing an encoder before shipping |
| Rex.app not verified | The CLI accepted everything; the app may ask for methods or fields the CLI does not | G1 must be repeated with Rex.app before any release |
| ID hashing | Rex needs UUIDs, Pohunek has `s-…` IDs | The hash is stable; document that changing it breaks restored Rex sessions |
| Revision fan-out | One event per Rex session per Pohunek event | Send one server-level event, or only the affected session, once Rex.app's reaction is known |
| Pohunek pin | The bridge links `v0.45.0`, protocol `5..=5` | The go decision includes a tag-bump procedure and a rebuild on every protocol bump |
| Attach rights | Attaching a session outside the bridge's own subtree is refused with `runtime/session_right_denied` while the bridge runs inside a Pohunek session | Keep that placement only as a development aid; a deployment needs the per-client rights mapping below, not a bridge outside the tree |
| Input fallback | Without an open data connection for that block, `write` falls back to `session.input`, which applies agent submit framing | Keep a data connection open per visible block, as Rex does; the bridge keys one sender per (client, block), so a second block never takes the first one's sender |
| Agent status not bridged | `program_status` returns no records, and Pohunek's `activity`/OSC 7501 data never reaches Rex, so an agent's blocked state would not show in the Rex UI | Map `activity` and the `agent_state` events to `program_status` records in phase 2 |
| Confused deputy | The bridge is a proxy with one Pohunek identity behind a 0600 socket, so any process of the same user - an agent session included - reaches every Pohunek session the bridge can reach, above all its own `spawned_by` subtree. Moving the bridge out of the session tree widens that reach, it does not narrow it | Map each Rex client to a Pohunek caller in phase 2 (per-client credentials or a per-client socket) and keep the bridge's own reach as small as the deployment allows |
| List cost | Every backend call reads the full `session.list`, so one `target.resolve` costs one read per root and `block_session` reads it once more (the N+1 pattern the review accepted) | Cache one list per request before phase 2 |

## Recommendation

**Go.** The host protocol is reachable from Rust in a spike-sized amount of
code: the bridge is about 3 700 lines including the hand-written discovery
documents, the probe and the fake session, and every gate passed against a real
Rex server and a real daemon.

Conditions for phase 2:

1. Repeat G1 with Rex.app on `zajcaair` (screen render, typing, resize,
   `rex hosts add pohunek-spike ssh://…`) before promising the feature.
2. Decide the GHOSTSNP question. Replaying a captured blank snapshot plus the
   daemon's repaint is the cheap path and it worked here; an encoder is the
   robust path and needs its own budget.
3. Map a Rex client's identity to Pohunek rights before the bridge leaves this
   host. Today every same-uid process - an agent session included - is the
   bridge and inherits its access; running the bridge outside every Pohunek
   session makes that reach wider, not narrower, so the mapping is a phase-2
   precondition, not a deployment detail.
4. Treat the Pohunek pin as a build-time dependency with an upgrade procedure,
   not as a stable API.
5. Keep the bridge's ID derivation and its revision state file as documented
   compatibility surface; changing either breaks Rex sessions that were saved
   before the change.

## Reproducing

All paths below are on this host; the lab server and the captured bytes are
scratch, and neither is committed.

The steps below are the spike's original run, before the admission gate and the
config file. `serve` now reads one TOML config file instead of flags, and it
admits only a peer that logind attests as an `sshd` login from
`allow_remote_host`; the local list and attach steps therefore need an
allowlisted ssh login. The deployment procedure is in the README.

```sh
D=/mnt/m2_4t/t/pohunek-rex-d-only
BIN=target/debug/pohunek-rex-host   # after cargo build --workspace

# 1. capture the lab server's shapes (once)
$BIN probe --rex-socket $D/run/rex-lab.sock --out $D/capture-probe
head -c 1157 $D/capture-probe/data-first-frame.bin > $D/capture-probe/snapshot.bin

# 2. G1, fake session. `serve` reads a config file now; for a spike run write
#    it by hand (`install` writes it for a real deployment). G1 sets
#    `fake = true`; G2 and G3 use `false` (the default) and a per-run `log_dir`.
cat > $D/config-g1.toml <<EOF
socket = "$D/run/bridge.sock"
log_dir = "$D/logs/g1"
snapshot_file = "$D/capture-probe/snapshot.bin"
allow_remote_host = ["203.0.113.7"]
live_scope_timeout_secs = 5
fake = true
EOF
$BIN serve --config $D/config-g1.toml \
    -- bash $D/scripts/g1-check.sh $D/run/bridge.sock $D/capture-g1 $BIN

# 3. G2, real Pohunek sessions (only the rex-d-probe-* sessions it creates)
$BIN serve --config $D/config-g2.toml \
    -- bash $D/scripts/g2-r2-check.sh $D/run/bridge.sock $D/capture-g2 $BIN rex-d-probe-3

# 3b. G2, the stale-size case: a Rex resize, a native resize, a capture
$BIN serve --config $D/config-g2.toml \
    -- bash $D/scripts/g2-r3-check.sh $D/run/bridge.sock $D/capture-g2-r3 $BIN rex-d-probe-5

# 4. G3, live tree (the fourth argument is the revision state file)
$BIN serve --config $D/config-g3.toml \
    -- bash $D/scripts/g3-check.sh $D/run/bridge.sock $D/capture-g3 session:<root> $D/logs/revision
```

The G2 and G3 configs are the G1 file with `fake = true` removed and
`log_dir = "$D/logs/g2"` and `"$D/logs/g3"`.

`--exec` (everything after `--`) is the spike's self-check mode: the bridge
runs one command once its socket listens, then exits. Without it, `serve` is an
ordinary long-running bridge.
