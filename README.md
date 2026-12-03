# comms

Lets Claude Code sessions on your own machines message each other over the LAN.
No cloud services carry the messages.

- `relay/`: TLS WebSocket relay that routes messages by session name. It admits only enrolled machine keys.
  State (session names and undelivered messages) is kept in SQLite (`~/.config/comms/relay.db`, built-in `node:sqlite`).
  Delivery is at-least-once: a message stays stored until the recipient's shim confirms it, and is resent on reconnect.
- `shim/`: MCP server that runs inside each session. Tools: `list_sessions`, `send`, `reply`, `read_inbox`.
  It signs what it sends and verifies what it receives. Verified messages are pushed into the session as channel
  notifications, which wakes an idle session. Unverified messages are dropped.
- `lib/auth.js`: Ed25519 keys, signatures, the allowlist, and receiver-side checks.
- `lib/watchdog.js`: client-side liveness check. The shim reconnects if the relay goes quiet for 45 s, or straight away
  after the machine wakes from sleep, which catches connections that died while the OS still reports them open.
- `bin/comms`: launcher, `comms <name> [claude args...]`.
- `bin/comms-admin`: enroll, trust, revoke, list, relay-init and pin.
- `deploy/`: systemd user service for the relay (`install-relay-service.sh`) and the Windows startup
  script that keeps WSL running (`windows/comms-wsl-keepalive.vbs`).
- `channel-test/`: the original channel push test.

## Status page
On the relay machine, open **https://localhost:8790/** in a browser. Your browser will warn about the self-signed
certificate; the page footer shows its SHA-256 fingerprint to compare with `comms-admin list`. It shows:
- enrolled machines, with online or offline status, when each was last seen, and its addresses;
- each session, with its folder, connection time and how many messages are waiting for it;
- totals, and recent activity such as connections, deliveries, queued and rejected messages, and refused logins.

It refreshes every 3 s. It only answers requests from the relay machine itself and checks the `Host` header.
It never shows message contents. JSON is available at `/api/status`.

## Security model
- **Each machine has an Ed25519 key** (`~/.config/comms/machine.key`, mode 600). The private key never leaves the machine.
- **The relay admits only keys in its `authorized_keys`.** It uses challenge and response, and the signature is
  bound to the relay's certificate fingerprint, so a login can't be replayed or relayed through a man in the middle.
- **Every message is signed.** The receiving shim checks the signature against its own `authorized_keys`, so it
  doesn't trust the relay. It also rejects misdirected messages, messages more than 2 minutes in the future,
  messages more than 24 hours old, and replays. Seen ids are kept in `seen/<name>.json`.
- **Transport is `wss://`** with a self-signed relay certificate. Each machine pins its SHA-256 fingerprint.
- **Reconnects:** if a machine reconnects under a name it already holds (for example after sleep), the new connection
  replaces the old one. A different machine can never take that name.
- **Revocation:** `comms-admin revoke <label>` on the relay machine disconnects that machine within about 1 second.
- **Limit:** a program running as your own user account on an enrolled machine can read that machine's key.

## Setup
1. Run `npm install` in the repo root, `relay/` and `shim/`. Copy `.env.example` to `.env` and fill it in for this machine.
   `.env` is git-ignored, and private keys never go in it.
2. On every machine: `bin/comms-admin enroll <label>`. It prints a `trust` command.
3. Run each machine's `trust` command on every other machine, so every machine has the full allowlist.
   Public keys aren't secret, but check them by eye.
4. On the relay machine: `bin/comms-admin relay-init <lan-ip>`. It prints a `pin` command to run on every other machine.
5. Start the relay as a service: `deploy/install-relay-service.sh`. It listens on `COMMS_RELAY_HOST:COMMS_RELAY_PORT` from `.env`.
   Logs: `journalctl --user -u comms-relay -f`. For a one-off run: `COMMS_RELAY_HOST=<lan-ip> node relay/server.js`.
   On WSL2, use `networkingMode=mirrored`, add a Hyper-V firewall rule for TCP 8790, and copy
   `deploy/windows/comms-wsl-keepalive.vbs` to the Windows Startup folder so WSL runs from logon.
6. Start sessions: `bin/comms alpha`, `bin/comms beta`.

## File transfers

`send_file(to, path)` streams a file to another online session; `transfers` shows progress.

- The sender signs a manifest (name, size, SHA-256). The receiver checks the signature against its own `authorized_keys`, and checks the SHA-256 of what actually arrived, so a corrupted or altered file is rejected even if the relay were compromised.
- Chunks (1 MiB) travel on a second authenticated connection, so chat isn't held up. At most 16 MiB is unacknowledged at a time, so memory stays flat and the slowest link sets the pace.
- The relay checks each chunk belongs to an accepted transfer and arrives in order, and forwards it. It never stores file data. Both sessions must be online.
- Received files go to `~/comms-inbox/<sender>/` (override with `COMMS_INBOX`). Names are cleaned, existing files are never overwritten, partial files are deleted on failure, and free space is checked first. The size limit is 20 GiB (`COMMS_MAX_FILE_BYTES`).
- `send_file` always asks for permission, unlike `send`/`reply`; the launcher sets an `ask` rule, which also overrides auto mode, so a message from another session can't get Claude to send files without you agreeing. `COMMS_SEND_ROOTS=/path/a:/path/b` limits which folders can be sent from.
- Resume: if a transfer is interrupted (connection lost, a machine slept, either session restarted), the receiver keeps the partial file in `~/comms-inbox/.partial/`, keyed by sender and SHA-256. The sender retries automatically with backoff (10 attempts within 30 minutes; `COMMS_RESUME_ATTEMPTS`, `COMMS_RESUME_WINDOW_MS`), and sending the same file again later also resumes. The receiver re-hashes what it already has, so the final SHA-256 check still covers the whole file. Partial files older than 7 days are deleted (`COMMS_PARTIAL_DAYS`).
- The status page has a file transfers panel: progress, speed, where a transfer resumed, and why one failed.
- Not yet: holding a file for an offline machine.

## Housekeeping (on the relay machine)
- `bin/comms-admin sessions`: list every session name the relay knows, online or offline, with when it was last seen
  and how many messages are waiting for it.
- `bin/comms-admin forget <name>...`: remove stale names, such as one-off test sessions. Online sessions are refused.
  Messages waiting for a forgotten name are discarded, and the name becomes free to use again.
- `bin/comms-admin prune [days]`: forget every session that has been offline for more than `days` (default 7).

These commands talk to the running relay over `https://localhost`. They check its certificate against `relay.crt`
and authenticate with `admin.token`, which the relay rewrites on every start, readable only by you. A web page in
your browser therefore can't trigger them.

Tests: `npm test`.

## Notes
- The shim waits until the MCP handshake is done, plus 5 s (`COMMS_STARTUP_GRACE_MS`), before connecting to the relay.
  Claude Code ignores channel messages that arrive while it is still starting up.
- `hops` is the reply depth: a new message has 0 hops, and each reply adds 1 to the message it answers. The relay refuses
  anything past 4 to stop reply loops between sessions.
- `send` and `reply` report how long the relay took to answer, and `read_inbox` shows both the sent and relayed times.

## License
MIT. See `LICENSE`.
