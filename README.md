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
- `bin/comms`: launcher, `comms <name> [claude args...]`.
- `bin/comms-admin`: enroll, trust, revoke, list, relay-init and pin.
- `deploy/`: systemd user service for the relay (`install-relay-service.sh`) and the Windows startup
  script that keeps WSL running (`windows/comms-wsl-keepalive.vbs`).
- `channel-test/`: the original channel push test.

## Security model
- **Each machine has an Ed25519 key** (`~/.config/comms/machine.key`, mode 600). The private key never leaves the machine.
- **The relay admits only keys in its `authorized_keys`.** It uses challenge and response, and the signature is
  bound to the relay's certificate fingerprint, so a login can't be replayed or relayed through a man in the middle.
- **Every message is signed.** The receiving shim checks the signature against its own `authorized_keys`, so it
  doesn't trust the relay. It also rejects misdirected messages, messages more than 2 minutes in the future,
  messages more than 24 hours old, and replays. Seen ids are kept in `seen/<name>.json`.
- **Transport is `wss://`** with a self-signed relay certificate. Each machine pins its SHA-256 fingerprint.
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

Tests: `npm test`.

## Notes
- The shim waits until the MCP handshake is done, plus 5 s (`COMMS_STARTUP_GRACE_MS`), before connecting to the relay.
  Claude Code ignores channel messages that arrive while it is still starting up.
- `hops` is the reply depth: a new message has 0 hops, and each reply adds 1 to the message it answers. The relay refuses
  anything past 4 to stop reply loops between sessions.
- `send` and `reply` report how long the relay took to answer, and `read_inbox` shows both the sent and relayed times.

## License
MIT. See `LICENSE`.
