# Open Vitals — Agent Skill

Pair an AI agent with the [**Open Vitals**](https://openvitals.exaptalabs.com) iOS app to receive your Apple HealthKit data end-to-end encrypted, decrypt it locally, and pipe it into whatever you want — Obsidian notes, an LLM, a home server, a spreadsheet.

> **What this is:** the *receiving* side of Open Vitals **Private mode**. The iOS app on your iPhone sends encrypted health data to a relay; this skill is the runbook + scripts your agent uses to pair, poll the relay, and decrypt the payloads.
>
> **What this is not:** the app also has a Connected mode, where Claude reads summaries through a hosted MCP connector (`https://connect.openvitals.app/mcp`). That mode does not use this repository and is **not end-to-end**: the connector service holds the key and decrypts in memory to answer. The iOS app, the relay and the connector are closed source; this repository is the only open part.

## Requirements

- macOS or Linux host running an AI agent (Claude Code, OpenClaw, etc.)
- Python 3.10+ with `cryptography` package (`python3 -m pip install --user cryptography`; add `--break-system-packages` if your Python answers `externally-managed-environment`)
- `curl`, `jq`, `bash`
- Optional: `qrencode` (Homebrew: `brew install qrencode`) for PNG QR generation
- Open Vitals app installed on your iPhone ([App Store](https://apps.apple.com/app/id6773071347), iOS 17 or later). The download is free; syncing needs the in-app subscription (US$2.99 a month or US$19.99 a year, with a 7-day free trial)

## Install

```bash
git clone https://github.com/Exapta-Labs/openvitals-skill.git ~/projects/openvitals-skill

# Tell your agent where the skill lives (zsh; with bash use ~/.bashrc)
echo 'export SKILL_DIR="$HOME/projects/openvitals-skill"' >> ~/.zshrc
source ~/.zshrc

# One-time agent workspace
mkdir -p "$HOME/.openclaw/workspace/healthsync-server/secrets"
mkdir -p "$HOME/.openclaw/workspace/healthsync-server/data"
chmod 700 "$HOME/.openclaw/workspace/healthsync-server/secrets"
```

> The skill is fully relocatable — clone it wherever you like (`~/projects/`, `~/skills/`, `/opt/`, anywhere) and point `SKILL_DIR` at it. The default `~/projects/openvitals-skill` is just a convention.

## Use

Point your AI agent at this skill (most coding agents support skills via a `~/.claude/skills/` symlink or a `--skill-dir` flag). Then in your agent session, say:

> "Pair my iPhone with Open Vitals."

The agent reads `SKILL.md`, walks the pairing flow, prints a CONNECT_HEX (or a PNG QR), and you scan it in the iOS app. After that, the agent can be instructed to poll the relay (default: `https://healthsync.hal9000bot.com`) and decrypt syncs on demand or on a schedule.

## How the crypto works (TL;DR)

- **Pairing:** the agent generates an Ed25519 signing keypair and an X25519 encryption keypair on your machine. The app reads the public keys from a QR code (out-of-band). The private keys never leave your machine.
- **Each envelope:** the app generates a fresh (ephemeral) X25519 key for every day it sends, derives a key with HKDF-SHA256 (salt `HealthSync-E2E-v5`) and seals the day with ChaCha20-Poly1305. There is no long-lived session key.
- **Transit:** the relay (Cloudflare Worker) cannot open the envelopes: it only ever receives public keys. It does see metadata: a random id for each side, the push token of the phone, the size and arrival time of each envelope, and three fields that sit outside the ciphertext (the calendar day it covers, when it was generated, a sync id). It keeps the IP address of a new registration for up to two hours as a rate-limit key.
- **At rest on the relay:** envelopes are deleted when your side fetches them and expire after 24 hours otherwise. The relay keeps at most 50 envelopes per destination; older ones are dropped.
- **Background sync:** the relay sends a silent push to the phone every hour, but iOS decides when the app wakes. Read "hourly" as the schedule the relay tries, not as a guarantee.

Naming detail: internal identifiers (env vars, HKDF salt, LaunchAgent label) all start with the legacy `HealthSync` string. The iOS app hardcodes them — renaming would break crypto compatibility. The user-facing product name is "Open Vitals"; the wire protocol name stays "HealthSync" forever.

## Relay endpoint

Default: `https://healthsync.hal9000bot.com` (Cloudflare Worker `openvitals-relay`, run by the project author).

It's a public relay: you don't need an account, just a pairing handshake from your iPhone. You cannot run your own relay today: the relay source is not published, `connect_hex_v5.py` and `verify_hex.py` refuse any other relay address, and the hourly silent push needs the author's Apple push key. If you want no relay at all, the app's Local mode posts the daily JSON to `/api/health-sync` on an address in your own network (`scripts/server.cjs` is a receiver for it); the app does not encrypt in that mode.

## Troubleshooting

The `SKILL.md` runbook (especially Step 2.−1 "Detect stale local state") covers the most common breakages — relay secret rotated, token rejected, stale `relay-config.json`. Always run that step (`scripts/check_token.sh`) before re-pairing manually: it fetches nothing and deletes nothing.

For issues: open a [GitHub Issue](https://github.com/Exapta-Labs/openvitals-skill/issues) with the agent's terminal output (mask any tokens visible). Don't paste raw `connect-qr.json` or private key files.

## Status

Pre-1.0. The repository has the pairing flow, the poller and the decryption, which writes each day as a JSON file. The optional Obsidian step (`process_sync.sh`) writes one note per day of data. API surface may evolve as the iOS app adds features.

## Tests

```bash
python3 tests/test_no_data_loss.py
```

They run the real scripts against a fake relay on `127.0.0.1`, in a temporary home folder. They never contact a real relay or touch your scheduler.

## License

MIT — see `LICENSE`.

## Built by

[Exapta Labs](https://exaptalabs.com) — solo founder portfolio. Open Vitals is one of several products in the lab.
