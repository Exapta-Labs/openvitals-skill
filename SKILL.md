---
name: openvitals
description: Open Vitals iOS app — receive encrypted Apple HealthKit data via Cloudflare Workers relay. Use this skill to set up E2E v5 pairing, generate connect hex/QR for the user, poll and decrypt syncs into Obsidian notes, or troubleshoot when syncs aren't arriving.
---

# Open Vitals Skill

Open Vitals (formerly HealthSync) is an iOS app that exports Apple HealthKit data to an agent over an end-to-end encrypted relay. This skill is everything the agent needs to operate that relay end of the pipeline.

> **Naming note:** the user-facing product is **Open Vitals**. Internal identifiers — env vars (`HEALTHSYNC_*`), filesystem paths (`~/.openclaw/workspace/healthsync-server/`), LaunchAgent label (`com.healthsync.server`), and the HKDF salt literal `"HealthSync-E2E-v5"` — keep the legacy `HealthSync` name because the iOS app has them hardcoded. Do not rename them or crypto breaks.

> **Relay endpoint:** `https://healthsync.hal9000bot.com` (Cloudflare Worker `openvitals-relay`). The old `relay.exaptalabs.com` hostname is dead — never use it.

---

## 0. Where this skill lives

The canonical location is the GitHub clone, by convention at:

```
~/projects/openvitals-skill/
```

(Public source: https://github.com/Exapta-Labs/openvitals-skill — clone wherever you prefer and adjust `SKILL_DIR` to match.)

All script paths below resolve to:

```bash
SKILL_DIR="$HOME/projects/openvitals-skill"
```

If the agent runs on a different machine, clone the public repo and adjust `SKILL_DIR` accordingly. The skill is fully relocatable.

## 1. One-time setup (per agent host)

Run once when bootstrapping the agent on a new machine.

```bash
# Clone the skill (or pull updates if already cloned)
git clone https://github.com/Exapta-Labs/openvitals-skill.git ~/projects/openvitals-skill
# (or: cd ~/projects/openvitals-skill && git pull)

# Python dependency for E2E crypto. Use the python3 that the background job will find.
python3 -m pip install --user cryptography
# If it answers "externally-managed-environment" (Homebrew, Debian, Ubuntu):
#   python3 -m pip install --user --break-system-packages cryptography
# or, on Debian/Ubuntu: sudo apt-get install -y python3-cryptography

# Optional: QR code generation (only if you want PNG QRs vs hex pairing)
brew install qrencode             # macOS
# sudo apt-get install -y qrencode  # Debian/Ubuntu

# Convenient env (add to your shell's rc file: ~/.zshrc, ~/.bashrc...)
export SKILL_DIR="$HOME/projects/openvitals-skill"
export HEALTHSYNC_RELAY_URL="https://healthsync.hal9000bot.com"
# Optional, only if the user wants daily notes in an Obsidian vault:
# export HEALTHSYNC_VAULT_PATH="$HOME/path/to/vault"
```

Create the agent workspace (used by every script for state, keys, polled data):

```bash
mkdir -p "$HOME/.openclaw/workspace/healthsync-server/secrets"
mkdir -p "$HOME/.openclaw/workspace/healthsync-server/data"
chmod 700 "$HOME/.openclaw/workspace/healthsync-server/secrets"
```

New files are created private (0600, folders 0700). An installation made before this rule can be closed once, if no other user of the machine needs to read the data:

```bash
chmod -R go-rwx "$HOME/.openclaw/workspace/healthsync-server"
```

## 2. Pair with the user — full runbook

Follow these steps **in order**. Do not skip the pre-flight check or the self-check at the end — they exist because skipping them is exactly how pairings silently fall back to the broken legacy `/api/sync` endpoint.

If you have ALREADY paired before and the relay credentials were rotated (RELAY_SECRET changed, KV wiped, route reassigned, etc.), your old `access_token` and `poll_token` are dead and `relay-config.json` is stale. **Run Step 2.−1 first**: it detects that condition and renews the tokens.

### Step 2.−1 — Detect stale local state (run first on every pairing attempt)

This step is the single most important safeguard for autonomous operation. Run it before pairing and when troubleshooting. It is safe at any time: it does not fetch envelopes and does not change keys. (The pollers already renew dead tokens by themselves.)

```bash
bash "$SKILL_DIR/scripts/check_token.sh"
```

| Exit code | Meaning | What to do |
|---|---|---|
| 0 | Pairing valid, or tokens renewed with the same identity | Nothing. Stop here, do not pair again |
| 1 | Could not tell (no network, relay error, rate limit) | Try again later. Do **not** pair again |
| 2 | Not paired on this machine (or the workspace was moved: set `HEALTHSYNC_WS`) | Continue with Step 2.0 |
| 3 | The relay has this id with other keys | Tell the user, then continue with Step 2.0, with `--force` in Step 2.1 |

> **Never use `/api/poll-v5` as a probe.** It deletes from the relay what it returns, so a discarded answer is lost health data.

**Key insight:** when the relay rotates `RELAY_SECRET`, your local **identity** (signing/encryption keys + agent id + fingerprint) is still valid — only the transport tokens (`access_token`, `poll_token`) are dead. Re-running `register_v5.py` with the same local keys produces fresh tokens AND keeps the same agent id, so the user's `CONNECT_HEX` and the paired iOS app **don't need to be touched**. A network error, a 5xx or a rate limit is **not** a reason to pair again: wait and retry. Never delete `secrets/`, `state.json` or `connect-qr.json`: whatever the phone already sealed can only be opened with those keys.

### Step 2.0 — Pre-flight (mandatory)

```bash
# Make sure no stale env var overrides the relay URL.
# If HEALTHSYNC_RELAY_URL is set in ~/.zshrc, ~/.bashrc, or any shell
# init file pointing at relay.exaptalabs.com, the entire pairing will fail.
unset HEALTHSYNC_RELAY_URL
grep -rn "HEALTHSYNC_RELAY_URL\|relay\.exaptalabs\.com" \
    ~/.zshrc ~/.bashrc ~/.profile ~/.zshenv ~/.zprofile 2>/dev/null

# Confirm SKILL_DIR points at a valid clone of the skill
ls "$SKILL_DIR/SKILL.md" >/dev/null && echo "skill OK: $SKILL_DIR" || \
    echo "ERROR: SKILL_DIR not set or wrong path"

# Confirm the relay hostname routes to a worker that actually responds.
# (Verifies DNS isn't pointing at a stale worker without secrets — symptom is HTTP 500.)
HTTP=$(curl -sS -o /dev/null -w "%{http_code}" --max-time 10 \
  -X POST "${HEALTHSYNC_RELAY_URL:-https://healthsync.hal9000bot.com}/api/sync" \
  -H "Content-Type: application/json" -d '{}')
case "$HTTP" in
  401) echo "relay OK (returned 401 for empty body)" ;;
  500) echo "ERROR: relay is responding 500 — likely RELAY_SECRET is missing on the worker. Stop and ask user." ; exit 1 ;;
  *)   echo "WARN: unexpected HTTP $HTTP — relay may be misconfigured" ;;
esac
```


If `grep` printed any line referencing `relay.exaptalabs.com`, delete that line from the shell rc before continuing — otherwise the next steps will pick it up via env and undo themselves.

### Step 2.1 — Generate keys and connect payload

```bash
python3 "$SKILL_DIR/scripts/connect_qr_v5.py"
```

This creates the keys the first time and reuses them afterwards. Add `--force` (new identity, new keys) only when Step 2.−1 ended with exit code 3 or this command says that the private key is missing, never to fix a network problem: the phone has to be paired again afterwards, and envelopes still on the relay for the old identity are no longer fetched (run `scripts/sync_poller.sh` once before, if its token still works). The previous keys are copied to `identity-backup-<date>/` in the workspace, never erased, and still open what this machine had already fetched.

The script will print a warning banner if `HEALTHSYNC_RELAY_URL` overrides the default — if you see that banner, abort and revisit Step 2.0.

Outputs (in `~/.openclaw/workspace/healthsync-server/`):

| File | Purpose |
|------|---------|
| `state.json` | Agent ID + public keys + fingerprint |
| `connect-qr.json` | Payload the app needs (public keys + relay URL) |
| `connect-qr.png` | QR code (if `qrencode` installed) |
| `secrets/signing_private_key_v5.pem` | Ed25519 private key — **never** share |
| `secrets/encryption_private_key_v5.pem` | X25519 private key — **never** share |

**Verify the payload before moving on:**

```bash
python3 -c "import json; p=json.load(open('$HOME/.openclaw/workspace/healthsync-server/connect-qr.json')); print('id:', p['id']); print('relay:', p['relay']['url']); print('fp:', p['fingerprint'])"
```

`relay:` must read exactly `https://healthsync.hal9000bot.com`. Anything else — stop, fix it, do not proceed.

### Step 2.2 — Register the agent with the relay

```bash
python3 "$SKILL_DIR/scripts/register_v5.py"
```

Calls `POST https://healthsync.hal9000bot.com/api/register-v5` with the connect payload. Receives `access_token` (unused by the agent) and `poll_token` (Step 4). Both are saved to `~/.openclaw/workspace/healthsync-server/relay-config.json`.

**Verify:**

```bash
python3 -c "import json; c=json.load(open('$HOME/.openclaw/workspace/healthsync-server/relay-config.json')); print({k:(v[:20]+'…' if isinstance(v,str) and len(v)>30 else v) for k,v in c.items()})"
```

Expected fields: `relay_url`, `id`, `fingerprint`, `access_token`, `poll_token`. If `access_token` or `poll_token` is missing, registration failed — the script's stdout above this point has the relay response, read it.

### Step 2.3 — Generate the pairing hex (with hard relay check)

```bash
python3 "$SKILL_DIR/scripts/connect_hex_v5.py"
```

This script **refuses to print the hex if `connect-qr.json` doesn't point at `https://healthsync.hal9000bot.com`**. That guarantees you can't accidentally hand the user a hex aimed at a dead relay.

Output looks like:

```
======================================================================
  Open Vitals — Pairing Hex
======================================================================
  Agent ID   : ahs_xxxxxxxxxxxxxxxxxxxxxx
  Relay      : https://healthsync.hal9000bot.com
  Fingerprint: <sha256 hex>
----------------------------------------------------------------------
CONNECT_HEX=7b2276223a352c...
======================================================================
```

Send the entire `CONNECT_HEX=...` line to the user (or just the value after `=`).

**Optional sanity check before sending** — paste the hex back into the verifier to confirm what it actually decodes to:

```bash
python3 "$SKILL_DIR/scripts/verify_hex.py" "<the-hex-you-are-about-to-send>"
```

It will print the decoded payload, flag relay mismatch with ❌, and exit non-zero.

### Step 2.4 — User pairs in the app

Instructions to relay to the user, verbatim:

> First time in the **Open Vitals** app: **My own AI agent** → **Hex Key** → paste the value.
> Already using the app: **Settings** → **Connect an assistant or agent** → **Connect Manually** → paste the value.
> The app asks if you want to send your health data to whoever created the code: **Allow & Connect**.
> Then tap **Sync Now** once.

(With the QR image instead of the hex: **Scan QR Code** in the same places.)

Behind the scenes the app:
1. Parses the hex → extracts `id`, public keys, relay URL
2. Generates its own X25519/Ed25519 keypair
3. Calls `POST <relay.url>/api/register-v5` (gets its own access_token + poll_token)
4. Saves the peer to `OnboardingPeerStore` (UserDefaults key `hs_onboarding_peer_v5`)
5. From this point on, every sync goes to `POST <relay.url>/api/sync-v5`

If any of those steps silently fails — most often Step 3, because the relay URL was wrong — the app keeps `OnboardingPeerStore.connectedPeer = nil` and falls back to the legacy `POST /api/sync`. Symptom: agent never receives anything.

### Step 2.5 — Self-check (mandatory)

After the user reports "Connected" and has triggered at least one manual sync, run:

```bash
bash "$SKILL_DIR/scripts/check_pairing.sh"
```

This verifies, in order:
1. All required local files exist
2. `connect-qr.json` points at the expected relay
3. `relay-config.json` has both tokens
4. Relay is reachable over HTTPS
5. The relay accepts our token (asked without touching the queue)
6. **At least one day arrived and was decrypted with the current keys** — this is the only test that proves the app reached `/api/sync-v5` and not the legacy endpoint. It runs one normal `sync_poller.sh` cycle, so whatever it fetches is saved in `data/`

If check #6 still says nothing was received after waiting 30 seconds and re-running, the pairing may have fallen back to legacy. Jump to § 6 Troubleshooting — do **not** ignore this and assume "it'll work next time", it won't.

If all 6 checks pass, hand off to § 3 for daily operation.

## 3. Daily operation — polling and processing

```bash
bash "$SKILL_DIR/scripts/poll_and_process_v5.sh"
```

What it does (idempotent, safe to schedule):

1. Confirms that it can decrypt and save (library, a private key that matches the identity, writable folders with 16 MB free). If not, it stops **without** polling
2. `GET /api/poll-v5` with the agent's `poll_token` from `relay-config.json`, straight into `pending/`
3. Decrypts each envelope via `decrypt_sync_v5.py` (X25519 ECDH + HKDF-SHA256 + ChaCha20-Poly1305)
4. Writes plaintext JSON to `~/.openclaw/workspace/healthsync-server/data/sync-<UTC time>.json`. What could not be opened stays, still encrypted, in `pending/retry-*.json` and is tried again on every cycle. While such a file exists the exit code is 4: the rest was saved, and it goes on fetching
5. If `HEALTHSYNC_VAULT_PATH` is set, runs `process_sync.sh` to write one Obsidian note per day of data. Processed files move to `data/processed/`

**Important: `poll-v5` is consumable.** Each call removes the syncs it returns from the relay queue (TTL on the relay side is 24h for the queue and 24h for individual sync records). A manual run next to the background job loses nothing, because both save what they fetch (into the same folder, unless `HEALTHSYNC_DATA_DIR` is set for only one of them). Two **machines** with the same keys would each get part of the data.

You normally do not need to schedule this: pairing installs the background job described below.

To inspect the latest decrypted sync without running the full pipeline:

```bash
ls -t "$HOME/.openclaw/workspace/healthsync-server/data"/*.json | head -1 | xargs cat | python3 -m json.tool | less
```

### Sync poller daemon (recommended — closes the "stopped syncing" gap)

`server.cjs` only RECEIVES direct LAN pushes; nothing polls the relay queue on a
schedule. So when the user syncs from outside the LAN (relay path), the syncs sit
unconsumed and the agent appears to "stop syncing" until someone polls manually.
**The user never runs install commands.** Pairing (`register_v5.py`) calls
`scripts/ensure_daemon.sh` automatically, which self-installs the OS supervisor
(launchd on macOS, systemd-user on Linux) pointed at `scripts/sync_poller.sh`.
It is idempotent, so every pair/re-pair just re-asserts the desired state, and
it never fails pairing if a supervisor isn't available. After pairing, syncs are
polled and decrypted on a schedule with no further action.

`scripts/sync_poller.sh` is the daemon that runs each cycle: every ~5min it makes
ONE `/api/poll-v5` call (capturing body and status together), **self-heals a
stale transport token** (silent re-register keeping the same identity) if it gets 401/403/404, then
decrypts the batch, keeping any item it cannot open in `pending/`, and writes a `last_drain.json` heartbeat when it
actually consumes items.

The manual `launchctl`/`systemctl` recipes below are only for reference or if
you want to customize the supervisor; normal users need none of them.

> **Why it never "probes" first:** `poll-v5` is destructive (a 200 response
> consumes up to 10 items and the relay deletes them). An older version made a
> throwaway `-o /dev/null` probe to check the status before the real poll, which
> silently destroyed up to 10 real syncs every cycle. The poller now makes a
> single poll, only after confirming that it can decrypt, and keeps what arrives
> of the body. One case is left: if the relay answers and the connection drops
> before the answer gets here, those envelopes are gone (the relay does not wait
> for a confirmation). Send those days again with **Sync History** in the app. If you write your own consumer, do the same: never discard a
> 200 `poll-v5` body. To test a token use `scripts/check_token.sh`.

Install (launchd, macOS):

```bash
# 1. point a launchd plist at the skill's canonical script (template in repo)
sed "s#__HOME__#$HOME#g" "$SKILL_DIR/launchd/com.openvitals.sync-poller.plist" \
  > ~/Library/LaunchAgents/com.openvitals.sync-poller.plist
# 2. load it
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.openvitals.sync-poller.plist
# 3. verify (should list a PID)
launchctl list | grep sync-poller
tail -f "$HOME/.openclaw/workspace/healthsync-server/sync_poller.log"
```

Install (Linux / VPS — systemd user timer, or cron when there is no user session):

```bash
bash "$SKILL_DIR/scripts/ensure_daemon.sh"
loginctl enable-linger "$USER"   # keep it running after logout (may need an administrator)
```

This is what pairing already runs. The job is called `com.openvitals.sync-poller`.
Earlier versions of this page installed the same job by hand as
`openvitals-sync-poller` (the templates in `systemd/`). That one keeps working;
the next `ensure_daemon.sh` replaces it if it runs the same script on the same
workspace and has no other setting of its own (otherwise turn one of the two off yourself). Do not install both.

Config knobs (env): `HEALTHSYNC_WS` (workspace dir, see § 8), `HEALTHSYNC_POLLER_LOG`, `HEALTHSYNC_PYTHON`. The script self-references its
own `scripts/` dir, so the clone can live anywhere. A healthy idle cycle logs
nothing (only real polls/errors are recorded).

### Diagnose a consumer from the outside (no machine access)

`GET /api/admin/health-v5/<recipient_id>` (admin, `X-API-Key`, read-only) reports
a recipient's sync health without touching the user's machine. Use it to tell
whether the consumer stopped, is choking, or is healthy:

```bash
curl -H "X-API-Key: $PAIR_API_KEY" \
  "$RELAY/api/admin/health-v5/<recipient_id>"
# → { verdict, queue_depth, oldest_item_age_min, last_poll_age_min, last_sync_age_min, ... }
```

`verdict` is one of: `ok`, `drained` (queue empty), `consumer_not_polling_2h+`
(agent down), `polling_but_not_draining` (agent reaches the relay but isn't
consuming — a poller bug or a wedged item), `catching_up`,
`recipient_not_registered`. It reads existing rate-limit windows and the queue,
so it writes nothing to the relay KV.

## 4. Pairing payload formats (reference)

**Connect payload (what the app receives via hex/QR):**

```json
{
  "v": 5,
  "id": "ahs_...",
  "relay": { "url": "https://healthsync.hal9000bot.com" },
  "sig": { "alg": "Ed25519", "publicKeyBase64": "..." },
  "enc": { "alg": "X25519", "box": "X25519-ChaCha20Poly1305", "publicKeyBase64": "..." },
  "fingerprint": "<sha256-hex of sigPubKey || encPubKey || idBytes(utf-8)>"
}
```

**Encrypted envelope (what the app sends via `/api/sync-v5`):**

```json
{
  "v": 5,
  "id": "ahs_...",
  "fingerprint": "...",
  "alg": "X25519-ChaCha20Poly1305",
  "epk": "<base64 ephemeral X25519 pubkey>",
  "nonce": "<base64 12-byte nonce>",
  "ciphertext": "<base64 ciphertext || poly1305-tag>"
}
```

**Crypto contract (must match iOS `CryptoBox.swift`):**

| Step | Detail |
|------|--------|
| Key agreement | X25519 ECDH — agent's static enc private + app's ephemeral pub |
| KDF | HKDF-SHA256 |
| HKDF salt | UTF-8 of literal string `HealthSync-E2E-v5` |
| HKDF info | UTF-8 of `agent_id` (the `id` field) |
| HKDF length | 32 bytes |
| Cipher | ChaCha20-Poly1305 |
| Nonce | 12 bytes, separate field |
| Ciphertext | `sealedBox.ciphertext || sealedBox.tag` |
| AAD | not used (nil) |

## 5. Relay API reference

Base URL: `https://healthsync.hal9000bot.com`

### V5 endpoints (E2E — the only ones you should ever use)

| Method | Path | Auth | Used by |
|--------|------|------|---------|
| POST | `/api/register-v5` | none (rate limited) | Agent (Step 2.2) and app (during pairing). Returns `access_token` + `poll_token`. |
| POST | `/api/sync-v5` | `Bearer <access_token>` | App only. Body is the encrypted envelope. Queues under `recipient_id` (= payload.id). |
| GET | `/api/poll-v5` | `Bearer <poll_token>` | Agent only. Consumes queue. |
| POST | `/api/v5-apns` | `Bearer <access_token>` | App, to refresh its push token. With an empty body it answers 400 to a live token and 401 to a dead one, and never touches the queue: `check_token.sh` uses it. |
| POST | `/api/rotate-v5` | `Bearer <access_token>` | Agent (or app). Rotate keys WITH continuity. Body = rotation cert signed by the CURRENT signing key. Returns `new_fingerprint`. |
| GET | `/api/rotation-v5/<id>[?since=<fp>]` | none (self-verifiable) | Peer catch-up. Returns `{chain:[...]}` of rotation certs. |

### Key rotation with continuity (`rotate_v5.py`)

The identity (`id` + keypairs + fingerprint) can be rotated WITHOUT re-pairing or
changing the `id`. Use this if the signing/encryption private keys may have been
exposed, or for periodic hygiene.

```bash
python3 "$SKILL_DIR/scripts/rotate_v5.py"        # prompts for confirmation
python3 "$SKILL_DIR/scripts/rotate_v5.py" --yes  # non-interactive
```

What happens: a NEW Ed25519+X25519 keypair is generated, a **rotation cert** is
signed with the **OLD** signing key (continuity proof) and POSTed to
`/api/rotate-v5` with `Bearer <access_token>`. On success the relay swaps the
device's pubkeys+fingerprint (transport tokens unchanged — **do not** re-run
`register_v5.py`), and appends the cert to an immutable chain. The script then
copies the old keys to `identity-backup-<date>/`, replaces the PEMs and updates `state.json` / `connect-qr.json` /
`relay-config.json` with the new fingerprint.

The paired iOS app catches up on its own via
`GET /api/rotation-v5/<id>?since=<old_fingerprint>`, verifying each cert against
the previously-trusted signing key — so the user does **not** need to re-scan.
Full protocol + canonical cert serialization: `relay/ROTATION.md` in the
`openvitals-app` repo.

### `/api/sync-v5` correctness contract (relay-side, deployed 2026-05-11)

The relay separates **sender** (authenticated by `access_token`) from **recipient** (taken from `payload.id`):

```
senderId    = lookup(v5:lookup:access:<hash(token)>)
recipientId = payload.id                                # must have v5:device:<recipientId>
fpOk        = recipientDevice.fingerprint === payload.fingerprint
syncId      = payload.sync_id ?? payload.batch_id ?? randomUUID()

KV writes:
  sync:<recipientId>:<syncId>           (TTL 86400s — the encrypted record)
  queue:<recipientId>                    (TTL 86400s — sync_id list)
  dedup:<senderId>:<recipientId>:<syncId> (TTL 86400s)
```

Polling reads `queue:<recipientId>` and `sync:<recipientId>:*`. **If you see syncs being queued under a sender ID, the iOS app is hitting the legacy `/api/sync` endpoint — diagnose via § 6.**

### Legacy endpoints (do not use; here for diagnostic awareness)

`POST /api/pair`, `GET /api/pair-status/<pair_id>`, `POST /api/activate`, `POST /api/sync`, `GET /api/poll`, `DELETE /api/unpair`. These exist for backward compatibility with HealthSync v0.9 builds. Any sync arriving on `/api/sync` indicates the app fell off the v5 path — see Troubleshooting.

## 6. Troubleshooting

### "Paired but agent never receives anything"

Symptom: user says they pasted hex / scanned QR and the app shows "Connected", but `poll_and_process_v5.sh` returns `{"syncs": []}` every time.

**First check (most common cause, fixed in app build ≥ 2026-05-12):** look at every `queue:*` key in KV and compare the queue ID with the **agent's** v5 ID:

```bash
npx wrangler kv key list --binding=KV --prefix="queue:"
npx wrangler kv key list --binding=KV --prefix="v5:device:"
```

If you see a `queue:<some_id>` where `<some_id>` is **not** in `v5:device:*` (typically a 32-char hex like `ahs_0123456789abcdef0123456789abcdef`, i.e. a legacy v0.9 `pair_id`), the app is hitting `POST /api/sync` (legacy) instead of `/api/sync-v5`. Dump one of those sync records:

```bash
npx wrangler kv key get --binding=KV --text "sync:<legacy_id>:<sync_id>" | jq '{sender_id, recipient_id, "payload.id": .data.id, "payload.v": .data.v}'
```

- `sender_id` and `recipient_id` both `null`, but `payload.v == 5` and `payload.id` is the **new** agent's id → app is using legacy transport with the new v5 body. **Fix:** update the app to a build that clears the legacy access_token in `OnboardingPeerStore.save()` (the commit ships with `RelayManager.relayURL = https://healthsync.hal9000bot.com` and the v5-payload guard on the legacy endpoint). After the user updates, they have to re-pair once for the guard to trigger.
- Post-fix the relay returns **HTTP 410 `{"error":"wrong_endpoint","use":"/api/sync-v5"}`** on `/api/sync` when the body has `v: 5`, so the failure stops being silent.

**Other failure modes** (rare; mostly pre-2026-05-11 state):

- **All endpoints return HTTP 500** even with empty body → the worker is missing `RELAY_SECRET` (or another secret). This happens when the DNS hostname is routed to a different worker than the one that owns the secrets. Diagnose: list workers on the CF account and check which one the route `healthsync.hal9000bot.com/*` points at, then either reassign the route to the worker that has the secrets, OR set fresh secrets on the routed worker via `wrangler secret put RELAY_SECRET` + `wrangler secret put PAIR_API_KEY`. After that, ALL existing Bearer tokens are dead — bulk-delete the KV (`v5:device:*`, `v5:lookup:*`, `v5:token:*`, `device:*`, `lookup:*`, `token:*`, `queue:*`, `sync:*`, `dedup:*`, `e2e-device:*`) and re-pair every client from scratch.
- **No `v5:device:<your_agent_id>` at all** → Step 2.2 (`register_v5.py`) never ran. Run it.
- **`v5:device:<id>` exists with wrong fingerprint** → keys were regenerated after registration. Run `register_v5.py` again.
- **Queue key is `queue:<sender>` and `sender_id`/`recipient_id` are both set** → relay is on the pre-2026-05-11 build (queueing under sender, not recipient). Redeploy the worker from the current `src/index.ts`.

### "InvalidTag" / "MAC verification failed" on decrypt

The crypto contract drifted between agent and app. Check:

1. HKDF salt is exactly UTF-8 of `HealthSync-E2E-v5` — do **not** rename to "OpenVitals-E2E-v5", the app has it hardcoded.
2. HKDF info is the **agent id** from the connect payload, not the app's id.
3. `ciphertext` field is `sealedBox.ciphertext || tag` concatenated — not separated.
4. Agent's `secrets/encryption_private_key_v5.pem` matches the `enc.publicKeyBase64` the app used. If you ran `connect_qr_v5.py --force` after the user paired, the phone still seals with the previous keys. `decrypt_sync_v5.py` opens those with the copy in `identity-backup-<date>/`, but redo Step 2.

### "STUCK" in `sync_poller.log`, or exit code 4

A file in `pending/` could not be read, opened or emptied. It is kept and tried again on every cycle, new data goes on arriving, and `check_pairing.sh` fails until it is settled. The line names the file and, when there is one, the system error; the reason an envelope did not open is in the log line of the cycle that fetched it.

- **Permission or disk error:** fix it. The next cycle empties the file.
- **Its keys are missing:** put the `identity-backup-<date>/` folder back in the workspace.
- **The answer was cut:** the complete envelopes in it were saved, and the broken end cannot be opened. Ask the user to send the days again with **Sync History** in the app.

Once the days are in `data/`, or you are sure that the file can never be opened, move it out of `pending/`.

### "the private key does not match the identity"

The files in the workspace belong to different identities. A change of keys that was interrupted is finished or undone automatically from `identity-backup-*/`; this message means that no copy there fits. Nothing is fetched and no pairing code is shown until it is settled: restore the right `secrets/` and `state.json` from a backup, or create a new identity with `connect_qr_v5.py --force` and pair again.

### "Connect-qr.json missing" / "state.json not found"

Run `connect_qr_v5.py` (without `--force` first; only force if you actually need new keys).

### "Lost poll_token"

The relay does not hand out old tokens. Ask for new ones with the same identity; the phone does not need to do anything:

```bash
python3 "$SKILL_DIR/scripts/register_v5.py"
```

### "cannot decrypt on this machine" in `sync_poller.log`

The poller found out before fetching that it could not open the envelopes, so it left them on the relay, which keeps them for up to 24 hours. The line above says why: too little free disk space (16 MB are needed), a private key that does not match, or, most often, the `cryptography` package missing in the `python3` the job uses (common after Homebrew updates Python). Install it (§ 1), or point the job at the right Python: `HEALTHSYNC_PYTHON=/path/to/python3 bash "$SKILL_DIR/scripts/ensure_daemon.sh"`. For days already expired, the user can send them again with **Sync History** in the app.

### Rate limited (HTTP 429)

Relay enforces 60 syncs/hour per sender, 120 polls/hour per agent. Wait an hour or back off.

### App keeps re-registering and overwriting tokens

Every `/api/register-v5` call mints fresh tokens. If both the agent and the app re-register frequently, they'll fight. Don't run `register_v5.py` on a schedule — only at pairing time and recovery.

## 7. Filesystem map (agent side)

| Path | Owner | Purpose |
|------|-------|---------|
| `$SKILL_DIR/` | git clone (public repo) | Skill source — read only from here; update via `git pull` |
| `~/.openclaw/workspace/healthsync-server/` | local | Per-host state, never committed/shared |
| `…/state.json` | local | Agent ID + public keys + fingerprint |
| `…/connect-qr.json` | local | Connect payload. Holds no private key, but **do not publish it**: whoever has it can register again with the relay and invalidate your tokens. Show it only to the phone being paired |
| `…/connect-qr.png` | local | QR code rendering of above (same care) |
| `…/relay-config.json` | local | `relay_url`, `id`, `fingerprint`, `access_token`, `poll_token` |
| `…/secrets/signing_private_key_v5.pem` | local | Ed25519 private — **never** copy, share, or commit |
| `…/secrets/encryption_private_key_v5.pem` | local | X25519 private — **never** copy, share, or commit |
| `…/data/sync-*.json` | local | Decrypted plaintext syncs, one file per day received |
| `…/pending/` | local | Fetched bodies not saved yet, still encrypted. Emptied by the pollers |
| `…/identity-backup-*/` | local | Previous keys, copied by `connect_qr_v5.py --force` and `rotate_v5.py`, used to open what was sealed with them and to repair a change of keys that was interrupted. As secret as `secrets/` |

## 8. Environment variables

| Variable | Default | Purpose |
|----------|---------|---------|
| `SKILL_DIR` | — | Path to this skill folder (set in shell rc) |
| `HEALTHSYNC_RELAY_URL` | `https://healthsync.hal9000bot.com` | Relay base URL; passed through to `connect_qr_v5.py` and `generate_pairing.sh` |
| `HEALTHSYNC_WS` | `~/.openclaw/workspace/healthsync-server` | Workspace, used if the keys are there; otherwise the default folder is. A first pairing always happens in the default folder: to use another one, pair, move the folder, and run `ensure_daemon.sh` with this variable set |
| `HEALTHSYNC_PYTHON` | `python3` | Python that has `cryptography`, if it is not `python3`. For the background job, run `ensure_daemon.sh` once with it set: the job keeps it from then on |
| `HEALTHSYNC_VAULT_PATH` | — | Obsidian vault root for `process_sync.sh` to write daily notes. Required by that script |
| `HEALTHSYNC_PORT` | `18801` | LAN-only local server (optional, not part of relay flow) |
| `HEALTHSYNC_TOKEN` | (empty) | Bearer token for LAN local server |
| `HEALTHSYNC_DATA_DIR` | `<workspace>/data` | Where decrypted syncs land. For the background job, run `ensure_daemon.sh` once with it set: the job keeps it from then on |

## 9. Health data schema (after decrypt)

Each decrypted sync is one JSON record for one calendar day (daily aggregates, not raw samples). Field names as the iOS app 1.2.4 sends them:

```json
{
  "sync_id", "schema_version", "aggregation": "daily", "day", "timezone", "generated_at",
  "activity": { "steps", "distance_km", "active_calories_kcal", "basal_calories_kcal", "exercise_minutes", "stand_minutes", "flights_climbed", "walking_speed_kmh" },
  "heart": { "resting_hr_bpm", "hr_avg_bpm", "hr_min_bpm", "hr_max_bpm", "hrv_ms", "spo2_pct", "respiratory_rate_rpm", "walking_hr_avg_bpm" },
  "body": { "weight_kg", "bmi", "body_fat_pct", "lean_mass_kg" },
  "sleep": { "total_hours", "in_bed_hours", "core_hours", "deep_hours", "rem_hours", "awake_hours", "efficiency" },
  "workouts": [{ "type", "start", "end", "duration_sec", "calories_kcal", "distance_km", "heart_rate": { "avg_bpm", "min_bpm", "max_bpm", "samples" } }]
}
```

27 fields in the four sections, plus the workout list. The five sections are optional: a missing section or field means HealthKit had no data for it on that day. The app asks HealthKit for read access to 29 data types (26 quantity types plus sleep analysis, stand hours and workouts) and for no write access.
