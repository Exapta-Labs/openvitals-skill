#!/usr/bin/env bash
# Open Vitals — End-to-end self-check after pairing.
#
# Runs a series of checks and prints PASS/FAIL for each. Exits 0 if everything
# passes, non-zero on first failure. Use this immediately after the user
# completes pairing in the app to confirm syncs will land.
#
# It loses nothing: envelopes are fetched only by sync_poller.sh, the same
# script the background job runs, which decrypts and saves what it fetches.
#
# Usage:
#   bash check_pairing.sh

set -uo pipefail

SK="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BASE="${HEALTHSYNC_WS:-$HOME/.openclaw/workspace/healthsync-server}"
[ -f "$BASE/connect-qr.json" ] || BASE="$HOME/.openclaw/workspace/healthsync-server"
export HEALTHSYNC_WS="$BASE"
EXPECTED_RELAY="https://healthsync.hal9000bot.com"
PASS=0
FAIL=0

ok()   { echo "  ✅  $1"; PASS=$((PASS+1)); }
bad()  { echo "  ❌  $1"; FAIL=$((FAIL+1)); }
info() { echo "      $1"; }

echo "================================================================"
echo "  Open Vitals — Pairing self-check"
echo "================================================================"

# 1. Files exist
echo
echo "[1] Local state files"
for f in state.json connect-qr.json relay-config.json \
         secrets/signing_private_key_v5.pem secrets/encryption_private_key_v5.pem; do
    if [ -f "$BASE/$f" ]; then ok "$f exists"; else bad "$f missing"; fi
done

# 2. connect-qr.json points at the right relay
echo
echo "[2] Connect payload integrity"
if [ -f "$BASE/connect-qr.json" ]; then
    relay=$(python3 -c "import json; print(json.load(open('$BASE/connect-qr.json'))['relay']['url'])" 2>/dev/null || echo "")
    if [ "$relay" = "$EXPECTED_RELAY" ]; then
        ok "relay.url = $relay"
    else
        bad "relay.url = $relay (expected $EXPECTED_RELAY)"
    fi
    agent_id=$(python3 -c "import json; print(json.load(open('$BASE/connect-qr.json'))['id'])" 2>/dev/null || echo "")
    [ -n "$agent_id" ] && ok "agent id = $agent_id" || bad "no agent id in connect-qr.json"
fi

# 3. relay-config.json has tokens
echo
echo "[3] Agent registered with relay (tokens present)"
if [ -f "$BASE/relay-config.json" ]; then
    has_access=$(python3 -c "import json; c=json.load(open('$BASE/relay-config.json')); print(bool(c.get('access_token')))" 2>/dev/null)
    has_poll=$(python3 -c "import json; c=json.load(open('$BASE/relay-config.json')); print(bool(c.get('poll_token')))" 2>/dev/null)
    [ "$has_access" = "True" ] && ok "access_token present" || bad "access_token missing — run register_v5.py"
    [ "$has_poll" = "True" ] && ok "poll_token present" || bad "poll_token missing — run register_v5.py"
fi

# 4. Relay reachable
echo
echo "[4] Relay reachability"
http=$(curl -s -o /dev/null -w "%{http_code}" "$EXPECTED_RELAY/api/health" 2>/dev/null || echo "000")
if [ "$http" = "200" ] || [ "$http" = "404" ] || [ "$http" = "400" ]; then
    ok "relay HTTP reachable (got $http)"
else
    bad "relay unreachable (HTTP $http)"
fi

# 5. Is our token accepted? (does not touch the queue)
echo
echo "[5] Token accepted by the relay"
if out=$(bash "$SK/check_token.sh"); then ok "$(printf '%s' "$out" | tail -1)"; else bad "$(printf '%s' "$out" | tail -1)"; fi

# 6. Run one normal cycle (fetch, decrypt, save) and look at what is on disk.
echo
echo "[6] Fetch, decrypt and save"
if [ -f "$BASE/relay-config.json" ]; then
    LOG="${HEALTHSYNC_POLLER_LOG:-$BASE/sync_poller.log}"
    lines=$(cat "$LOG" 2>/dev/null | wc -l)
    if bash "$SK/sync_poller.sh"; then
        warning=$(tail -n +$((lines + 1)) "$LOG" 2>/dev/null | grep "WARN: poll-v5" | tail -1)
        fp=$(python3 -c "import json; print(json.load(open('$BASE/state.json'))['fingerprint'])" 2>/dev/null)
        DATA="${HEALTHSYNC_DATA_DIR:-$BASE/data}"
        count=$(find "$DATA" "$DATA/processed" -maxdepth 1 -name "sync-*.json" 2>/dev/null | wc -l | tr -d ' ')
        # Files alone prove nothing (Local mode writes there too). The proof is the
        # mark left when something is opened with the current keys; before that mark
        # existed, the poller's heartbeat.
        if { [ -n "$fp" ] && grep -qsF "$fp" "$BASE/pending/.last-decrypted"; } ||
           { [ "$BASE/last_drain.json" -nt "$BASE/state.json" ] && grep -qs "decrypted" "$BASE/last_drain.json"; }; then
            ok "data arrives and opens with the current keys ($count day file(s) on disk)"
        elif [ -z "$warning" ]; then
            info "nothing received yet. If the user just synced, wait 30s and re-run."
            info "  → if it stays empty, the app is not sending to this agent (see SKILL.md § 6)."
        fi
        [ -z "$warning" ] || bad "the relay did not answer the fetch, try again later: $warning"
        waiting=$(grep -lsF "${fp:-none}" "$BASE"/pending/retry-* 2>/dev/null | wc -l | tr -d ' ')
        [ "$waiting" -eq 0 ] || bad "$waiting batch(es) could not be opened; kept in $BASE/pending (reason in $LOG)"
    else
        bad "cannot decrypt or renew the token, so nothing was fetched:"
        tail -4 "$LOG" 2>/dev/null | while IFS= read -r line; do info "$line"; done
    fi
fi

echo
echo "================================================================"
echo "  Summary: $PASS pass / $FAIL fail"
echo "================================================================"
[ $FAIL -eq 0 ] && exit 0 || exit 1
