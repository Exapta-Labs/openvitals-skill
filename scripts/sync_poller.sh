#!/bin/bash
# Open Vitals — robust relay poller daemon (agent side).
#
# Polls /api/poll-v5, decrypts new HealthKit syncs into the agent workspace,
# and self-heals stale transport tokens (silent re-register keeping the same
# identity, per SKILL.md Step 2.-1) so the user never has to re-pair manually
# when the relay rotates RELAY_SECRET / tokens expire.
#
# WHY this exists: the server.cjs only RECEIVES direct LAN pushes; nothing
# polled the relay queue on a schedule, so remote syncs sat unconsumed and the
# agent appeared to "stop syncing" until a manual poll. This daemon closes that
# gap. Install it with launchd (see launchd/com.openvitals.sync-poller.plist)
# to run every ~5 min.
#
# Workspace is configurable via HEALTHSYNC_WS (defaults to the OpenClaw path).
set -uo pipefail

SK="$(cd "$(dirname "$0")" && pwd)"                                   # this scripts/ dir
WS="${HEALTHSYNC_WS:-$HOME/.openclaw/workspace/healthsync-server}"    # agent workspace
CFG="$WS/relay-config.json"
LOG="${HEALTHSYNC_POLLER_LOG:-$WS/sync_poller.log}"
PY="${HEALTHSYNC_PYTHON:-python3}"
umask 077   # log, heartbeat and data are private to this user

log() { printf '%s %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOG"; }

[ -f "$CFG" ] || { log "FATAL: $CFG missing — not paired, or the workspace moved (HEALTHSYNC_WS). Run scripts/check_token.sh"; exit 1; }
load_cfg() {
  RELAY=$("$PY" -c "import json;print(json.load(open('$CFG'))['relay_url'])" 2>/dev/null)
  POLL_TOKEN=$("$PY" -c "import json;print(json.load(open('$CFG'))['poll_token'])" 2>/dev/null)
}
load_cfg

## CRITICAL: /api/poll-v5 is DESTRUCTIVE. Each 200 response consumes up to 10
## items and the relay deletes them server-side. So:
##   1. never poll before knowing that we can decrypt and save (--check);
##   2. never make a throwaway poll just to "probe" the status;
##   3. the body goes straight to pending/ and leaves it only after what it
##      had is saved. What cannot be opened stays there and is retried.
if ! PENDING=$("$PY" "$SK/decrypt_sync_v5.py" --check 2>>"$LOG"); then
  log "ERROR: cannot decrypt on this machine (reason above). NOT polling: envelopes wait on the relay for up to 24 h"
  exit 1
fi
BODY="$(mktemp "$PENDING/fetch.XXXXXX")" || { log "ERROR: cannot write in $PENDING, not polling"; exit 1; }

poll_call() {
  # writes the response body to $BODY, prints the HTTP status code
  # -N: what has arrived is on disk at once, even if this process is killed
  curl -s -N -o "$BODY" -w "%{http_code}" -m 25 -H "Authorization: Bearer $POLL_TOKEN" "$RELAY/api/poll-v5" 2>/dev/null
}

# A damaged config (no address or token) is repaired like a dead token.
if [ -n "$RELAY" ] && [ -n "$POLL_TOKEN" ]; then HTTP=$(poll_call); else HTTP=401; fi

# Self-heal a stale token. Auth is checked BEFORE the relay consumes anything,
# so a 401/403/404 never costs data. Re-register (keeps identity) and retry once.
if [ "$HTTP" = "401" ] || [ "$HTTP" = "403" ] || [ "$HTTP" = "404" ]; then
  log "stale poll token (HTTP $HTTP), silent re-register (keeps identity, Step 2.-1)"
  # Do not reinstall the supervisor from here: on macOS that unloads this very
  # job, which kills the cycle before it polls.
  if HEALTHSYNC_SKIP_DAEMON=1 "$PY" "$SK/register_v5.py" >> "$LOG" 2>&1; then
    load_cfg
    HTTP=$(poll_call)
    log "re-register done, poll-v5 now HTTP $HTTP"
  else
    log "ERROR: silent re-register failed, will try again next cycle (keys untouched). If it persists: scripts/check_token.sh"
    rm -f "$BODY"
    exit 1
  fi
fi

if [ "$HTTP" = "200" ]; then
  # Complete: give it its final name.
  mv "$BODY" "$PENDING/poll-$(date -u +%Y-%m-%dT%H-%M-%SZ)-$$.json"
else
  log "WARN: poll-v5 HTTP $HTTP (not 200), nothing fetched this cycle"
  rm -f "$BODY"
fi

# Process it together with anything left from earlier cycles. One poison item
# can't choke the rest of the batch.
OUT=$("$PY" "$SK/decrypt_sync_v5.py" --pending 2>&1)
RC=$?

# Heartbeat: record the last cycle that actually drained items, so an operator
# can confirm from the AGENT side that draining works (the relay
# /api/admin/health-v5 endpoint shows the same thing from the OUTSIDE).
case "$OUT" in *"Total:"*)
  printf '{"at":"%s","result":%s}\n' "$(date -u +%FT%TZ)" \
    "$(printf '%s' "$OUT" | "$PY" -c 'import json,sys; print(json.dumps(sys.stdin.read().strip()))' 2>/dev/null || echo '""')" \
    > "$WS/last_drain.json" 2>/dev/null || true
;; esac

# Exit 4: a file in pending/ could not be emptied. The next cycle fetches all the
# same: the relay drops what waits over 24 h, so stopping because of one bad file
# would lose good days. The failure stays visible in the exit code and the log.
case "$RC" in
  0) case "$OUT" in *"No syncs"*) : ;; *) log "polled: $OUT" ;; esac ;;   # idle: don't spam the log
  4) [ "$(tail -1 "$LOG" 2>/dev/null | cut -c21-)" = "$OUT" ] || log "$OUT" ;;   # said once, not every cycle
  *) log "ERROR rc=$RC: $OUT"; exit 1 ;;
esac
exit "$RC"
