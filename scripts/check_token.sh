#!/usr/bin/env bash
# Open Vitals — is the stored pairing still accepted by the relay?
#
# Safe to run at any time: it never fetches envelopes and never deletes or
# changes keys. If the tokens are dead it asks for new ones with the SAME
# identity, so the paired phone does not notice.
#
# How it asks: POST /api/v5-apns with an empty body. The relay checks the token
# first (401 = dead) and only then refuses the empty body (400 = token alive).
# That route never touches the queue. /api/poll-v5 does: do not use it to probe.
# The access token and the poll token are issued and replaced together, so the
# answer holds for both.
#
# Exit codes:
#   0  pairing valid (or tokens renewed)
#   1  could not tell: no network, relay error, rate limit. Try again later.
#   2  this machine is not paired yet
#   3  the relay refuses this identity: a new pairing is needed
set -uo pipefail

SK="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="${HEALTHSYNC_PYTHON:-python3}"
WS="${HEALTHSYNC_WS:-$HOME/.openclaw/workspace/healthsync-server}"
[ -f "$WS/connect-qr.json" ] || WS="$HOME/.openclaw/workspace/healthsync-server"

if [ ! -f "$WS/connect-qr.json" ]; then
  echo "Not paired yet: no connect-qr.json in $WS (if the workspace was moved, set HEALTHSYNC_WS)"
  exit 2
fi
# With no config at all this is the first registration, which also installs the job.
SKIP=1; [ -f "$WS/relay-config.json" ] || SKIP=""

cfg() { "$PY" -c 'import json,sys; print(json.load(open(sys.argv[1])).get(sys.argv[2],""))' "$WS/relay-config.json" "$1" 2>/dev/null; }
RELAY="$(cfg relay_url)"
TOKEN="$(cfg access_token)"

if [ -z "$RELAY" ] || [ -z "$TOKEN" ]; then
  HTTP=401   # missing or damaged config: new tokens repair it
else
  HTTP=$(curl -s -o /dev/null -w "%{http_code}" --max-time 15 -X POST "${RELAY%/}/api/v5-apns" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{}')
fi

case "$HTTP" in
  400)
    echo "Pairing valid."
    exit 0
    ;;
  401)
    echo "No valid token. Asking for new tokens with the same identity..."
    OUT=$(HEALTHSYNC_SKIP_DAEMON=$SKIP "$PY" "$SK/register_v5.py" 2>&1)
    RC=$?
    if [ "$RC" -eq 0 ]; then
      echo "Tokens renewed. The paired phone does not need to do anything."
      exit 0
    fi
    printf '%s\n' "$OUT" | tail -3
    if [ "$RC" -eq 3 ]; then
      echo "The relay has this id with other keys. A new pairing is needed. Nothing was deleted here."
      exit 3
    fi
    echo "Could not renew now. Keys are untouched: try again later, do not pair again because of this."
    exit 1
    ;;
  *)
    echo "Could not tell (HTTP $HTTP). Keys are untouched: try again later, do not pair again because of this."
    exit 1
    ;;
esac
