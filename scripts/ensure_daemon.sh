#!/usr/bin/env bash
# Open Vitals — self-install the supervised sync poller. IDEMPOTENT.
#
# The whole point: the USER never runs install commands. Pairing
# (register_v5.py) calls this automatically, and it sets up the OS supervisor
# (launchd on macOS, systemd-user on Linux) to run scripts/sync_poller.sh on a
# schedule, surviving crashes and reboots. Safe to call on every pair/re-pair:
# it just re-asserts the desired state.
#
# It NEVER fails the caller: if no supervisor is available (unknown OS, no
# systemd, etc.) it logs a hint and exits 0, so pairing still succeeds.
set -uo pipefail

SK="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"            # this scripts/ dir
POLLER="$SK/sync_poller.sh"
LABEL="com.openvitals.sync-poller"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
UD="$HOME/.config/systemd/user"
INTERVAL_SEC="${HEALTHSYNC_POLL_INTERVAL:-300}"
say() { printf 'ensure_daemon: %s\n' "$*"; }
xml() { printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'; }

own_cron() { crontab -l 2>/dev/null | grep -q "# $LABEL"; }

# The value that setting $1 has in the job as it is installed now, if any.
job_setting() {
  local v=""
  if [ "$(uname -s)" = Darwin ]; then
    v=$(/usr/libexec/PlistBuddy -c "Print :EnvironmentVariables:$1" "$PLIST" 2>/dev/null) || v=""
  else
    if own_cron; then  # the active one: systemd removes it when it takes over
      v=$(crontab -l 2>/dev/null | grep "# $LABEL" | sed -n "s/.*$1='\([^']*\)'.*/\1/p" | head -1)
    else
      v=$(sed -n "s/^Environment=\"\{0,1\}$1=\([^\"]*\)\"\{0,1\}\$/\1/p" "$UD/$LABEL.service" 2>/dev/null | head -1)
    fi
  fi
  printf '%s' "$v"
}

# Settings given now, or else the ones the job already has: running this again
# (or pairing again) must not erase them.
PY_SET="${HEALTHSYNC_PYTHON:-$(job_setting HEALTHSYNC_PYTHON)}"
DATA_SET="${HEALTHSYNC_DATA_DIR:-$(job_setting HEALTHSYNC_DATA_DIR)}"
WS="${HEALTHSYNC_WS:-}"
if [ -z "$WS" ]; then
  WS="$(job_setting HEALTHSYNC_WS)"
  [ -f "$WS/relay-config.json" ] || WS="$HOME/.openclaw/workspace/healthsync-server"
fi

mkdir -p "$WS" 2>/dev/null || true
installed=""   # which supervisor got set up (launchd|systemd-user|cron); empty = none

case "$(uname -s)" in
  Darwin)
    EXTRA=""
    [ -z "$PY_SET" ] || EXTRA="$EXTRA
    <key>HEALTHSYNC_PYTHON</key><string>$(xml "$PY_SET")</string>"
    [ -z "$DATA_SET" ] || EXTRA="$EXTRA
    <key>HEALTHSYNC_DATA_DIR</key><string>$(xml "$DATA_SET")</string>"
    mkdir -p "$HOME/Library/LaunchAgents"
    cat > "$PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array><string>/bin/bash</string><string>$(xml "$POLLER")</string></array>
  <key>StartInterval</key><integer>$INTERVAL_SEC</integer>
  <key>RunAtLoad</key><true/>
  <key>EnvironmentVariables</key>
  <dict>
    <key>HOME</key><string>$(xml "$HOME")</string>
    <key>HEALTHSYNC_WS</key><string>$(xml "$WS")</string>
    <key>PATH</key><string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string>$EXTRA
  </dict>
  <key>StandardOutPath</key><string>$(xml "$WS")/sync_poller.out.log</string>
  <key>StandardErrorPath</key><string>$(xml "$WS")/sync_poller.err.log</string>
</dict>
</plist>
PLIST
    # Idempotent reload: bootout if already loaded, then bootstrap.
    launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
    if launchctl bootstrap "gui/$(id -u)" "$PLIST" 2>/dev/null; then
      installed="launchd"
      say "launchd agent installed and started ($LABEL, every ${INTERVAL_SEC}s)"
    else
      # Older macOS fallback
      if launchctl load -w "$PLIST" 2>/dev/null; then
        installed="launchd"
        say "launchd agent loaded ($LABEL)"
      else
        say "WARN: could not load launchd agent; poller still runnable via $POLLER"
      fi
    fi
    ;;

  Linux)
    # Headless VPS reality: `systemctl --user` needs a login D-Bus session that
    # does NOT exist over a plain SSH/automation context, so it silently no-ops
    # and nothing ends up supervising the poller (this was the recurring "sync
    # stops and never comes back" bug). So we try systemd-user with the runtime
    # dir + linger fixed up FIRST, and fall back to cron — which needs no session
    # bus, works as any user (incl. root), and survives reboots.
    installed=""

    # Give `systemctl --user` a fighting chance on a headless box:
    #  - a runtime dir so it can find the user bus
    #  - linger enabled BEFORE we call --user (chicken-and-egg otherwise)
    : "${XDG_RUNTIME_DIR:=/run/user/$(id -u)}"
    export XDG_RUNTIME_DIR
    loginctl enable-linger "${USER:-$(id -un)}" 2>/dev/null || true

    # Without linger a user timer stops at logout. If cron already does the job
    # around the clock, keep cron.
    linger="$(loginctl show-user "${USER:-$(id -un)}" -p Linger 2>/dev/null || true)"
    if own_cron && [ "$linger" != "Linger=yes" ]; then
      say "cron keeps the job (a user timer would stop at logout)"
    elif command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1; then
      mkdir -p "$UD"
      EXTRA=""
      [ -z "$PY_SET" ] || EXTRA="$EXTRA
Environment=\"HEALTHSYNC_PYTHON=$PY_SET\""
      [ -z "$DATA_SET" ] || EXTRA="$EXTRA
Environment=\"HEALTHSYNC_DATA_DIR=$DATA_SET\""
      cat > "$UD/$LABEL.service" <<UNIT
[Unit]
Description=Open Vitals relay sync poller (one cycle)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/bin/bash $POLLER
Environment="HEALTHSYNC_WS=$WS"$EXTRA
TimeoutStartSec=90
UNIT
      cat > "$UD/$LABEL.timer" <<UNIT
[Unit]
Description=Open Vitals sync poller schedule

[Timer]
OnBootSec=1min
OnUnitActiveSec=${INTERVAL_SEC}s
Persistent=true
Unit=$LABEL.service

[Install]
WantedBy=timers.target
UNIT
      systemctl --user daemon-reload 2>/dev/null || true
      if systemctl --user enable --now "$LABEL.timer" 2>/dev/null; then
        installed="systemd-user"
        say "systemd-user timer installed and started ($LABEL.timer, every ${INTERVAL_SEC}s)"
        # It takes over from the cron fallback of an earlier run without a session.
        if own_cron; then
          crontab -l 2>/dev/null | grep -v "# $LABEL" | crontab - 2>/dev/null && say "cron entry removed"
        fi
        # Older instructions installed the same job by hand under another name.
        # Now that ours runs, turn that one off, but only if it is the same job,
        # with no setting of its own (a Python in a venv, another data folder...).
        OLD="openvitals-sync-poller"
        old_unit="$(systemctl --user cat "$OLD.service" 2>/dev/null || true)"
        if printf '%s\n' "$old_unit" | grep -qxF "ExecStart=/bin/bash $POLLER" &&
           printf '%s\n' "$old_unit" | grep -qxF "Environment=HEALTHSYNC_WS=$WS" &&
           [ "$(printf '%s\n' "$old_unit" | grep -c "^Environment")" -eq 1 ]; then
          systemctl --user disable --now "$OLD.timer" 2>/dev/null || true
          say "replaces the older $OLD.timer (same job, now disabled)"
        elif [ -n "$old_unit" ]; then
          say "NOTE: $OLD.timer also exists with other settings. Left as is; two pollers would share the queue."
        fi
      fi
    fi

    # Fallback: cron. No session bus needed, works headless, survives reboot.
    if [ -z "$installed" ] && command -v crontab >/dev/null 2>&1; then
      mins=$(( INTERVAL_SEC / 60 )); [ "$mins" -lt 1 ] && mins=1
      CRONLOG="$WS/sync_poller.cron.log"
      EXTRA=""
      [ -z "$PY_SET" ] || EXTRA="$EXTRA HEALTHSYNC_PYTHON='$PY_SET'"
      [ -z "$DATA_SET" ] || EXTRA="$EXTRA HEALTHSYNC_DATA_DIR='$DATA_SET'"
      # Interval line + an @reboot catch-up, both tagged so we can replace them idempotently.
      interval_line="*/$mins * * * * HEALTHSYNC_WS='$WS' XDG_RUNTIME_DIR='$XDG_RUNTIME_DIR'$EXTRA /bin/bash '$POLLER' >> '$CRONLOG' 2>&1 # $LABEL"
      reboot_line="@reboot HEALTHSYNC_WS='$WS'$EXTRA /bin/bash '$POLLER' >> '$CRONLOG' 2>&1 # $LABEL"
      if { crontab -l 2>/dev/null | grep -v "# $LABEL"; printf '%s\n%s\n' "$interval_line" "$reboot_line"; } | crontab - 2>/dev/null; then
        installed="cron"
        say "cron entry installed (every ${mins}min + @reboot) — headless-safe fallback"
      else
        say "WARN: crontab present but could not install entry"
      fi
    fi

    if [ -z "$installed" ]; then
      say "WARN: no supervisor available (no systemd-user bus, no cron). Run '$POLLER' from your scheduler."
    fi
    ;;

  *)
    say "WARN: unsupported OS '$(uname -s)'. Run '$POLLER' from your scheduler."
    ;;
esac

# Diagnosis marker: lets any future session see, without guesswork, whether the poller is actually supervised and by what.
printf '{"os":"%s","supervisor":"%s","poller":"%s","interval_sec":%s}\n' \
  "$(uname -s)" "${installed:-none}" "$POLLER" "$INTERVAL_SEC" \
  > "$WS/daemon_state.json" 2>/dev/null || true

if [ -z "$installed" ]; then
  say "RESULT: NO supervisor active — poller will NOT stay alive. See $WS/daemon_state.json"
else
  say "RESULT: supervised by $installed."
fi
exit 0
