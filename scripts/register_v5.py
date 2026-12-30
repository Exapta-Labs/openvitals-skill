#!/usr/bin/env python3
"""
Open Vitals Register v5 — Register with relay and get transport tokens.

Usage:
    python3 register_v5.py

Reads connect-qr.json, sends it to the relay's /api/register-v5,
receives access_token + poll_token, and saves them to relay-config.json.

After this, poll_and_process_v5.sh can poll the relay for encrypted syncs.

Flow:
    1. connect_qr_v5.py  → generates connect-qr.json (keys + relay URL)
    2. register_v5.py     → registers with relay, gets tokens → relay-config.json
    3. User scans QR/hex  → app also registers and gets its own access_token
    4. poll_and_process_v5.sh → polls relay with poll_token, decrypts, saves
"""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from workspace import IdentityError, current_identity, workspace

BASE_DIR = workspace()
CONNECT_JSON = BASE_DIR / "connect-qr.json"
CONFIG_FILE = BASE_DIR / "relay-config.json"


# The relay knows this id with OTHER keys: retrying will not help, a new pairing
# will. Every other failure (network, 5xx, rate limit) exits 1: try again later.
EXIT_REFUSED = 3


def main():
    os.umask(0o077)  # relay-config.json holds the tokens
    # 1. Read connect payload
    if not CONNECT_JSON.exists():
        print("ERROR: connect-qr.json not found. Run connect_qr_v5.py first.")
        sys.exit(1)

    # Never publish a code that does not match the private key on disk.
    try:
        current_identity(BASE_DIR, publish=True)
    except ImportError:
        print("ERROR: 'cryptography' package required. Install: python3 -m pip install --user cryptography (add --break-system-packages if it answers 'externally-managed-environment')")
        sys.exit(1)
    except (IdentityError, OSError) as e:
        print(f"ERROR: {e}")
        sys.exit(1)

    with open(CONNECT_JSON) as f:
        payload = json.load(f)

    relay_url = payload.get("relay", {}).get("url", "")
    agent_id = payload.get("id", "")
    fingerprint = payload.get("fingerprint", "")

    if not relay_url or not agent_id:
        print("ERROR: connect-qr.json missing relay.url or id")
        sys.exit(1)

    print(f"Agent ID:    {agent_id}")
    print(f"Relay:       {relay_url}")
    print(f"Fingerprint: {fingerprint[:20]}...")

    # 2. Register with relay
    register_url = f"{relay_url.rstrip('/')}/api/register-v5"
    body_json = json.dumps(payload, separators=(",", ":"))

    try:
        proc = subprocess.run(
            [
                "curl", "-s", "-X", "POST", register_url,
                "-H", "Content-Type: application/json",
                "--data-binary", body_json,
            ],
            check=True, capture_output=True, text=True, timeout=20,
        )
        result = json.loads(proc.stdout)
    except subprocess.CalledProcessError as e:
        print(f"ERROR: curl failed (code {e.returncode})")
        print(f"stdout: {e.stdout}")
        print(f"stderr: {e.stderr}")
        sys.exit(1)
    except json.JSONDecodeError:
        print(f"ERROR: invalid JSON from relay: {proc.stdout[:200]}")
        sys.exit(1)
    except Exception as e:
        print(f"ERROR: {e}")
        sys.exit(1)

    access_token = result.get("access_token", "")
    poll_token = result.get("poll_token", "")

    if not access_token or not poll_token:
        print(f"ERROR: unexpected response: {result}")
        if result.get("error") == "id_already_registered":
            sys.exit(EXIT_REFUSED)
        sys.exit(1)

    print(f"Access token: {access_token[:15]}...")
    print(f"Poll token:   {poll_token[:15]}...")

    # 3. Save to relay-config.json
    targets = [CONFIG_FILE]
    # A workspace that has the config but not the keys: its poller reads that copy.
    custom = Path(os.environ.get("HEALTHSYNC_WS") or BASE_DIR) / "relay-config.json"
    if custom != CONFIG_FILE and custom.exists():
        targets.append(custom)
    for target in targets:
        try:
            config = json.loads(target.read_text())
        except (OSError, ValueError):
            config = {}  # missing or damaged: everything it needs is below
        config.update({
            "relay_url": relay_url,
            "id": agent_id,
            "fingerprint": fingerprint,
            "access_token": access_token,
            "poll_token": poll_token,
        })
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=".tmp-")  # 0600
        with os.fdopen(fd, "w") as f:
            json.dump(config, f, indent=2)
        os.replace(tmp, target)

    print(f"\n✅ Saved to {CONFIG_FILE}")

    if os.environ.get("HEALTHSYNC_SKIP_DAEMON"):
        return  # token renewal: the supervisor is already in place

    # Self-install the supervised poller so the USER never runs any commands.
    # Best-effort and idempotent: pairing must still succeed even if supervision
    # can't be set up (unknown OS, no systemd session bus, etc.).
    ensure = Path(__file__).resolve().parent / "ensure_daemon.sh"
    try:
        r = subprocess.run(
            ["bash", str(ensure)], capture_output=True, text=True, timeout=60,
            env={**os.environ, "HEALTHSYNC_WS": str(targets[-1].parent)},
        )
        out = (r.stdout or r.stderr).strip()
        if out:
            print(out)
    except Exception as e:
        print(f"(poller auto-install skipped: {e})")

    print("Pairing complete. Syncs are polled and decrypted automatically.")


if __name__ == "__main__":
    main()
