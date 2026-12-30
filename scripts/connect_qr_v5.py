#!/usr/bin/env python3
"""
Open Vitals Connect — Single QR code for E2E + relay setup.

Usage:
    python3 connect_qr_v5.py [--force]

Generates a QR code that the iOS app scans to configure:
    - E2E encryption (Ed25519 signing + X25519 encryption public keys)
    - Relay URL for cloud sync

One scan = fully connected. No 6-digit codes, no pair_id, no two steps.

Output:
    ~/.openclaw/workspace/healthsync-server/connect-qr.json
    ~/.openclaw/workspace/healthsync-server/connect-qr.png
"""

import base64
import json
import os
import secrets
import shutil
import subprocess
import sys

from workspace import (KEY_NAME, NEW, SIGN_KEY_NAME, IdentityError, connect_payload, current_identity,
                       fingerprint_of, stage_identity, switch_identity, workspace, write_file)

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives import serialization
except ImportError:
    print("ERROR: 'cryptography' package required. Install: python3 -m pip install --user cryptography (add --break-system-packages if it answers 'externally-managed-environment')")
    sys.exit(1)

# Paths
BASE_DIR = workspace()
CONNECT_JSON = BASE_DIR / "connect-qr.json"
CONNECT_PNG = BASE_DIR / "connect-qr.png"

# Config
EXPECTED_RELAY = "https://healthsync.hal9000bot.com"
RELAY_URL = os.environ.get("HEALTHSYNC_RELAY_URL", EXPECTED_RELAY)
FORCE = "--force" in sys.argv

if RELAY_URL != EXPECTED_RELAY:
    print("=" * 70)
    print("⚠️  WARNING: HEALTHSYNC_RELAY_URL env var overrides default relay.")
    print(f"   default  : {EXPECTED_RELAY}")
    print(f"   override : {RELAY_URL}")
    print("   If this is unintentional: unset HEALTHSYNC_RELAY_URL and re-run.")
    print("=" * 70)
    print()


def generate_id() -> str:
    return f"ahs_{secrets.token_urlsafe(16)}"


def new_identity() -> dict:
    """New Ed25519 + X25519 keypairs, put into use together with their connect payload."""
    pems, public = {}, []
    for name, private in ((SIGN_KEY_NAME, Ed25519PrivateKey.generate()), (KEY_NAME, X25519PrivateKey.generate())):
        pems[name] = private.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        public.append(base64.b64encode(private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode())
    agent_id = generate_id()
    identity = {"version": 5, "id": agent_id, "fingerprint": fingerprint_of(*public, agent_id),
                "sig_pub_b64": public[0], "enc_pub_b64": public[1]}
    switch_identity(BASE_DIR, stage_identity(BASE_DIR, NEW, pems, {
        "connect-qr.json": connect_payload(identity, {"url": RELAY_URL}), "state.json": identity}))
    return identity


def generate_qr(json_str: str) -> bool:
    if shutil.which("qrencode"):
        subprocess.run(
            ["qrencode", "-o", str(CONNECT_PNG), "-s", "8", "-m", "2", "-l", "L", json_str],
            check=True,
        )
        return True
    return False


def main():
    os.umask(0o077)
    # Reuse existing keys if available. This also settles a change of keys that
    # was interrupted, so the code below always matches the private key on disk.
    try:
        identity = current_identity(BASE_DIR, publish=True)
    except IdentityError as e:
        if not FORCE:
            print(f"ERROR: {e}")
            sys.exit(1)
        identity = None
    if identity and not FORCE:
        print(f"Reusing existing keys for: {identity['id']}")
    else:
        identity = new_identity()
        print(f"Generated new keys for: {identity['id']}")

    # Connect payload — single QR, E2E + relay. Pretty for the file, compact for the QR
    payload = connect_payload(identity, {"url": RELAY_URL})
    write_file(CONNECT_JSON, json.dumps(payload, indent=2))
    compact = json.dumps(payload, separators=(",", ":"))

    # Generate QR
    if generate_qr(compact):
        print(f"QR PNG:       {CONNECT_PNG}")
    else:
        print("QR:           qrencode not found")
        print("  macOS:      brew install qrencode")
        print("  Debian:     sudo apt-get install -y qrencode")

    print(f"JSON:         {CONNECT_JSON}")
    print(f"ID:           {identity['id']}")
    print(f"Relay:        {RELAY_URL}")
    print(f"Fingerprint:  {identity['fingerprint']}")
    print()
    print("User: open app → Connect → scan QR")
    print("⚠️  Never share private keys from secrets/")


if __name__ == "__main__":
    main()
