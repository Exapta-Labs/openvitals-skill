#!/usr/bin/env python3
"""
Open Vitals Key Rotation v5 — Rotate signing + encryption keys WITH continuity.

Usage:
    python3 rotate_v5.py [--yes]

What it does (continuity rotation — same `id`, new keypairs):
    1. Loads state.json (current id + fingerprint + pubkeys) and the CURRENT
       Ed25519 signing private key from secrets/.
    2. Generates a NEW Ed25519 (signing) + X25519 (encryption) keypair.
    3. Computes new_fingerprint = SHA256(newSigRaw || newEncRaw || idUTF8).
    4. Builds a rotation cert and SIGNS it with the OLD signing key, reproducing
       the relay's canonical serialization byte-for-byte (see relay/ROTATION.md).
    5. POSTs the cert to /api/rotate-v5 with Bearer = access_token (from
       relay-config.json).
    6. On success: overwrites the PEMs with the new keys, updates state.json
       (same id, new pubkeys/fingerprint) and connect-qr.json.

IMPORTANT:
    - The relay keeps the SAME transport tokens (access/poll) across rotation,
      so relay-config.json's tokens stay valid — we do NOT re-register.
    - The id NEVER changes. Peers (iOS app) that hold the old fingerprint catch
      up via GET /api/rotation-v5/<id>?since=<old_fp>.

Paths (override base with OPENVITALS_BASE_DIR for testing):
    <base>/state.json
    <base>/relay-config.json
    <base>/connect-qr.json
    <base>/secrets/signing_private_key_v5.pem
    <base>/secrets/encryption_private_key_v5.pem
"""

import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from workspace import (KEY_NAME, ROTATION, SIGN_KEY_NAME, IdentityError, connect_payload, current_identity,
                       read_json, stage_identity, switch_identity, workspace)

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
    )
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey,
    )
    from cryptography.hazmat.primitives import serialization
except ImportError:
    print("ERROR: 'cryptography' package required. Install: python3 -m pip install --user cryptography (add --break-system-packages if it answers 'externally-managed-environment')")
    sys.exit(1)

# Base dir — overridable for disposable test identities.
BASE_DIR = Path(os.environ.get("OPENVITALS_BASE_DIR") or workspace())
STATE_FILE = BASE_DIR / "state.json"
CONFIG_FILE = BASE_DIR / "relay-config.json"
CONNECT_JSON = BASE_DIR / "connect-qr.json"
SIG_KEY_PATH = BASE_DIR / SIGN_KEY_NAME

ASSUME_YES = "--yes" in sys.argv or "-y" in sys.argv


def compute_fingerprint(sig_pub: bytes, enc_pub: bytes, agent_id: str) -> str:
    """SHA-256 hex of sigPubRaw || encPubRaw || idBytes(utf-8). Mirrors relay."""
    return hashlib.sha256(sig_pub + enc_pub + agent_id.encode("utf-8")).hexdigest()


def canonical_signing_bytes(cert: dict) -> bytes:
    """
    Reproduce the relay's canonical signing serialization BYTE-FOR-BYTE.

    Key order is fixed and the `sig_by_prev_sig_key` field is omitted. Python
    dicts preserve insertion order, and json.dumps with separators=(",",":")
    emits no whitespace — matching JSON.stringify of the object literal on the
    relay. See relay/ROTATION.md.
    """
    ordered = {
        "v": cert["v"],
        "id": cert["id"],
        "prev_fingerprint": cert["prev_fingerprint"],
        "new_sig_pub_b64": cert["new_sig_pub_b64"],
        "new_enc_pub_b64": cert["new_enc_pub_b64"],
        "new_fingerprint": cert["new_fingerprint"],
        "ts": cert["ts"],
    }
    return json.dumps(ordered, separators=(",", ":")).encode("utf-8")


def main() -> None:
    # 1. Load state + config.
    if not STATE_FILE.exists():
        print(f"ERROR: {STATE_FILE} not found.")
        sys.exit(1)
    if not CONFIG_FILE.exists():
        print(f"ERROR: {CONFIG_FILE} not found (need access_token).")
        sys.exit(1)
    if not SIG_KEY_PATH.exists():
        print(f"ERROR: {SIG_KEY_PATH} not found (need current signing key).")
        sys.exit(1)

    try:
        state = current_identity(BASE_DIR)
    except IdentityError as e:
        print(f"ERROR: {e}")
        sys.exit(1)
    config = json.loads(CONFIG_FILE.read_text())

    agent_id = state.get("id", "")
    old_fingerprint = state.get("fingerprint", "")
    relay_url = config.get("relay_url", "").rstrip("/")
    access_token = config.get("access_token", "")

    if not agent_id or not old_fingerprint:
        print("ERROR: state.json missing id/fingerprint.")
        sys.exit(1)
    if not relay_url or not access_token:
        print("ERROR: relay-config.json missing relay_url/access_token.")
        sys.exit(1)

    # Sanity: config id should match state id.
    if config.get("id") and config.get("id") != agent_id:
        print(
            f"ERROR: id mismatch state={agent_id} config={config.get('id')}. Aborting."
        )
        sys.exit(1)

    print(f"Agent ID:        {agent_id}")
    print(f"Relay:           {relay_url}")
    print(f"Old fingerprint: {old_fingerprint}")

    if not ASSUME_YES:
        resp = input("\nRotate keys for this identity? [y/N] ").strip().lower()
        if resp != "y":
            print("Aborted.")
            sys.exit(0)

    # 2. Load the CURRENT signing private key (to sign the continuity proof).
    old_sig_priv = serialization.load_pem_private_key(
        SIG_KEY_PATH.read_bytes(), password=None
    )
    if not isinstance(old_sig_priv, Ed25519PrivateKey):
        print("ERROR: current signing key is not Ed25519.")
        sys.exit(1)

    # Cross-check: the loaded key's public part must match state's old fingerprint
    # together with the existing enc pubkey. This catches a stale/mismatched key.
    old_sig_pub_raw = old_sig_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    expected_old_sig_b64 = state.get("sig_pub_b64", "")
    if expected_old_sig_b64 and base64.b64encode(old_sig_pub_raw).decode() != expected_old_sig_b64:
        print("ERROR: signing key on disk does not match state.sig_pub_b64. Aborting.")
        sys.exit(1)

    # 3. Generate NEW keypairs.
    new_sig_priv = Ed25519PrivateKey.generate()
    new_sig_pub_raw = new_sig_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    new_enc_priv = X25519PrivateKey.generate()
    new_enc_pub_raw = new_enc_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )

    new_sig_b64 = base64.b64encode(new_sig_pub_raw).decode()
    new_enc_b64 = base64.b64encode(new_enc_pub_raw).decode()
    new_fingerprint = compute_fingerprint(new_sig_pub_raw, new_enc_pub_raw, agent_id)

    print(f"New fingerprint: {new_fingerprint}")

    # 4. Build cert + sign with OLD signing key over the canonical bytes.
    cert_core = {
        "v": 5,
        "id": agent_id,
        "prev_fingerprint": old_fingerprint,
        "new_sig_pub_b64": new_sig_b64,
        "new_enc_pub_b64": new_enc_b64,
        "new_fingerprint": new_fingerprint,
        "ts": int(time.time()),
    }
    signing_bytes = canonical_signing_bytes(cert_core)
    sig = old_sig_priv.sign(signing_bytes)
    cert = dict(cert_core)
    cert["sig_by_prev_sig_key"] = base64.b64encode(sig).decode()

    # Keep the new keys on disk BEFORE the relay hears of them. If it accepts and
    # its answer is lost, the phone will seal with keys that only exist here;
    # decrypt_sync_v5.py finds them in this folder.
    os.umask(0o077)
    new_state = {**state, "version": 5, "id": agent_id, "fingerprint": new_fingerprint,
                 "sig_pub_b64": new_sig_b64, "enc_pub_b64": new_enc_b64}
    pem = (serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    new_sig_pem, new_enc_pem = new_sig_priv.private_bytes(*pem), new_enc_priv.private_bytes(*pem)
    files = {"state.json": new_state}
    if CONNECT_JSON.exists():
        relay = (read_json(CONNECT_JSON) or {}).get("relay") or {"url": relay_url}
        files["connect-qr.json"] = connect_payload(new_state, relay)
    unconfirmed = stage_identity(BASE_DIR, ROTATION, {SIGN_KEY_NAME: new_sig_pem, KEY_NAME: new_enc_pem}, files)

    # 5. POST to /api/rotate-v5.
    rotate_url = f"{relay_url}/api/rotate-v5"
    body_json = json.dumps(cert, separators=(",", ":"))
    try:
        proc = subprocess.run(
            [
                "curl", "-s", "-X", "POST", rotate_url,
                "-H", "Content-Type: application/json",
                "-H", f"Authorization: Bearer {access_token}",
                "--data-binary", body_json,
            ],
            check=True, capture_output=True, text=True, timeout=20,
        )
        result = json.loads(proc.stdout)
    except (subprocess.SubprocessError, ValueError) as e:
        print(f"ERROR: no usable answer from the relay ({type(e).__name__}). It may or may not have rotated.")
        print(f"Both sets of keys are kept; the new ones are in {unconfirmed}")
        print("Whatever the phone sends can be opened either way. If new data stops arriving, see SKILL.md Step 2.-1.")
        sys.exit(1)

    if result.get("status") != "ok" or result.get("new_fingerprint") != new_fingerprint:
        print(f"ERROR: rotation rejected by relay: {result}")
        if result.get("error") in ("bad_request", "rate_limited"):
            shutil.rmtree(unconfirmed)  # refused before any change: nobody will ever use these keys
        else:
            print(f"The new keys are kept in {unconfirmed}, in case it did rotate.")
        sys.exit(1)

    print(f"\n✅ Relay accepted rotation. new_fingerprint={result['new_fingerprint']}")

    # 6. Persist new keys + state. Write keys ONLY after the relay accepted, so a
    #    rejected rotation never strands us with keys the relay doesn't know.
    #    The old keys are copied first: envelopes sealed with them are on their way.
    #    An interrupted switch is finished by the next script that runs.
    switch_identity(BASE_DIR, unconfirmed)

    print(f"Updated: {STATE_FILE}")
    print(f"Updated: {CONFIG_FILE}")
    if CONNECT_JSON.exists():
        print(f"Updated: {CONNECT_JSON}")
    print("Rotated PEMs written to secrets/.")
    print(
        "\nThe iOS app catches up via "
        f"GET {relay_url}/api/rotation-v5/{agent_id}?since={old_fingerprint}"
    )


if __name__ == "__main__":
    main()
