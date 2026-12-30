#!/usr/bin/env python3
"""
Open Vitals E2E v5 — Decrypt sync payload from iOS app.

Usage:
    # From file:
    python3 decrypt_sync_v5.py envelope.json

    # From stdin:
    cat envelope.json | python3 decrypt_sync_v5.py

    # From relay poll (pipe). The body is written to pending/ before anything else:
    curl -s .../api/poll-v5 -H "Authorization: Bearer <poll_token>" | python3 decrypt_sync_v5.py --poll

    # Used by the pollers:
    python3 decrypt_sync_v5.py --check      # can we decrypt and save? prints the pending/ folder
    python3 decrypt_sync_v5.py --pending    # process every body waiting in pending/

A poll deletes what it returns from the relay, so the body on disk is the only
copy. Whatever cannot be decrypted or saved stays in pending/ (still encrypted)
and is tried again on the next cycle.

Envelope format (from app):
{
    "v": 5,
    "id": "ahs_...",
    "fingerprint": "...",
    "alg": "X25519-ChaCha20Poly1305",
    "epk": "<base64 ephemeral X25519 pubkey>",
    "nonce": "<base64 12-byte nonce>",
    "ciphertext": "<base64 ciphertext+tag>"
}

Crypto:
    1. X25519 key agreement: shared_secret = ECDH(our_private, epk)
    2. HKDF-SHA256: key = HKDF(shared_secret, salt="HealthSync-E2E-v5", info=UTF8(id), length=32)
    3. ChaCha20-Poly1305 decrypt(key, nonce, ciphertext, aad=None)

HKDF contract (matches iOS CryptoBox.swift):
    - salt = UTF8("HealthSync-E2E-v5")  (fixed literal)
    - info = UTF8(agent_id)              (the id from QR/state)
    - length = 32 bytes
    - AAD = nil
"""

import base64
import fcntl
import json
import os
import re
import shutil
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from workspace import (BACKUP_PREFIX, KEY_NAME, IdentityError, current_identity, public_keys,
                       read_identity, workspace, write_file)

try:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    from cryptography.hazmat.primitives import hashes, serialization
except ImportError:
    X25519PrivateKey = None  # reported by require_crypto(), after a piped body is safe on disk

# Paths
BASE_DIR = workspace()
STATE_FILE = BASE_DIR / "state.json"
DATA_DIR = Path(os.environ.get("HEALTHSYNC_DATA_DIR") or BASE_DIR / "data")
PENDING_DIR = BASE_DIR / "pending"
PRIVATE_KEY_FILE = BASE_DIR / KEY_NAME

# A fetch.* file older than this belongs to a cycle that died, not to a download in progress.
STALE_FETCH_SEC = 120

# Free space required before a poll. The relay refuses a send over 256 KB and a
# poll returns up to 10 of them: 2.5 MB. On disk that is the body, the decrypted
# files (indented, so up to a few times larger) and what is kept for a retry.
MIN_FREE_BYTES = 16 * 1024 * 1024

# Exit code of --pending and --poll when a file in pending/ could not be emptied.
EXIT_STUCK = 4

# HKDF constants — MUST match iOS app (CryptoBox.swift) exactly
# salt = UTF8("HealthSync-E2E-v5")  (fixed literal)
# info = UTF8(id)                    (the peer/agent id from QR)
# AAD = None
HKDF_SALT = b"HealthSync-E2E-v5"
HKDF_LENGTH = 32


def require_crypto():
    if X25519PrivateKey is None:
        print("ERROR: 'cryptography' package required by " + sys.executable, file=sys.stderr)
        print("Install: python3 -m pip install --user cryptography", file=sys.stderr)
        print("(add --break-system-packages if it answers 'externally-managed-environment')", file=sys.stderr)
        sys.exit(1)


def load_identity():
    """Our private key and the identity it belongs to (id, fingerprint)."""
    require_crypto()
    state = current_identity(BASE_DIR)
    if state is None:
        raise IdentityError(f"there is no identity in {BASE_DIR}. "
                            "If this machine was never paired, see SKILL.md Step 2.")
    private_key = serialization.load_pem_private_key(PRIVATE_KEY_FILE.read_bytes(), password=None)
    if not isinstance(private_key, X25519PrivateKey):
        raise IdentityError("the key is not X25519")
    return private_key, state


def identity_for(envelope: dict, private_key, state: dict):
    """
    The current identity, or the replaced one this envelope was sealed for: it
    may have been on its way when the keys changed (rotation or new pairing).
    """
    wanted = (envelope.get("id"), envelope.get("fingerprint"))
    if wanted != (state.get("id"), state.get("fingerprint")):
        for folder in sorted(BASE_DIR.glob(BACKUP_PREFIX + "*"), reverse=True):
            try:
                old = read_identity(folder)
                if (old and wanted == (old["id"], old["fingerprint"])
                        and old["enc_pub_b64"] in (None, public_keys(folder)["enc_pub_b64"])):
                    return serialization.load_pem_private_key((folder / KEY_NAME).read_bytes(), password=None), old
            except (OSError, ValueError):
                continue
    return private_key, state


def derive_key(shared_secret: bytes, agent_id: str) -> bytes:
    """
    Derive symmetric key via HKDF-SHA256.

    Matches iOS CryptoBox.swift:
      salt = UTF8("HealthSync-E2E-v5")   (fixed literal)
      info = UTF8(agent_id)               (the id from QR/state)
      length = 32 bytes
    """
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=HKDF_LENGTH,
        salt=HKDF_SALT,
        info=agent_id.encode("utf-8"),
    )
    return hkdf.derive(shared_secret)


def decrypt_envelope(envelope: dict, private_key: "X25519PrivateKey", state: dict) -> bytes:
    """Decrypt a single E2E v5 envelope. Returns plaintext bytes."""

    # Validate version
    if envelope.get("v") != 5:
        raise ValueError(f"Unsupported version: {envelope.get('v')}")

    # Validate algorithm
    alg = envelope.get("alg", "")
    if alg != "X25519-ChaCha20Poly1305":
        raise ValueError(f"Unsupported algorithm: {alg}")

    # Validate ID matches
    env_id = envelope.get("id", "")
    local_id = state.get("id", "")
    if env_id != local_id:
        raise ValueError(f"ID mismatch: envelope={env_id}, local={local_id}")

    # Validate fingerprint
    env_fp = envelope.get("fingerprint", "")
    local_fp = state.get("fingerprint", "")
    if env_fp != local_fp:
        raise ValueError(f"Fingerprint mismatch")

    # Decode fields
    epk_bytes = base64.b64decode(envelope["epk"])
    nonce = base64.b64decode(envelope["nonce"])
    ciphertext = base64.b64decode(envelope["ciphertext"])

    # Key agreement
    ephemeral_pub = X25519PublicKey.from_public_bytes(epk_bytes)
    shared_secret = private_key.exchange(ephemeral_pub)

    # Derive symmetric key (using agent id, not fingerprint)
    key = derive_key(shared_secret, env_id)

    # Decrypt (ChaCha20-Poly1305 — tag is appended to ciphertext)
    aead = ChaCha20Poly1305(key)
    plaintext = aead.decrypt(nonce, ciphertext, None)

    return plaintext


def new_path(folder: Path, prefix: str) -> Path:
    """A timestamped name that is not taken yet."""
    folder.mkdir(parents=True, exist_ok=True)
    while True:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H-%M-%S-%fZ")
        path = folder / f"{prefix}-{ts}.json"
        if not path.exists():
            return path


def save_sync(plaintext: bytes):
    """Save decrypted sync to data directory."""
    data = json.loads(plaintext)  # validate it's valid JSON
    filepath = new_path(DATA_DIR, "sync")
    write_file(filepath, json.dumps(data, indent=2))
    return filepath, data


def process_syncs(syncs: list, private_key: "X25519PrivateKey", state: dict, label: str = "Sync"):
    """Decrypt and save. Returns (how many were saved, the syncs that were not)."""
    count, failed = 0, []
    for i, sync in enumerate(syncs):
        sync_data = sync.get("data", sync) if isinstance(sync, dict) else sync
        bad = []
        for j, env in enumerate(_extract_envelopes(sync_data)):
            try:
                if not isinstance(env, dict):
                    raise ValueError("not a complete envelope (was the answer cut?). "
                                     "If days are missing, send them again with Sync History in the app")
                encrypted = "epk" in env
                plaintext = (decrypt_envelope(env, *identity_for(env, private_key, state))
                             if encrypted else json.dumps(env).encode())
                filepath, data = save_sync(plaintext)
            except Exception as e:
                bad.append(env)
                print(f"{label} {i+1}.{j+1}: FAILED — {type(e).__name__}: {e}", file=sys.stderr)
                continue
            count += 1  # saved: nothing below may send it back to pending/
            day = data.get("day", "?") if isinstance(data, dict) else "?"
            print(f"{label} {i+1}.{j+1}: {'decrypted' if encrypted else 'plaintext'} → {filepath} (day: {day})")
            if encrypted and env.get("fingerprint") == state.get("fingerprint"):
                # Proof, for check_pairing.sh, that the current pairing works end to end.
                (PENDING_DIR / ".last-decrypted").write_text(str(state.get("fingerprint")))
        if bad:
            failed.append({**sync, "data": {"envelopes": bad}} if isinstance(sync, dict) else sync)
    return count, failed


def read_syncs(raw: bytes):
    """
    The syncs in a poll answer, or None if this is no such thing. From an answer
    cut in the middle, every complete envelope, plus the broken rest as a string.
    """
    text = raw.decode("utf-8", "replace")
    try:
        answer = json.loads(text)
        syncs = answer.get("syncs") if isinstance(answer, dict) else answer
        if not isinstance(syncs, list):
            return None
    except (ValueError, RecursionError):
        start = text.find("[", text.find('"syncs"'))
        if '"syncs"' not in text or start < 0:
            return None
        syncs, rest = [], text[start + 1:].lstrip(", \r\n\t")
        while not rest.startswith("]"):  # the end of the list: nothing is missing
            try:
                sync, end = json.JSONDecoder().raw_decode(rest)
            except (ValueError, RecursionError):
                syncs.append(rest)
                break
            syncs.append(sync)
            rest = rest[end:].lstrip(", \r\n\t")

    whole = []
    for sync in syncs:
        if isinstance(sync, str):  # broken, now or in an earlier cycle
            envelopes, sync = salvage(sync)
            if envelopes:
                whole.append({"data": {"envelopes": envelopes}})
        whole.append(sync)
    return whole


def salvage(text: str):
    """The complete envelopes inside broken JSON, and the text without them."""
    envelopes, rest, pos = [], [], 0
    for brace in re.finditer(r"\{", text):
        if brace.start() < pos:
            continue
        try:
            found, end = json.JSONDecoder().raw_decode(text, brace.start())
        except (ValueError, RecursionError):
            continue
        if isinstance(found, dict) and "epk" in found:
            envelopes.append(found)
            rest.append(text[pos:brace.start()])
            pos = end
    return envelopes, "".join(rest) + text[pos:]


def process_file(path: Path, private_key: "X25519PrivateKey", state: dict):
    """
    Save what one file in pending/ has. Returns (how many were saved, the file
    that is still in pending/ because of what could not be saved, or None).
    """
    is_retry = path.name.startswith("retry-")
    raw = path.read_bytes()
    syncs = read_syncs(raw)
    if syncs is None:
        if b'"syncs"' in raw or b'"epk"' in raw:
            return 0, path  # unreadable, but there is something of ours in it: keep
        if raw:  # an error page: there is no envelope in it
            print(f"Ignored an answer that is not from the relay ({len(raw)} bytes)", file=sys.stderr)
        path.unlink()
        return 0, None

    stderr = sys.stderr
    if is_retry:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")
    try:
        count, failed = process_syncs(syncs, private_key, state, "Retry" if is_retry else "Sync")
    finally:
        if is_retry:
            sys.stderr.close()
        sys.stderr = stderr
    if not failed:
        path.unlink()
        return count, None
    if is_retry:
        if count:
            write_file(path, json.dumps({"syncs": failed}))
        return count, path
    kept = new_path(PENDING_DIR, "retry")
    write_file(kept, json.dumps({"syncs": failed}))
    path.unlink()
    print(f"{len(failed)} sync(s) kept, still encrypted, in {kept}", file=sys.stderr)
    return count, kept


def process_pending() -> int:
    """
    Process every body in pending/. File names say what they are:
      fetch.*   being downloaded (or left by a cycle that died)
      poll-*    a complete body, not processed yet
      retry-*   what could not be opened before; tried again in silence
    A file is removed only after all it had is saved in data/. One that cannot
    be read or emptied does not hold the others. Returns the exit code.
    """
    PENDING_DIR.mkdir(parents=True, exist_ok=True)
    total, stuck = 0, []
    with open(PENDING_DIR / ".lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)  # one at a time: a manual run may meet the background job
        private_key, state = load_identity()  # after the wait: the keys may have changed meanwhile
        stale = time.time() - STALE_FETCH_SEC
        for path in sorted(PENDING_DIR.iterdir()):
            try:
                old_fetch = path.name.startswith("fetch.") and path.stat().st_mtime < stale
                if not (old_fetch or path.name.startswith(("poll-", "retry-"))):
                    continue
                count, kept = process_file(path, private_key, state)
                total += count
                if kept:
                    stuck.append(kept.name)
            except FileNotFoundError:
                continue  # a download that its own cycle removed
            except OSError as e:
                stuck.append(f"{path.name} ({type(e).__name__}: {e.strerror})")

    if total:
        print(f"Total: {total} envelope(s) saved.")
    if stuck:
        print(f"STUCK: {len(stuck)} file(s) in {PENDING_DIR} could not be opened or saved in full, "
              f"kept and tried again every cycle (SKILL.md section 6): {', '.join(stuck)}")
        return EXIT_STUCK
    if not total:
        print("No syncs to process.")
    return 0


def check():
    """Everything a poll needs, tested BEFORE it: library, keys, identity, writable folders with room."""
    load_identity()
    for folder in (DATA_DIR, PENDING_DIR):
        folder.mkdir(parents=True, exist_ok=True)
        os.listdir(folder)
        with tempfile.TemporaryFile(dir=folder) as f:
            f.write(b"x" * 4096)
        free = shutil.disk_usage(folder).free
        if free < MIN_FREE_BYTES:
            raise OSError(f"not enough free space for {folder}: {free // 1024} KB, "
                          f"{MIN_FREE_BYTES // 1024} KB needed")
    print(PENDING_DIR)


def _extract_envelopes(sync_data) -> list:
    """
    Extract envelope(s) from sync_data.
    Supports:
      - Single envelope (dict with 'epk') → [envelope]
      - Batch (dict with 'envelopes' list) → envelopes list
      - Raw list of envelopes → the list itself
      - Unencrypted dict (no 'epk', no 'envelopes') → [sync_data]
    """
    if isinstance(sync_data, dict):
        if "envelopes" in sync_data and isinstance(sync_data["envelopes"], list):
            return sync_data["envelopes"]
        return [sync_data]
    if isinstance(sync_data, list):
        return sync_data
    return [sync_data]


def main():
    os.umask(0o077)  # health data: private to this user
    files = [a for a in sys.argv[1:] if not a.startswith("--")]

    if "--check" in sys.argv:
        check()
    elif "--pending" in sys.argv:
        sys.exit(process_pending())
    elif files:
        private_key, state = load_identity()
        # Decrypt from file(s)
        for fpath in files:
            with open(fpath) as f:
                envelope = json.load(f)
            plaintext = decrypt_envelope(envelope, private_key, state)
            filepath, data = save_sync(plaintext)
            print(f"Decrypted: {fpath} → {filepath}")
            # Print to stdout (not the plaintext for security, just confirmation)
            print(f"  day: {data.get('day', '?')}, fields: {len(data)}")
    elif not sys.stdin.isatty():
        # Read from stdin
        raw = sys.stdin.read()
        try:
            envelope = json.loads(raw)
        except ValueError:
            envelope = None
        if "--poll" not in sys.argv and isinstance(envelope, dict) and "epk" in envelope:
            # Single envelope: output plaintext to stdout
            sys.stdout.buffer.write(decrypt_envelope(envelope, *load_identity()))
        else:
            # A poll answer. The relay has already deleted it: keep it first.
            PENDING_DIR.mkdir(parents=True, exist_ok=True)
            write_file(new_path(PENDING_DIR, "poll"), raw)
            sys.exit(process_pending())
    else:
        print("Usage:")
        print("  python3 decrypt_sync_v5.py <envelope.json>")
        print("  cat envelope.json | python3 decrypt_sync_v5.py")
        print("  curl ... | python3 decrypt_sync_v5.py --poll")
        print("  python3 decrypt_sync_v5.py --check | --pending")
        sys.exit(1)


if __name__ == "__main__":
    try:
        main()
    except (IdentityError, OSError, ValueError, TypeError) as e:
        print(f"ERROR: {type(e).__name__}: {e}", file=sys.stderr)
        sys.exit(1)
