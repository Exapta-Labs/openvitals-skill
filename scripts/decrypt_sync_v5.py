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
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from workspace import BACKUP_PREFIX, KEY_NAME, workspace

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


def load_private_key() -> "X25519PrivateKey":
    """Load our X25519 private key."""
    require_crypto()
    if not PRIVATE_KEY_FILE.exists():
        print(f"ERROR: Private key not found: {PRIVATE_KEY_FILE}", file=sys.stderr)
        print("Look for a copy in identity-backup-*/. If this machine was never paired, see SKILL.md Step 2.",
              file=sys.stderr)
        sys.exit(1)

    private_key = serialization.load_pem_private_key(PRIVATE_KEY_FILE.read_bytes(), password=None)
    if not isinstance(private_key, X25519PrivateKey):
        print("ERROR: Key is not X25519", file=sys.stderr)
        sys.exit(1)
    return private_key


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
                if old and wanted == (old["id"], old["fingerprint"]):
                    return serialization.load_pem_private_key((folder / KEY_NAME).read_bytes(), password=None), old
            except (OSError, ValueError):
                continue
    return private_key, state


def load_state() -> dict:
    """Load local state (id, fingerprint)."""
    state = read_identity(BASE_DIR)
    if state is None:
        print(f"ERROR: no readable state.json or connect-qr.json in {BASE_DIR}.", file=sys.stderr)
        print("Look for a copy in identity-backup-*/. If this machine was never paired, see SKILL.md Step 2.",
              file=sys.stderr)
        sys.exit(1)
    return state


def read_identity(folder: Path):
    """id and fingerprint, from state.json or from the connect payload, which has the same two."""
    for name in ("state.json", "connect-qr.json"):
        try:
            found = json.loads((folder / name).read_text())
            if found["id"] and found["fingerprint"]:
                return found
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return None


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


def write_file(path: Path, text: str):
    """Write in full or not at all: a crash or a full disk never leaves half a file."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")  # created as 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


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
                    raise ValueError("not an envelope")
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
    cut in the middle, every complete sync, plus the broken end as a string.
    """
    text = raw.decode("utf-8", "replace")
    try:
        answer = json.loads(text)
        syncs = answer.get("syncs") if isinstance(answer, dict) else answer
        return syncs if isinstance(syncs, list) else None
    except ValueError:
        pass
    start = text.find("[", text.find('"syncs"'))
    if '"syncs"' not in text or start < 0:
        return None
    syncs, rest = [], text[start + 1:].lstrip(", \r\n\t")
    while rest:
        try:
            sync, end = json.JSONDecoder().raw_decode(rest)
        except ValueError:
            syncs.append(rest)
            break
        syncs.append(sync)
        rest = rest[end:].lstrip(", \r\n\t")
    return syncs


def process_pending(private_key: "X25519PrivateKey", state: dict):
    """
    Process every body in pending/. File names say what they are:
      fetch.*   being downloaded (or left by a cycle that died)
      poll-*    a complete body, not processed yet
      retry-*   what could not be opened before; tried again in silence
    A file is removed only after all it had is saved in data/.
    """
    PENDING_DIR.mkdir(parents=True, exist_ok=True)
    total, new_failures = 0, 0
    with open(PENDING_DIR / ".lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)  # one at a time: a manual run may meet the background job
        stale = time.time() - STALE_FETCH_SEC
        for path in sorted(PENDING_DIR.iterdir()):
            old_fetch = path.name.startswith("fetch.") and path.stat().st_mtime < stale
            if not (old_fetch or path.name.startswith(("poll-", "retry-"))):
                continue
            is_retry = path.name.startswith("retry-")
            raw = path.read_bytes()
            syncs = read_syncs(raw)
            if syncs is None:
                if b'"syncs"' in raw or b'"epk"' in raw:
                    continue  # unreadable, but there is something of ours in it: keep
                if raw:  # an error page: there is no envelope in it
                    print(f"Ignored an answer that is not from the relay ({len(raw)} bytes)", file=sys.stderr)
                path.unlink()
                continue

            stderr = sys.stderr
            if is_retry:
                sys.stderr = open(os.devnull, "w", encoding="utf-8")
            try:
                count, failed = process_syncs(syncs, private_key, state, "Retry" if is_retry else "Sync")
            finally:
                if is_retry:
                    sys.stderr.close()
                sys.stderr = stderr
            total += count
            if failed and (count or not is_retry):
                kept = path if is_retry else new_path(PENDING_DIR, "retry")
                write_file(kept, json.dumps({"syncs": failed}))
                if not is_retry:
                    new_failures += 1
                    print(f"{len(failed)} sync(s) kept, still encrypted, in {kept}", file=sys.stderr)
                    path.unlink()
            elif not failed:
                path.unlink()

    if total:
        print(f"Total: {total} envelope(s) saved.")
    elif not new_failures:
        print("No syncs to process.")


def check():
    """Everything a poll needs, tested BEFORE it: library, key, state, writable folders."""
    load_private_key()
    load_state()
    for folder in (DATA_DIR, PENDING_DIR):
        folder.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryFile(dir=folder) as f:
            f.write(b"x" * 4096)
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
        try:
            check()
        except (OSError, ValueError, TypeError) as e:
            print(f"ERROR: {type(e).__name__}: {e}", file=sys.stderr)
            sys.exit(1)
    elif "--pending" in sys.argv:
        process_pending(load_private_key(), load_state())
    elif files:
        private_key, state = load_private_key(), load_state()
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
            sys.stdout.buffer.write(decrypt_envelope(envelope, load_private_key(), load_state()))
        else:
            # A poll answer. The relay has already deleted it: keep it first.
            write_file(new_path(PENDING_DIR, "poll"), raw)
            process_pending(load_private_key(), load_state())
    else:
        print("Usage:")
        print("  python3 decrypt_sync_v5.py <envelope.json>")
        print("  cat envelope.json | python3 decrypt_sync_v5.py")
        print("  curl ... | python3 decrypt_sync_v5.py --poll")
        print("  python3 decrypt_sync_v5.py --check | --pending")
        sys.exit(1)


if __name__ == "__main__":
    main()
