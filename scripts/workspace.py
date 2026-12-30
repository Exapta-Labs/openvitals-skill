"""
Open Vitals — where the workspace is, which identity it holds, and how keys are
replaced. Used by the other scripts.

An identity is several files (two private keys, state.json, connect-qr.json).
They cannot change in one instant, so new keys are first written in full to an
identity-backup-* folder and then copied into place, state.json last. If that
is interrupted, current_identity() finishes it, or goes back to the old keys.
"""

import base64
import fcntl
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

DEFAULT_DIR = Path.home() / ".openclaw" / "workspace" / "healthsync-server"
SIGN_KEY_NAME = Path("secrets") / "signing_private_key_v5.pem"
KEY_NAME = Path("secrets") / "encryption_private_key_v5.pem"
BACKUP_PREFIX = "identity-backup-"

# Folders with an identity on its way in, as opposed to one on its way out.
ROTATION = "-unconfirmed-rotation"
NEW = "-new-identity"

# A narrow locale must not turn a "→" or a "✅" into a failure.
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(errors="backslashreplace")


class IdentityError(Exception):
    """The files of the identity do not belong together and no copy repairs it."""


def workspace() -> Path:
    """
    HEALTHSYNC_WS, but only if the keys are really there. Installations that set
    it while the keys stayed in the default folder must go on working.
    """
    custom = os.environ.get("HEALTHSYNC_WS")
    return Path(custom) if custom and (Path(custom) / KEY_NAME).exists() else DEFAULT_DIR


def write_file(path: Path, text: str):
    """Write in full or not at all: a crash or a full disk never leaves half a file."""
    path = Path(os.path.realpath(path))  # a link to another disk stays a link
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


def new_folder(base: Path, suffix: str = "") -> Path:
    """A new identity-backup-<date> folder, private to this user."""
    stamp = time.strftime(f"{BACKUP_PREFIX}%Y%m%d-%H%M%S")
    n = 1
    while True:
        folder = base / (stamp + (f"-{n}" if n > 1 else "") + suffix)
        try:
            folder.mkdir(mode=0o700, parents=True)
        except FileExistsError:
            n += 1
            continue
        (folder / "secrets").mkdir(mode=0o700)
        return folder


def keep_old_identity(base: Path):
    """
    Copy the current identity before new keys replace it. The phone may already
    have sealed envelopes with it: decrypt_sync_v5.py opens them with these copies.
    """
    if not (base / KEY_NAME).exists():
        return
    folder = new_folder(base)
    for name in ("state.json", "connect-qr.json", "registration-qr.json", "relay-config.json",
                 SIGN_KEY_NAME, KEY_NAME):
        if (base / name).exists():
            shutil.copy2(base / name, folder / name)
    print(f"Previous identity copied to {folder}")


def read_json(path: Path):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _identity_in(path: Path):
    """The public side of an identity, from state.json or from the connect payload."""
    data = read_json(path) or {}
    if not data.get("id") or not data.get("fingerprint") or data.get("version", 5) != 5:
        return None
    keys = {}
    for ours, theirs in (("sig_pub_b64", "sig"), ("enc_pub_b64", "enc")):
        nested = data.get(theirs)
        keys[ours] = data.get(ours) or (nested.get("publicKeyBase64") if isinstance(nested, dict) else None)
    return {"version": 5, "id": data["id"], "fingerprint": data["fingerprint"], **keys}


def read_identity(folder: Path):
    return _identity_in(folder / "state.json") or _identity_in(folder / "connect-qr.json")


def public_keys(folder: Path) -> dict:
    """What the private keys in this folder say. None for one that is missing or damaged."""
    from cryptography.hazmat.primitives import serialization
    found = {}
    for ours, name in (("sig_pub_b64", SIGN_KEY_NAME), ("enc_pub_b64", KEY_NAME)):
        try:
            key = serialization.load_pem_private_key((folder / name).read_bytes(), password=None)
            found[ours] = base64.b64encode(key.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
        except (OSError, ValueError, TypeError):
            found[ours] = None
    return found


def fingerprint_of(sig_pub_b64: str, enc_pub_b64: str, agent_id: str) -> str:
    """SHA-256 hex of sigPubRaw || encPubRaw || idBytes(utf-8)."""
    raw = base64.b64decode(sig_pub_b64) + base64.b64decode(enc_pub_b64) + agent_id.encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def matches(identity: dict, keys: dict) -> bool:
    """Do these private keys belong to this identity? What is not known is not held against it."""
    if not keys["enc_pub_b64"]:
        return False
    for name, value in keys.items():
        if value and identity[name] and value != identity[name]:
            return False
    return not keys["sig_pub_b64"] or identity["fingerprint"] == fingerprint_of(
        keys["sig_pub_b64"], keys["enc_pub_b64"], identity["id"])


def current_identity(base: Path, publish: bool = False):
    """
    The identity of this workspace, with its files in agreement: a change of keys
    that was interrupted is finished or undone first, from the copies in
    identity-backup-*. Nothing is deleted. None if there is no identity at all.
    With publish=True, only if connect-qr.json may be shown or registered.
    """
    if not base.is_dir():
        return None
    with _lock(base):
        return _settle(base, publish)


class _lock:
    """One change of identity at a time. Locks the folder itself, so it needs no new file."""

    def __init__(self, base):
        self.base = base

    def __enter__(self):
        self.fd = os.open(self.base, os.O_RDONLY)
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX)
        except OSError:
            pass  # some network disks cannot lock a folder: better unlocked than not at all

    def __exit__(self, *exc):
        os.close(self.fd)


def _settle(base: Path, publish: bool):
    state, connect = base / "state.json", base / "connect-qr.json"
    keys = public_keys(base)
    published = [i for i in map(_identity_in, (state, connect)) if i]
    if not published and not (base / KEY_NAME).exists() and not (base / SIGN_KEY_NAME).exists():
        return None

    good = next((i for i in published if matches(i, keys)), None) or _recover(base, keys, published)
    known = [keys]
    if good is None:
        # Only the signing key differs: envelopes can be opened all the same.
        good = next((i for i in published if keys["enc_pub_b64"] and i["enc_pub_b64"] == keys["enc_pub_b64"]), None)
        known = []
    if good is None:
        if not keys["enc_pub_b64"]:
            problem = f"the private key is missing or damaged ({base / KEY_NAME})"
        elif not published:
            problem = f"no readable state.json or connect-qr.json in {base}"
        else:
            problem = f"the private key does not match the identity in state.json ({base})"
        raise IdentityError(f"{problem}, and no copy in {BACKUP_PREFIX}*/ repairs it. "
                            "Restore it, or create a new identity with connect_qr_v5.py --force and pair again.")

    # What one file does not say, another one may.
    known += [i for i in published if _same(i, good)]
    good = {**good, **{n: good[n] or next((k[n] for k in known if k[n]), None) for n in keys}}
    complete = all(good[n] for n in keys)
    if publish and not complete:
        raise IdentityError(f"the public keys of this identity are not complete ({base / SIGN_KEY_NAME} is missing)")
    try:
        if complete and _identity_in(connect) not in (None, good):
            _write_connect(base, good)
        if _identity_in(state) != good:
            _write_state(base, good)
    except OSError:
        if publish:
            raise  # a poller can do without: it has the right key and the right identity
    return good


def _same(one: dict, other: dict) -> bool:
    return (one["id"], one["fingerprint"]) == (other["id"], other["fingerprint"])


def _recover(base: Path, keys: dict, published: list):
    copies = []
    for folder in sorted(base.glob(BACKUP_PREFIX + "*"), reverse=True):
        identity, own = read_identity(folder), public_keys(folder)
        if identity and matches(identity, own):
            copies.append((folder, identity, own))

    # Keys are put in place only after the new identity is decided (and, in a
    # rotation, after the relay accepted it). One of them here: finish.
    for folder, identity, own in copies:
        if folder.name.endswith((ROTATION, NEW)) and any(own[n] and own[n] == keys[n] for n in keys):
            print(f"Finishing an interrupted change of keys, from {folder}", file=sys.stderr)
            return _install(base, folder)

    # Keys that belong to no identity on record: nothing was ever sealed for
    # them. Go back to the keys of the identity that the phone knows. If the
    # encryption key belongs to one on record, that is the one in use.
    in_use = [i for i in published if keys["enc_pub_b64"] and i["enc_pub_b64"] == keys["enc_pub_b64"]]
    for wanted in in_use or published:
        for folder, identity, own in copies:
            if _same(identity, wanted):
                print(f"Undoing an interrupted change of keys, from {folder}", file=sys.stderr)
                unused = new_folder(base, "-unused-keys")
                for name in (SIGN_KEY_NAME, KEY_NAME):
                    if (base / name).exists():
                        shutil.copy2(base / name, unused / name)
                return _install(base, folder)
    return None


def stage_identity(base: Path, suffix: str, pems: dict, files: dict) -> Path:
    """Write a complete new identity to a folder of its own. Nothing in use changes yet."""
    folder = new_folder(base, suffix)
    for name, content in pems.items():
        write_file(folder / name, content.decode("ascii"))
    for name, data in files.items():
        write_file(folder / name, json.dumps(data, indent=2))
    return folder


def switch_identity(base: Path, folder: Path):
    """Put a staged identity into use, keeping a copy of the one it replaces."""
    with _lock(base):
        keep_old_identity(base)
        _install(base, folder)
    shutil.rmtree(folder)  # now they are the current ones


def _install(base: Path, folder: Path) -> dict:
    """Copy an identity into place. state.json is last: until then the change counts as interrupted."""
    identity = read_identity(folder)
    (base / "secrets").mkdir(mode=0o700, exist_ok=True)
    os.chmod(base / "secrets", 0o700)
    for name in (SIGN_KEY_NAME, KEY_NAME, Path("registration-qr.json")):
        if (folder / name).exists():
            write_file(base / name, (folder / name).read_text(encoding="utf-8"))
    config = read_json(base / "relay-config.json")
    if config and config.get("id") in (None, identity["id"]):
        write_file(base / "relay-config.json",
                   json.dumps({**config, "fingerprint": identity["fingerprint"]}, indent=2))
    if (base / "connect-qr.json").exists() or (folder / "connect-qr.json").exists():
        _write_connect(base, identity, read_json(folder / "connect-qr.json"))
    _write_state(base, identity)
    return identity


def _write_state(base: Path, identity: dict):
    old = read_json(base / "state.json") or {}
    write_file(base / "state.json", json.dumps({**old, **identity}, indent=2))


def _write_connect(base: Path, identity: dict, payload: dict = None):
    """The connect payload of this identity. The QR image of another one is set aside."""
    if payload is None:
        payload = connect_payload(identity, (read_json(base / "connect-qr.json") or {}).get("relay"))
    if (base / "connect-qr.png").exists():
        os.replace(base / "connect-qr.png", base / "connect-qr.old.png")
    write_file(base / "connect-qr.json", json.dumps(payload, indent=2))


def connect_payload(identity: dict, relay: dict) -> dict:
    return {
        "v": 5,
        "id": identity["id"],
        "relay": relay,
        "sig": {"alg": "Ed25519", "publicKeyBase64": identity["sig_pub_b64"]},
        "enc": {"alg": "X25519", "box": "X25519-ChaCha20Poly1305",
                "publicKeyBase64": identity["enc_pub_b64"]},
        "fingerprint": identity["fingerprint"],
    }
