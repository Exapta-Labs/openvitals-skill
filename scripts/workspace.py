"""Open Vitals — where the workspace is, and how old keys are kept. Used by the other scripts."""

import os
import shutil
import sys
import time
from pathlib import Path

DEFAULT_DIR = Path.home() / ".openclaw" / "workspace" / "healthsync-server"
KEY_NAME = Path("secrets") / "encryption_private_key_v5.pem"
BACKUP_PREFIX = "identity-backup-"

# A narrow locale must not turn a "→" or a "✅" into a failure.
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(errors="backslashreplace")


def workspace() -> Path:
    """
    HEALTHSYNC_WS, but only if the keys are really there. Installations that set
    it while the keys stayed in the default folder must go on working.
    """
    custom = os.environ.get("HEALTHSYNC_WS")
    return Path(custom) if custom and (Path(custom) / KEY_NAME).exists() else DEFAULT_DIR


def keep_old_identity(base: Path):
    """
    Copy the current identity before new keys replace it. The phone may already
    have sealed envelopes with it: decrypt_sync_v5.py opens them with these copies.
    """
    if not (base / KEY_NAME).exists():
        return
    folder = base / time.strftime(f"{BACKUP_PREFIX}%Y%m%d-%H%M%S")
    n = 1
    while folder.exists():
        n += 1
        folder = base / time.strftime(f"{BACKUP_PREFIX}%Y%m%d-%H%M%S-{n}")
    folder.mkdir(mode=0o700)
    (folder / "secrets").mkdir(mode=0o700)
    for name in ("state.json", "connect-qr.json", "registration-qr.json", "relay-config.json",
                 "secrets/signing_private_key_v5.pem", "secrets/encryption_private_key_v5.pem"):
        if (base / name).exists():
            shutil.copy2(base / name, folder / name)
    print(f"Previous identity copied to {folder}")
