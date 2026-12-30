#!/usr/bin/env python3
"""
No envelope that was fetched may be lost.

Runs the real scripts against a fake relay on 127.0.0.1, with a temporary HOME
and stand-ins for curl, launchctl, systemctl, loginctl, crontab and uname. The
curl stand-in sends the public relay address to the fake relay and refuses any
other host, so no test can reach a real relay or a real scheduler.

    python3 tests/test_no_data_loss.py        (needs the `cryptography` package)
"""
import base64
import json
import os
import plistlib
import re
import shutil
import site
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
PUBLIC_RELAY = "https://healthsync.hal9000bot.com"

CURL_STUB = """
args=()
for a in "$@"; do
  case "$a" in
    PUBLIC*) a="LOCAL${a#PUBLIC}" ;;
    LOCAL*) ;;
    http://*|https://*) echo "blocked: $a" >&2; exit 7 ;;
  esac
  args+=("$a")
done
exec /usr/bin/curl "${args[@]}"
"""


class FakeRelay:
    """The parts of the relay these scripts use. A poll deletes what it returns."""

    def __init__(self):
        self.queue, self.polls, self.registrations = [], 0, 0
        self.tokens = {"access": None, "poll": None}
        self.fail = {}  # path -> (status, body) to answer instead
        relay = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def answer(self, status, body):
                raw = body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def handle_any(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
                path = self.path.split("?")[0]
                token = (self.headers.get("Authorization") or "").replace("Bearer ", "")
                if path in relay.fail:
                    return self.answer(*relay.fail[path])
                if path == "/api/poll-v5" and self.command == "GET":
                    if not token or token != relay.tokens["poll"]:
                        return self.answer(401, {"error": "bad_request"})
                    relay.polls += 1
                    batch, relay.queue = relay.queue[:10], relay.queue[10:]
                    return self.answer(200, {"syncs": batch})
                if path == "/api/v5-apns" and self.command == "POST":
                    ok = token and token == relay.tokens["access"]
                    return self.answer(400 if ok else 401, {"error": "bad_request"})
                if path == "/api/rotate-v5" and self.command == "POST":
                    return self.answer(200, {"status": "ok", "new_fingerprint": body["new_fingerprint"]})
                if path == "/api/register-v5" and self.command == "POST":
                    relay.registered = body["id"]
                    relay.registrations += 1
                    n = relay.registrations
                    relay.tokens = {"access": f"access-{n}", "poll": f"poll-{n}"}
                    return self.answer(200, {"status": "ok", "access_token": f"access-{n}",
                                             "poll_token": f"poll-{n}"})
                return self.answer(404, {"error": "not_found"})

            do_GET = do_POST = handle_any

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="ov-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = self.tmp / "home"
        self.ws = self.home / ".openclaw/workspace/healthsync-server"
        self.home.mkdir()
        self.relay = FakeRelay()
        self.addCleanup(self.relay.close)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        self.calls = self.tmp / "calls.log"
        self.calls.touch()
        self.stub("curl", CURL_STUB.replace("PUBLIC", PUBLIC_RELAY).replace("LOCAL", self.relay.url))
        self.stub("python3", f'exec "{sys.executable}" "$@"')
        for name in ("launchctl", "systemctl", "loginctl", "crontab"):
            self.stub(name, f'echo "{name} $*" >> "{self.calls}"')
        self.env = {
            "HOME": str(self.home), "PATH": f"{self.bin}:/usr/bin:/bin", "USER": "tester",
            "TMPDIR": str(self.tmp), "SKILL_DIR": str(REPO), "PYTHONDONTWRITEBYTECODE": "1",
            "LC_ALL": "en_US.UTF-8", "PYTHONIOENCODING": "utf-8",
            "PYTHONUSERBASE": site.getuserbase(),  # the library may be a `pip install --user`
        }

    def stub(self, name, body):
        path = self.bin / name
        path.write_text("#!/bin/bash\n" + body + "\n")
        path.chmod(0o755)

    def run_cmd(self, *cmd, stdin="", **env):
        return subprocess.run([str(c) for c in cmd], env={**self.env, **env}, cwd=self.tmp,
                              capture_output=True, text=True, timeout=60, input=stdin)

    def pair(self):
        r = self.run_cmd("python3", SCRIPTS / "connect_qr_v5.py")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r = self.run_cmd("python3", SCRIPTS / "register_v5.py")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.calls.write_text("")

    def envelope(self, day, **extra):
        """Seal one day the way the app does."""
        state = json.loads((self.ws / "state.json").read_text())
        eph = X25519PrivateKey.generate()
        shared = eph.exchange(X25519PublicKey.from_public_bytes(base64.b64decode(state["enc_pub_b64"])))
        key = HKDF(hashes.SHA256(), 32, b"HealthSync-E2E-v5", state["id"].encode()).derive(shared)
        nonce = os.urandom(12)
        plain = json.dumps({"day": day, "generated_at": day + "T20:00:00Z", **extra}).encode()
        raw = eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

        def b64(b):
            return base64.b64encode(b).decode()

        return {"v": 5, "id": state["id"], "fingerprint": state["fingerprint"],
                "alg": "X25519-ChaCha20Poly1305", "epk": b64(raw), "nonce": b64(nonce),
                "ciphertext": b64(ChaCha20Poly1305(key).encrypt(nonce, plain, None))}

    def send(self, *days, **extra):
        for day in days:
            self.relay.queue.append({"sync_id": f"s-{day}", "data": self.envelope(day, **extra)})

    def spoil(self, index=0):
        self.relay.queue[index]["data"]["ciphertext"] = base64.b64encode(b"x" * 40).decode()

    def saved_days(self, data=None):
        files = (data or self.ws / "data").glob("sync-*.json")
        return sorted(json.loads(f.read_text())["day"] for f in files)

    def pending(self):
        d = self.ws / "pending"
        return sorted(p for p in d.iterdir() if not p.name.startswith(".")) if d.is_dir() else []

    def identity(self):
        names = ("state.json", "connect-qr.json", "secrets/signing_private_key_v5.pem",
                 "secrets/encryption_private_key_v5.pem")
        return {n: (self.ws / n).read_bytes() if (self.ws / n).exists() else None for n in names}

    def without_cryptography(self):
        fake = self.tmp / "nocrypto/cryptography"
        fake.mkdir(parents=True, exist_ok=True)
        (fake / "__init__.py").write_text("raise ImportError('not installed')\n")
        return {"PYTHONPATH": str(fake.parent)}

    def assert_not_lost(self, *days):
        """Every day is on disk, or still on the relay."""
        queued = [s["sync_id"][2:] for s in self.relay.queue]
        self.assertEqual(sorted(set(self.saved_days()) | set(queued)), sorted(days))


def for_each_poller(test):
    """Run the test once per poller script, each time with a new pairing."""
    def run(self):
        for name in ("sync_poller.sh", "poll_and_process_v5.sh"):
            with self.subTest(script=name):
                self.ws.exists() and self.ws.rename(self.tmp / f"before-{name}")
                self.relay.queue, self.relay.polls, self.relay.fail = [], 0, {}
                self.pair()
                test(self, SCRIPTS / name)
    return run


class CheckPairing(Case):
    """Item 1: the self-check keeps what it fetches."""

    def test_self_check_saves_what_it_fetches(self):
        self.pair()
        self.send("2026-01-01", "2026-01-02")
        r = self.run_cmd("bash", SCRIPTS / "check_pairing.sh")
        self.assert_not_lost("2026-01-01", "2026-01-02")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.saved_days(), ["2026-01-01", "2026-01-02"])
        self.assertRegex(r.stdout, r"✅ .*2 day file")

    def test_self_check_without_library_fetches_nothing(self):
        self.pair()
        self.send("2026-01-01")
        r = self.run_cmd("bash", SCRIPTS / "check_pairing.sh", **self.without_cryptography())
        self.assertEqual(self.relay.polls, 0)
        self.assertEqual(r.returncode, 1, r.stdout)

    def test_self_check_reports_what_it_could_not_open(self):
        self.pair()
        self.send("2026-01-01")
        self.spoil()
        r = self.run_cmd("bash", SCRIPTS / "check_pairing.sh")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("could not be opened", r.stdout)

    def test_self_check_fails_when_the_fetch_fails(self):
        self.pair()
        self.relay.fail = {"/api/poll-v5": (500, {"error": "no"})}
        r = self.run_cmd("bash", SCRIPTS / "check_pairing.sh")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertNotIn("nothing received yet", r.stdout)

    def test_self_check_ignores_files_that_did_not_come_from_the_relay(self):
        self.pair()
        (self.ws / "data").mkdir(exist_ok=True)
        (self.ws / "data/sync-2026-01-01.json").write_text('{"day": "2026-01-01"}')
        self.assertIn("nothing received yet", self.run_cmd("bash", SCRIPTS / "check_pairing.sh").stdout)

    def test_self_check_ignores_leftovers_of_another_identity(self):
        self.pair()
        self.send("2026-01-01")
        (self.ws / "pending").mkdir(exist_ok=True)
        (self.ws / "pending/retry-old.json").write_text(
            json.dumps({"syncs": [{"data": {"epk": "x", "fingerprint": "f" * 64}}]}))
        r = self.run_cmd("bash", SCRIPTS / "check_pairing.sh")
        self.assertEqual(r.returncode, 0, r.stdout)


class StaleStateStep(Case):
    """Item 2: the commands that SKILL.md tells the agent to run."""

    def step(self):
        text = (REPO / "SKILL.md").read_text(encoding="utf-8")
        section = re.search(r"### Step 2\.−1.*?(?=\n### )", text, re.S).group(0)
        return self.run_cmd("bash", "-c", "\n".join(re.findall(r"```bash\n(.*?)```", section, re.S)))

    def test_valid_token_leaves_the_queue_alone(self):
        self.pair()
        self.send("2026-01-01")
        r = self.step()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.relay.polls, 0)
        self.assert_not_lost("2026-01-01")

    def test_dead_token_is_renewed_with_the_same_identity(self):
        self.pair()
        before = self.identity()
        self.relay.tokens = {"access": "x", "poll": "y"}
        self.send("2026-01-01")
        r = self.step()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.identity(), before)
        self.assert_not_lost("2026-01-01")
        cfg = json.loads((self.ws / "relay-config.json").read_text())
        self.assertEqual(cfg["poll_token"], self.relay.tokens["poll"])

    def test_identity_survives_every_failure(self):
        self.pair()
        before = self.identity()
        for status in (500, 503, 429, 409, 403):
            with self.subTest(status=status):
                self.relay.tokens = {"access": "x", "poll": "y"}
                self.relay.fail = {"/api/register-v5": (status, {"error": "no"})}
                self.assertNotEqual(self.step().returncode, 0)
                self.assertEqual(self.identity(), before)

    def test_identity_survives_no_network(self):
        self.pair()
        before = self.identity()
        self.stub("curl", "printf 000; exit 7")
        self.assertNotEqual(self.step().returncode, 0)
        self.assertEqual(self.identity(), before)

    def test_only_an_explicit_refusal_asks_for_a_new_pairing(self):
        self.pair()
        self.relay.tokens = {"access": "x", "poll": "y"}
        self.relay.fail = {"/api/register-v5": (409, {"error": "id_already_registered"})}
        self.assertEqual(self.step().returncode, 3)
        self.relay.fail = {"/api/register-v5": (503, {"error": "unavailable"})}
        self.assertEqual(self.step().returncode, 1)

    def test_missing_config_is_repaired_with_the_same_identity(self):
        self.pair()
        before = self.identity()
        (self.ws / "relay-config.json").unlink()
        self.assertEqual(self.step().returncode, 0)
        self.assertEqual(self.identity(), before)
        self.assertTrue((self.ws / "relay-config.json").exists())

    def test_missing_state_does_not_make_a_new_identity(self):
        self.pair()
        before = self.identity()
        (self.ws / "state.json").unlink()
        self.assertEqual(self.run_cmd("python3", SCRIPTS / "connect_qr_v5.py").returncode, 0)
        after = self.identity()
        self.assertEqual(json.loads(after.pop("state.json")), json.loads(before.pop("state.json")))
        self.assertEqual(after, before)

    def test_missing_private_key_is_not_hidden(self):
        self.pair()
        (self.ws / "secrets/encryption_private_key_v5.pem").unlink()
        r = self.run_cmd("python3", SCRIPTS / "connect_qr_v5.py")
        self.assertEqual(r.returncode, 1)
        self.assertIn("--force", r.stdout)
        self.assertEqual(self.run_cmd("python3", SCRIPTS / "connect_qr_v5.py", "--force").returncode, 0)

    def test_never_paired(self):
        self.assertEqual(self.step().returncode, 2)

    def test_force_keeps_a_copy_of_the_old_identity(self):
        self.pair()
        before = self.identity()
        r = self.run_cmd("python3", SCRIPTS / "connect_qr_v5.py", "--force")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotEqual(self.identity()["state.json"], before["state.json"])
        copies = list(self.ws.glob("identity-backup-*"))
        self.assertEqual(len(copies), 1)
        for name, content in before.items():
            self.assertEqual((copies[0] / name).read_bytes(), content)
        self.assertEqual(stat.S_IMODE(copies[0].stat().st_mode), 0o700)

    def test_no_example_throws_a_poll_away(self):
        for f in [REPO / "SKILL.md", REPO / "README.md", *SCRIPTS.glob("*.*")]:
            for line in f.read_text(encoding="utf-8").replace("\\\n", " ").splitlines():
                self.assertFalse(re.search(r"-o\s*/dev/null", line) and "poll-v5" in line,
                                 f"{f.name}: {line}")


class Pollers(Case):
    """Item 3: both pollers. Check first, fetch after, keep what cannot be opened."""

    @for_each_poller
    def test_normal_cycle(self, script):
        self.send("2026-01-01", "2026-01-02")
        r = self.run_cmd("bash", script)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.saved_days(), ["2026-01-01", "2026-01-02"])
        self.assertEqual(self.pending(), [])
        self.assertEqual(self.run_cmd("bash", script).returncode, 0)  # empty queue
        self.assertEqual(self.pending(), [])

    @for_each_poller
    def test_no_library_no_fetch(self, script):
        self.send("2026-01-01")
        r = self.run_cmd("bash", script, **self.without_cryptography())
        self.assertEqual(self.relay.polls, 0)
        self.assertNotEqual(r.returncode, 0)
        self.run_cmd("bash", script)
        self.assertEqual(self.saved_days(), ["2026-01-01"])

    @for_each_poller
    def test_no_key_no_fetch(self, script):
        self.send("2026-01-01")
        (self.ws / "secrets/encryption_private_key_v5.pem").unlink()
        self.run_cmd("bash", script)
        self.assertEqual(self.relay.polls, 0)

    @for_each_poller
    def test_unwritable_data_folder_no_fetch(self, script):
        self.send("2026-01-01")
        data = self.ws / "data"
        data.mkdir(exist_ok=True)
        data.chmod(0o500)
        self.run_cmd("bash", script)
        data.chmod(0o700)
        self.assertEqual(self.relay.polls, 0)

    @for_each_poller
    def test_what_cannot_be_opened_is_kept_and_retried(self, script):
        self.send("2026-01-01", "2026-01-02")
        state = self.ws / "state.json"
        good = state.read_text()
        state.write_text(json.dumps({**json.loads(good), "fingerprint": "0" * 64}))
        self.run_cmd("bash", script)
        self.assertEqual(self.relay.polls, 1)
        self.assertEqual(self.saved_days(), [])
        self.assertEqual(len(self.pending()), 1)
        self.assertEqual(stat.S_IMODE(self.pending()[0].stat().st_mode), 0o600)
        state.write_text(good)
        self.run_cmd("bash", script)
        self.assertEqual(self.saved_days(), ["2026-01-01", "2026-01-02"])
        self.assertEqual(self.pending(), [])

    @for_each_poller
    def test_one_bad_envelope_does_not_hold_the_others(self, script):
        self.send("2026-01-01", "2026-01-02")
        self.spoil()
        self.relay.queue.insert(0, "not an object")
        self.run_cmd("bash", script)
        self.assertEqual(self.saved_days(), ["2026-01-02"])
        self.assertEqual(len(self.pending()), 1)
        self.assertEqual(len(json.loads(self.pending()[0].read_text())["syncs"]), 2)
        self.run_cmd("bash", script)  # retried, and the good one is not saved twice
        self.assertEqual(self.saved_days(), ["2026-01-02"])

    @for_each_poller
    def test_cut_answer_is_kept(self, script):
        self.relay.fail = {"/api/poll-v5": (200, b'{"syncs":[{"sync_id":"s-1","da')}
        self.run_cmd("bash", script)
        self.assertEqual(len(self.pending()), 1)
        self.assertIn("s-1", self.pending()[0].read_text())

    @for_each_poller
    def test_complete_envelopes_of_a_cut_answer_are_saved(self, script):
        self.send("2026-01-01", "2026-01-02", "2026-01-03")
        body = json.dumps({"syncs": self.relay.queue}).encode()
        self.relay.fail = {"/api/poll-v5": (200, body[:-40])}
        self.run_cmd("bash", script)
        self.assertEqual(self.saved_days(), ["2026-01-01", "2026-01-02"])
        self.assertEqual(len(self.pending()), 1)

    @for_each_poller
    def test_keys_rotated_while_envelopes_were_on_their_way(self, script):
        self.send("2026-01-01")
        r = self.run_cmd("python3", SCRIPTS / "rotate_v5.py", "--yes")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.send("2026-01-02")
        self.run_cmd("bash", script)
        self.assertEqual(self.saved_days(), ["2026-01-01", "2026-01-02"])

    @for_each_poller
    def test_rotation_whose_answer_was_lost(self, script):
        # The relay took the new keys, but this side never heard back.
        self.relay.fail = {"/api/rotate-v5": (200, b"")}
        before = self.identity()
        self.assertNotEqual(self.run_cmd("python3", SCRIPTS / "rotate_v5.py", "--yes").returncode, 0)
        self.assertEqual(self.identity(), before)
        kept = [json.loads(f.read_text()) for f in self.ws.glob("identity-backup-*/state.json")]
        new = [k for k in kept if k["fingerprint"] != json.loads(before["state.json"])["fingerprint"]]
        self.assertEqual(len(new), 1)
        old_state = (self.ws / "state.json").read_text()
        (self.ws / "state.json").write_text(json.dumps(new[0]))
        self.send("2026-01-01")  # the phone seals with the new key
        (self.ws / "state.json").write_text(old_state)
        self.run_cmd("bash", script)
        self.assertEqual(self.saved_days(), ["2026-01-01"])

    @for_each_poller
    def test_rotation_refused_leaves_no_extra_keys(self, script):
        self.relay.fail = {"/api/rotate-v5": (403, {"error": "bad_request"})}
        self.assertNotEqual(self.run_cmd("python3", SCRIPTS / "rotate_v5.py", "--yes").returncode, 0)
        self.assertEqual(list(self.ws.glob("identity-backup-*")), [])
        self.relay.fail = {"/api/rotate-v5": (500, {"error": "internal"})}  # may have rotated before failing
        self.assertNotEqual(self.run_cmd("python3", SCRIPTS / "rotate_v5.py", "--yes").returncode, 0)
        self.assertEqual(len(list(self.ws.glob("identity-backup-*"))), 1)

    @for_each_poller
    def test_missing_state_is_read_from_the_connect_payload(self, script):
        self.send("2026-01-01")
        (self.ws / "state.json").unlink()
        self.run_cmd("bash", script)
        self.assertEqual(self.saved_days(), ["2026-01-01"])

    @for_each_poller
    def test_new_identity_before_it_is_registered(self, script):
        self.send("2026-01-01")
        self.run_cmd("python3", SCRIPTS / "connect_qr_v5.py", "--force")
        self.run_cmd("bash", script)
        self.assertEqual(self.saved_days(), ["2026-01-01"])

    @for_each_poller
    def test_narrow_locale_does_not_duplicate(self, script):
        for encoding in ("ascii", "iso8859-1"):
            self.send("2026-01-01" if encoding == "ascii" else "2026-01-02")
            for _ in range(2):
                self.run_cmd("bash", script, PYTHONIOENCODING=encoding)
        self.assertEqual(self.saved_days(), ["2026-01-01", "2026-01-02"])
        self.assertEqual(self.pending(), [])

    @for_each_poller
    def test_relay_errors_leave_nothing_behind(self, script):
        for status in (429, 500):
            self.relay.fail = {"/api/poll-v5": (status, {"error": "no"})}
            self.run_cmd("bash", script)
            self.assertEqual(self.pending(), [])

    @for_each_poller
    def test_dead_token_heals(self, script):
        self.send("2026-01-01")
        self.relay.tokens = {"access": "x", "poll": "y"}
        self.run_cmd("bash", script)
        self.assertEqual(self.saved_days(), ["2026-01-01"])

    def test_the_job_does_not_reload_itself_while_it_heals(self):
        # `launchctl bootout` from inside the job would stop the cycle half way.
        self.pair()
        for n, name in enumerate(("sync_poller.sh", "poll_and_process_v5.sh"), 2):
            self.relay.tokens = {"access": "x", "poll": "y"}
            self.run_cmd("bash", SCRIPTS / name)
            self.assertEqual(self.relay.registrations, n)
            self.assertEqual(self.calls.read_text(), "")

    def test_broken_config_is_repaired(self):
        self.pair()
        self.send("2026-01-01")
        (self.ws / "relay-config.json").write_text("")
        self.run_cmd("bash", SCRIPTS / "sync_poller.sh")
        self.assertEqual(self.saved_days(), ["2026-01-01"])
        (self.ws / "relay-config.json").write_text("")
        self.assertEqual(self.run_cmd("bash", SCRIPTS / "check_token.sh").returncode, 0)

    def test_piped_list_of_syncs_is_accepted(self):
        self.pair()
        self.send("2026-01-01")
        self.run_cmd("python3", SCRIPTS / "decrypt_sync_v5.py", "--poll", stdin=json.dumps(self.relay.queue))
        self.assertEqual(self.saved_days(), ["2026-01-01"])

    def test_body_of_an_interrupted_cycle_is_picked_up(self):
        self.pair()
        self.send("2026-01-01")
        (self.ws / "pending").mkdir(exist_ok=True)
        old = self.ws / "pending/fetch.abc123"
        old.write_text(json.dumps({"syncs": self.relay.queue}))
        self.relay.queue = []
        self.run_cmd("bash", SCRIPTS / "sync_poller.sh")
        self.assertEqual(self.saved_days(), [])  # recent: may still be downloading
        os.utime(old, (1, 1))
        self.run_cmd("bash", SCRIPTS / "sync_poller.sh")
        self.assertEqual(self.saved_days(), ["2026-01-01"])

    def test_piped_poll_is_kept_without_library(self):
        self.pair()
        self.send("2026-01-01")
        cmd = ["python3", SCRIPTS / "decrypt_sync_v5.py", "--poll"]
        self.run_cmd(*cmd, stdin=json.dumps({"syncs": self.relay.queue}), **self.without_cryptography())
        self.assertEqual(len(self.pending()), 1)
        self.run_cmd(*cmd, stdin='{"syncs":[]}')
        self.assertEqual(self.saved_days(), ["2026-01-01"])


class Folders(Case):
    """Items 6 and 9."""

    def test_new_files_are_private(self):
        self.pair()
        self.send("2026-01-01")
        self.run_cmd("bash", SCRIPTS / "sync_poller.sh")
        for p in [*(self.ws / "data").iterdir(), self.ws / "data", self.ws / "last_drain.json",
                  self.ws / "sync_poller.log", self.ws / "relay-config.json", self.ws / "connect-qr.json"]:
            self.assertEqual(stat.S_IMODE(p.stat().st_mode) & 0o077, 0, p)

    def test_workspace_and_data_variables(self):
        self.pair()
        moved, data = self.tmp / "moved", self.tmp / "elsewhere"
        shutil.move(self.ws, moved)
        self.ws = moved
        self.send("2026-01-01")
        self.relay.tokens = {"access": "x", "poll": "y"}  # the renewal must find the folder too
        r = self.run_cmd("bash", SCRIPTS / "sync_poller.sh", HEALTHSYNC_WS=str(moved),
                         HEALTHSYNC_DATA_DIR=str(data))
        self.assertEqual(self.saved_days(data), ["2026-01-01"], r.stdout + r.stderr)

    def test_workspace_without_keys_still_uses_the_default_ones(self):
        # Worked before (keys were always read from the default folder): must go on working.
        self.pair()
        other = self.tmp / "other"
        other.mkdir()
        shutil.copy(self.ws / "relay-config.json", other)
        self.send("2026-01-01")
        self.relay.tokens = {"access": "x", "poll": "y"}  # and the renewed token must reach it
        self.run_cmd("bash", SCRIPTS / "sync_poller.sh", HEALTHSYNC_WS=str(other))
        self.assertEqual(self.saved_days(), ["2026-01-01"])

    def test_pairing_again_in_a_moved_workspace(self):
        self.pair()
        moved = self.tmp / "moved"
        shutil.move(self.ws, moved)
        env = {"HEALTHSYNC_WS": str(moved)}
        self.run_cmd("python3", SCRIPTS / "connect_qr_v5.py", "--force", **env)
        self.run_cmd("python3", SCRIPTS / "register_v5.py", **env)
        shown = self.run_cmd("python3", SCRIPTS / "connect_hex_v5.py", **env).stdout
        self.assertIn(self.relay.registered, shown)
        self.assertEqual(json.loads((moved / "state.json").read_text())["id"], self.relay.registered)

    @unittest.skipUnless(sys.platform == "darwin", "launchd")
    def test_job_settings_survive_a_new_registration(self):
        self.pair()
        plist = self.home / "Library/LaunchAgents/com.openvitals.sync-poller.plist"
        self.run_cmd("python3", SCRIPTS / "register_v5.py", HEALTHSYNC_PYTHON="/opt/py", HEALTHSYNC_DATA_DIR="/d d")
        self.run_cmd("python3", SCRIPTS / "register_v5.py")
        env = plistlib.loads(plist.read_bytes())["EnvironmentVariables"]
        self.assertEqual((env.get("HEALTHSYNC_PYTHON"), env.get("HEALTHSYNC_DATA_DIR")), ("/opt/py", "/d d"))

    @unittest.skipUnless(sys.platform == "darwin", "launchd")
    def test_job_definition_stays_valid(self):
        self.pair()
        moved = self.tmp / "R&D"
        shutil.move(self.ws, moved)
        plist = self.home / "Library/LaunchAgents/com.openvitals.sync-poller.plist"
        plist.write_text("damaged")
        for env in ({"HEALTHSYNC_WS": str(moved), "HEALTHSYNC_DATA_DIR": "/x/R&D <1>"}, {}):
            self.run_cmd("bash", SCRIPTS / "ensure_daemon.sh", **env)  # the second time: remembers
            got = plistlib.loads(plist.read_bytes())["EnvironmentVariables"]
            self.assertEqual(got["HEALTHSYNC_WS"], str(moved))
            self.assertEqual(got["HEALTHSYNC_DATA_DIR"], "/x/R&D <1>")
            self.assertNotIn("HEALTHSYNC_PYTHON", got)


class LinuxTimer(Case):
    """Item 10: one timer, whatever recipe was followed before."""

    def setUp(self):
        super().setUp()
        self.stub("uname", "echo Linux")

    def ensure(self, old_unit):
        unit = self.tmp / "old.service"
        unit.write_text(old_unit)
        self.stub("systemctl", f'echo "systemctl $*" >> "{self.calls}"\n'
                               f'case "$*" in *"cat openvitals-sync-poller.service"*) cat "{unit}";; esac')
        r = self.run_cmd("bash", SCRIPTS / "ensure_daemon.sh")
        self.assertIn("supervised by systemd-user", r.stdout)
        return self.calls.read_text()

    def test_same_job_under_the_old_name_is_replaced(self):
        calls = self.ensure(f"ExecStart=/bin/bash {SCRIPTS}/sync_poller.sh\n"
                            f"Environment=HEALTHSYNC_WS={self.ws}\n")
        new = calls.index("enable --now com.openvitals.sync-poller.timer")
        self.assertIn("disable --now openvitals-sync-poller.timer", calls)
        self.assertLess(new, calls.index("disable --now openvitals-sync-poller.timer"))

    def test_same_job_with_more_settings_is_left_alone(self):
        self.assertNotIn("disable", self.ensure(
            f"ExecStart=/bin/bash {SCRIPTS}/sync_poller.sh\nEnvironment=HEALTHSYNC_WS={self.ws}\n"
            "Environment=HEALTHSYNC_PYTHON=/opt/venv/bin/python\n"))

    def test_works_without_the_user_variable(self):
        del self.env["USER"]
        self.ensure("")

    def test_job_settings_survive_a_new_registration(self):
        self.stub("systemctl", 'case "$*" in *show-environment*) exit ${NOBUS:-0};; esac')
        self.stub("loginctl", 'case "$*" in show-user*) echo "Linger=${LINGER:-yes}";; esac')
        table = self.tmp / "crontab"
        table.write_text("0 1 * * * mine\n")
        self.stub("crontab", f'if [ "$1" = -l ]; then cat "{table}"; else cat > "{table}.new"; '
                             f'mv "{table}.new" "{table}"; fi')
        unit = self.home / ".config/systemd/user/com.openvitals.sync-poller.service"
        ws = self.tmp / "my ws"
        ws.mkdir()
        (ws / "relay-config.json").touch()
        given = {"HEALTHSYNC_PYTHON": "/opt/py", "HEALTHSYNC_DATA_DIR": "/d d", "HEALTHSYNC_WS": str(ws)}
        # cron first; then a user session exists and systemd takes over from it
        # (but only if it can go on after logout: linger).
        unit.parent.mkdir(parents=True)
        unit.write_text('Environment="HEALTHSYNC_PYTHON=/left/over"\n')
        self.run_cmd("bash", SCRIPTS / "ensure_daemon.sh", NOBUS="1", **given)
        self.run_cmd("bash", SCRIPTS / "ensure_daemon.sh", LINGER="no")
        self.assertEqual(table.read_text().count("sync_poller.sh"), 2)
        self.assertIn("/opt/py", table.read_text())
        for nobus, env, read in (("1", {}, table.read_text),
                                 ("0", {}, unit.read_text), ("0", {}, unit.read_text)):
            self.run_cmd("bash", SCRIPTS / "ensure_daemon.sh", NOBUS=nobus, **env)
            for value in given.values():
                self.assertIn(value, read())
            self.assertIn("0 1 * * * mine", table.read_text())
            self.assertEqual(table.read_text().count("sync_poller.sh"), 2 if nobus == "1" else 0)

    def test_a_different_job_is_left_alone(self):
        self.assertNotIn("disable", self.ensure(
            "ExecStart=/bin/bash /srv/other/sync_poller.sh\nEnvironment=HEALTHSYNC_WS=/srv/ws\n"))


class DailyNote(Case):
    """Item 5: process_sync.sh."""

    def setUp(self):
        super().setUp()
        self.vault = self.tmp / "vault"
        self.vault.mkdir()
        self.data = self.ws / "data"
        self.data.mkdir(parents=True)

    def put(self, name, record):
        (self.data / f"sync-{name}.json").write_text(json.dumps(record))

    def process(self, **env):
        return self.run_cmd("bash", SCRIPTS / "process_sync.sh",
                            **{"HEALTHSYNC_VAULT_PATH": str(self.vault), **env})

    def note(self, day):
        return self.vault / f"Daily Notes/{day[:4]}/health-{day}.md"

    def test_current_format_one_note_per_day_and_no_invented_zero(self):
        self.put("1", {"day": "2026-01-01", "generated_at": "a", "activity": {"steps": 5000}})
        self.put("2", {"day": "2026-01-01", "generated_at": "b",
                       "activity": {"steps": 8123}, "sleep": {"total_hours": 7.5}})
        self.put("3", {"day": "2026-01-02", "heart": {"resting_hr_bpm": 54}})
        r = self.process()
        self.assertEqual(r.returncode, 0, r.stderr)
        first, second = self.note("2026-01-01").read_text(), self.note("2026-01-02").read_text()
        self.assertIn("Passos: 8123", first)
        self.assertIn("Total: 7.5 h", first)
        self.assertIn("BPM repouso: 54", second)
        self.assertNotRegex(first + second, r": (0|0\.0|--)\b")
        self.assertNotIn("Passos", second)
        self.assertEqual(len(list((self.data / "processed").iterdir())), 3)

    def test_older_flat_format_still_works(self):
        self.put("1", {"day": "2026-01-01", "steps": 42, "sleep_hours": 6.5})
        self.process()
        self.assertIn("Passos: 42", self.note("2026-01-01").read_text())
        self.assertIn("Total: 6.5 h", self.note("2026-01-01").read_text())

    def test_old_records_without_a_day_do_not_reach_the_note_of_today(self):
        (self.data / "processed").mkdir()
        (self.data / "processed/sync-2020-05-05T10-00-00-000000Z.json").write_text('{"sleep_hours": 3.3}')
        today = date.today().isoformat()
        self.put("1", {"day": today, "activity": {"steps": 9}})
        self.process()
        self.assertIn("Passos: 9", self.note(today).read_text())
        self.assertNotIn("3.3", self.note(today).read_text())

    def test_unknown_record_is_not_moved_and_writes_no_note(self):
        self.put("1", {"day": "2026-01-01", "something": 1})
        (self.data / "sync-2.json").write_text("{cut")
        self.process()
        self.assertFalse(self.note("2026-01-01").exists())
        self.assertEqual(len(list(self.data.glob("sync-*.json"))), 2)

    def test_day_cannot_leave_the_vault(self):
        self.put("1", {"day": "../../../escape", "activity": {"steps": 1}})
        self.process()
        self.assertEqual([p.name for p in self.tmp.rglob("*escape*")], [])

    def test_a_poorer_later_send_does_not_erase_the_note(self):
        self.put("1", {"day": "2026-01-01", "generated_at": "a", "sleep": {"total_hours": 7}})
        self.process()
        self.put("2", {"day": "2026-01-01", "generated_at": "b", "activity": {"steps": 9}})
        self.process()
        self.assertIn("Total: 7.0 h", self.note("2026-01-01").read_text())

    def test_own_text_in_the_note_is_kept(self):
        note = self.note("2026-01-01")
        note.parent.mkdir(parents=True)
        note.write_text("my own words\n")
        for steps in (1, 2):
            self.put(str(steps), {"day": "2026-01-01", "generated_at": str(steps),
                                  "activity": {"steps": steps}})
            self.process()
            note.write_text(note.read_text() + f"after {steps}\n")
        text = note.read_text()
        for expected in ("my own words", "Passos: 2", "after 1", "after 2"):
            self.assertIn(expected, text)
        self.assertEqual(text.count("# Health Data"), 1)

    def git(self, *args):
        return self.run_cmd("git", "-C", self.vault, *args).stdout

    def test_commit_has_only_the_note(self):
        self.git("init", "-q")
        self.git("config", "user.email", "t@example.com")
        self.git("config", "user.name", "t")
        (self.vault / "private.md").write_text("draft")
        (self.vault / "staged.md").write_text("draft")
        self.git("add", "staged.md")
        self.put("1", {"day": "2026-01-01", "activity": {"steps": 1}})
        self.process()
        self.assertEqual(self.git("show", "--name-only", "--format=").split(),
                         ["Daily", "Notes/2026/health-2026-01-01.md"])
        status = self.git("status", "--porcelain")
        self.assertIn("?? private.md", status)
        self.assertIn("A  staged.md", status)

    def test_reads_the_folder_the_pollers_write(self):
        self.put("1", {"day": "2026-01-01", "activity": {"steps": 1}})
        other = self.tmp / "other"
        (other / "data").mkdir(parents=True)  # a workspace without keys: the default one is in use
        self.process(HEALTHSYNC_WS=str(other))
        self.assertTrue(self.note("2026-01-01").exists())

    def test_works_without_git(self):
        self.put("1", {"day": "2026-01-01", "activity": {"steps": 1}})
        tools = self.tmp / "tools"
        tools.mkdir()
        for name in ("bash", "date"):
            (tools / name).symlink_to("/bin/" + name)
        (tools / "python3").symlink_to(self.bin / "python3")
        r = self.process(PATH=str(tools))
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_no_vault_no_default(self):
        self.put("1", {"day": "2026-01-01", "activity": {"steps": 1}})
        self.assertNotEqual(self.process(HEALTHSYNC_VAULT_PATH="").returncode, 0)
        self.assertFalse((self.home / "Documents").exists())


if __name__ == "__main__":
    unittest.main()
