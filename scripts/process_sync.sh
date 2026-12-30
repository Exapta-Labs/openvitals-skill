#!/usr/bin/env bash
# Write decrypted syncs into daily Obsidian notes: one note per day of data,
#   <vault>/Daily Notes/<year>/health-<day>.md
#
# The same day arrives many times: for each metric the newest value wins. A
# metric that did not arrive gets no line (it is unknown, not zero). Only the
# "Health Data" section is rewritten; other text in the note stays. If the vault
# is a git repository, only the notes written here are committed.
#
# Needs HEALTHSYNC_VAULT_PATH. Files that hold nothing we know stay in data/.
set -euo pipefail

if [ -z "${HEALTHSYNC_VAULT_PATH:-}" ]; then
    echo "ERROR: set HEALTHSYNC_VAULT_PATH to the root of your vault" >&2
    exit 1
fi
DATA_DIR="${HEALTHSYNC_DATA_DIR:-}"
if [ -z "$DATA_DIR" ]; then
    WS="${HEALTHSYNC_WS:-$HOME/.openclaw/workspace/healthsync-server}"
    [ -f "$WS/secrets/encryption_private_key_v5.pem" ] || WS="$HOME/.openclaw/workspace/healthsync-server"
    DATA_DIR="$WS/data"
fi

"${HEALTHSYNC_PYTHON:-python3}" - "$DATA_DIR" "$HEALTHSYNC_VAULT_PATH" <<'PY'
import json
import re
import subprocess
import sys
from datetime import date
from pathlib import Path

data_dir, vault = Path(sys.argv[1]), Path(sys.argv[2])
processed = data_dir / "processed"

# section -> (label, unit, decimals, field in the current format, field in the older flat format)
NOTE = {
    "Actividade": [
        ("Passos", "", 0, "activity.steps", "steps"),
        ("Distância", " km", 1, "activity.distance_km", "distance_km"),
        ("Calorias activas", " kcal", 0, "activity.active_calories_kcal", "calories"),
        ("Calorias basais", " kcal", 0, "activity.basal_calories_kcal", "basal_energy_burned"),
        ("Exercício", " min", 0, "activity.exercise_minutes", "exercise_minutes"),
        ("Pisos subidos", "", 0, "activity.flights_climbed", "flights_climbed"),
        ("Minutos em pé", " min", 0, "activity.stand_minutes", None),
        ("Horas em pé", "", 0, None, "stand_hours"),
    ],
    "Sono": [
        ("Total", " h", 1, "sleep.total_hours", "sleep_hours"),
        ("Core", " h", 1, "sleep.core_hours", "sleep_core"),
        ("Deep", " h", 1, "sleep.deep_hours", "sleep_deep"),
        ("REM", " h", 1, "sleep.rem_hours", "sleep_rem"),
        ("Na cama", " h", 1, "sleep.in_bed_hours", "time_in_bed"),
    ],
    "Coração": [
        ("BPM médio", "", 0, "heart.hr_avg_bpm", "heart_rate_avg"),
        ("BPM repouso", "", 0, "heart.resting_hr_bpm", "resting_heart_rate"),
        ("BPM max", "", 0, "heart.hr_max_bpm", "heart_rate_max"),
        ("BPM min", "", 0, "heart.hr_min_bpm", "heart_rate_min"),
        ("HRV", " ms", 0, "heart.hrv_ms", "heart_rate_variability"),
        ("Walking HR", " bpm", 0, "heart.walking_hr_avg_bpm", "walking_heart_rate_avg"),
    ],
    "Corpo": [
        ("Peso", " kg", 1, "body.weight_kg", "body_mass"),
        ("Altura", " cm", 0, None, "height"),
        ("IMC", "", 1, "body.bmi", "body_mass_index"),
        ("Gordura", "%", 1, "body.body_fat_pct", "body_fat_pct"),
        ("Massa magra", " kg", 1, "body.lean_mass_kg", "lean_body_mass"),
    ],
    "Respiratório": [
        ("SpO2", "%", 0, "heart.spo2_pct", "oxygen_saturation"),
        ("Respiração", " rpm", 1, "heart.respiratory_rate_rpm", "respiratory_rate"),
        ("Ruído ambiente", " dBA", 0, None, "environmental_audio_exposure"),
    ],
}
METRICS = [(section, m) for section, rows in NOTE.items() for m in rows]
START, END = "# Health Data — ", "<!-- end of health data -->"


def read(path):
    """(day, sort key, {label: value}) or None if there is nothing we know in it."""
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
        # Older records have no day: use the date they arrived, which is in the file name.
        arrived = re.match(r"sync-(\d{4}-\d\d-\d\d)", path.name)
        day = record.get("day") or (arrived[1] if arrived
                                    else date.fromtimestamp(path.stat().st_mtime).isoformat())
        day = date.fromisoformat(day).isoformat()
        values = {}
        for section, (label, _, _, new, old) in METRICS:
            value = None
            if new:
                group, field = new.split(".")
                value = (record.get(group) or {}).get(field)
            if value is None and old:
                value = record.get(old)
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                values[section, label] = value
        return (day, (str(record.get("generated_at") or ""), path.name), values) if values else None
    except (ValueError, TypeError, AttributeError, OSError):
        return None


files = sorted(data_dir.glob("sync-*.json"))
if not files:
    print("No unprocessed syncs")
    sys.exit(0)
print(f"Found {len(files)} sync file(s) to process")

fresh = {}
for path in files:
    record = read(path)
    if record:
        fresh[path] = record
    else:
        print(f"Left in place, nothing known in it: {path.name}")
days = {record[0] for record in fresh.values()}
# Earlier sends of the same days: a later, poorer one must not erase what they had.
earlier = [r for r in map(read, processed.glob("sync-*.json")) if r and r[0] in days]

notes = []
for day in sorted(days):
    values = {}
    for _, _, more in sorted((r for r in [*fresh.values(), *earlier] if r[0] == day), key=lambda r: r[1]):
        values.update(more)
    lines = [START + day]
    for section, rows in NOTE.items():
        known = [f"- {label}: {values[section, label]:.{decimals}f}{unit}"
                 for label, unit, decimals, _, _ in rows if (section, label) in values]
        if known:
            lines += ["", f"## {section}", *known]
    text = "\n".join([*lines, "", END])

    note = vault / "Daily Notes" / day[:4] / f"health-{day}.md"
    note.parent.mkdir(parents=True, exist_ok=True)
    before = note.read_text(encoding="utf-8") if note.exists() else ""
    # Notes written by earlier versions have no end mark: there the section runs to the end.
    section = re.compile(re.escape(START) + r".*?(?:" + re.escape(END) + r"|\Z)", re.S)
    if section.search(before):
        after = section.sub(lambda _: text, before, count=1)
    else:
        after = before + ("\n" if before else "") + text + "\n"
    if after != before:
        note.write_text(after, encoding="utf-8")
        print(f"Written: {note}")
    notes.append(str(note.relative_to(vault)))

processed.mkdir(parents=True, exist_ok=True)
for path in fresh:
    path.rename(processed / path.name)
print(f"Moved {len(fresh)} file(s) to processed/")


def git(*args):
    try:
        return subprocess.run(["git", "-C", str(vault), *args], capture_output=True).returncode
    except OSError:
        return 1  # git is not installed


if notes and git("rev-parse", "--is-inside-work-tree") == 0:
    git("add", "--", *notes)
    git("commit", "-m", f"health: {date.today().isoformat()}", "--", *notes)  # these notes only
print("Done")
PY
