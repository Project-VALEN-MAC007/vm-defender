"""Level 2 of the Jev Rabbit Hole: per-attacker presentation knobs.

Jev still never writes text. For each attacker it picks, from the options
below, how the decoy *looks*:

``style``     wording of a clue line that is a whole comment line
              (``# deploy notes: /x`` -> ``# URGENT - latest copy moved to /x ...``)
``richness``  how large data exports look (record lists scaled up, never down,
              so a row quoted elsewhere always still exists)
``naming``    file name pattern of data/backup/config files on the web decoy
              (``customers.csv`` -> ``customers_final_v2.csv``)

Every option is written and reviewed here; the plan may only name an option
key. Unknown keys fall back to the default, which renders the decoy exactly
as level 1 did. Choices are frozen per session like clue choices.
"""
from __future__ import annotations

import re

KNOBS = {
    "style": {
        "question": "How should a clue that points this attacker to the next decoy file be worded so they "
                    "most likely open it?",
        "default": "plain",
        "options": {
            "plain": {"text": None,
                      "describe": "Keep the file's own neutral wording. Suits automated scanners that do not read."},
            "forgotten": {"text": "TODO remove before go-live: {path}",
                          "describe": "A leftover developer note. Suits curious explorers reading source or config leaks."},
            "urgent": {"text": "URGENT - latest copy moved to {path}, do not share outside ops",
                       "describe": "Pressure and secrecy. Suits data thieves and credential hunters."},
            "handover": {"text": "handover: current files are under {path} (same login as before)",
                         "describe": "Hints that known credentials still work. Suits attackers testing logins."},
            "casual": {"text": "old copy still at {path}",
                       "describe": "Low-key and easy to miss. Suits cautious manual attackers."},
        },
    },
    "richness": {
        "question": "How large should data exports look to keep this attacker interested?",
        "default": "normal",
        "options": {
            "normal": {"factor": 1, "describe": "Ordinary size. Suits scanners and attackers not after data."},
            "rich": {"factor": 2.5, "describe": "Clearly larger exports. Suits attackers who opened data files."},
            "bulk": {"factor": 5, "describe": "Looks like a full database dump. Suits data thieves."},
        },
    },
    "naming": {
        "question": "Which file name pattern for backup and data files would most tempt this attacker?",
        "default": "as_is",
        "options": {
            "as_is": {"pattern": None, "describe": "Keep the original names. Suits scanners using wordlists."},
            "dated": {"pattern": "{stem}_{date}{ext}", "describe": "Dated copies (customers_2026-12-01.csv). "
                      "Suits attackers looking for the latest data."},
            "final": {"pattern": "{stem}_final_v2{ext}", "describe": "Final-version files. Suits attackers "
                      "after finished, real-looking documents."},
            "bak": {"pattern": "{stem}{ext}.bak", "describe": "Forgotten .bak copies. Suits attackers hunting "
                    "backup leftovers."},
        },
    },
}
NAMES = tuple(KNOBS)
RENAMED_CATEGORIES = {"backup", "data", "config", "notes"}
SCALED = re.compile(r"\{\{\s*(people_csv|people_json):(\d+)\s*\}\}|"
                    r"\{\{\s*(csv|json|sql):([a-z0-9_]+):(\d+)\s*\}\}")
MAX_SCALED = 200  # records.MAX_ROWS and Faker.people cap
COMMENT_CLUE = re.compile(r"^(\s*)(#|//|;|--)\s*[^{}]*?\{\{\s*clue:([a-z0-9_-]{1,32})\s*\}\}[\s.]*$")
DATE_SUFFIX = re.compile(r"[_-](?:\d{4}-\d{2}-\d{2}|\d{8}|\d{4}-\d{2})$")


def default(name: str) -> str:
    return KNOBS[name]["default"]


def valid(name: str, value) -> str:
    """The option key if the plan named a real option, else the default."""
    return value if name in KNOBS and value in KNOBS[name]["options"] else default(name)


def enabled(settings) -> tuple:
    """Knobs switched on in config (``ai.knobs``); all of them by default."""
    names = settings.get("knobs", list(NAMES)) if isinstance(settings, dict) else list(NAMES)
    return tuple(n for n in NAMES if n in (names or []))


def questions(names) -> dict:
    """Jev choice questions, one per knob. The criteria are option descriptions only."""
    result = {}
    for name in names:
        spec = KNOBS[name]
        result[f"knob_{name}"] = {"type": "choice", "instructions": spec["question"],
                                  "criteria": {key: option["describe"] for key, option in spec["options"].items()}}
    return result


# ---------------------------------------------------------------------------
# Applying the knobs
# ---------------------------------------------------------------------------

def styled_line(line: str, style: str, paths: str) -> str | None:
    """A whole-line comment clue reworded in ``style``; None to keep the line as written."""
    text = KNOBS["style"]["options"].get(style, {}).get("text")
    match = COMMENT_CLUE.match(line)
    if not text or not match:
        return None
    return f"{match.group(1)}{match.group(2)} {text.format(path=paths)}"


def scale(template: str, richness: str) -> str:
    """Record-list placeholders scaled by the richness factor, capped at MAX_SCALED."""
    factor = KNOBS["richness"]["options"].get(richness, {}).get("factor", 1)
    if factor == 1:
        return template

    def bigger(match):
        if match.group(1):
            return "{{%s:%d}}" % (match.group(1), min(MAX_SCALED, round(int(match.group(2)) * factor)))
        return "{{%s:%s:%d}}" % (match.group(3), match.group(4), min(MAX_SCALED, round(int(match.group(5)) * factor)))
    return SCALED.sub(bigger, template)


def scaled_count(count: int, richness: str) -> int:
    factor = KNOBS["richness"]["options"].get(richness, {}).get("factor", 1)
    return min(MAX_SCALED, round(count * factor)) if factor != 1 else count


def renamed(path: str, naming: str, date: str) -> str:
    """``path`` with its file name in the ``naming`` pattern. Folders, files
    without an extension and dot files keep their name."""
    pattern = KNOBS["naming"]["options"].get(naming, {}).get("pattern")
    if not pattern or path.endswith("/"):
        return path
    folder, _, name = path.rpartition("/")
    stem, dot, ext = name.rpartition(".")
    if not dot or not stem or stem.startswith("."):
        return path
    stem = DATE_SUFFIX.sub("", stem) or stem
    return f"{folder}/" + pattern.format(stem=stem, ext="." + ext, date=date)


def rename_map(items, naming: str, date: str) -> dict:
    """item id -> renamed path for the items ``naming`` applies to. A new name
    that clashes with another path keeps the original."""
    taken = {item.path for item in items}
    result = {}
    for item in items:
        if item.kind != "file" or item.category not in RENAMED_CATEGORIES:
            continue
        new = renamed(item.path, naming, date)
        if new != item.path and new not in taken:
            taken.add(new)
            result[item.id] = new
    return result
