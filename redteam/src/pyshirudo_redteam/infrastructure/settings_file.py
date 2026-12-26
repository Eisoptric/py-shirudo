"""The red team's settings: one small file, edited from the board.

There are no command-line options. What the red team needs to know about
the service it attacks is kept in ``<home>/settings.json`` and changed on
the board's Settings tab.
"""

import json
import os
import shutil

# (name, what it is, the value to start with). A whole number stays a whole
# number; "write anew" is yes or no.
SETTINGS = [
    ("language", "the board's language: zh or en", "zh"),
    ("image", "the service's Docker image", "pyshirudo-shop"),
    ("guarded_env", "env file that starts the service WITH pyshirudo",
     os.path.join(".pyshirudo", "target.env")),
    ("plain_env", "env file that starts it without (empty: none needed)", ""),
    ("plain_url", "a running service WITHOUT pyshirudo, to attack as it is (empty: start copies)", ""),
    ("guarded_url", "a running service WITH pyshirudo, to attack as it is (empty: start copies)", ""),
    ("guarded_log", "that guarded service's log file, to read what it loaded and refused", ""),
    ("runner_image", "the image attack scripts run in when the service is not started here",
     "python:3.12-slim"),
    ("lock", "the service's dependency lock", os.path.join("demo", "shop", "requirements.lock")),
    ("shop", "the running service, for ordinary traffic", "http://127.0.0.1:8770"),
    ("port", "the port the service listens on, in its container", 8770),
    ("traffic", "the service's traffic script, or none", os.path.join("demo", "shop", "smoke.py")),
    ("source", "the source folder for the white box (empty: the one here)", ""),
    ("account", "the account file for the insider box (empty: the one here)", ""),
    ("backend", "the model service: claude-code or openai", "claude-code"),
    ("model", "the model", "claude-opus-5-5"),
    ("effort", "how hard the model thinks: low, medium, high", "medium"),
    ("endpoint", "an OpenAI-compatible API's base URL (backend openai)", ""),
    ("attempts", "tries at an HTTP attack that works unpatched", 3),
    ("hunt", "also look at the application's own code, not only its dependencies", True),
    ("hunt_limit", "endpoints of the application's own code a box may flag", 10),
    ("chain", "steps to take after a first one works, to show what it leads to (0: none)", 2),
    ("fixed", "run what works against the dependency's fixed release too, and count only "
              "what does not work there", True),
    ("jobs", "advisories attacked at once", 4),
    ("again", "have the models write anew instead of reusing", False),
    ("report", "let the guarded copy report where its env file says", False),
]
DEFAULTS = {name: value for name, _, value in SETTINGS}
DESCRIPTIONS = {name: description for name, description, _ in SETTINGS}
ORDER = [name for name, _, _ in SETTINGS]

# What the user put in the home folder: never removed by a clean-up.
# ("shared" is where a red team that runs in a container keeps its temporary files.)
KEPT_ON_START_OVER = ("source", "account.txt", "settings.json", "shared")


def home():
    """Where the red team keeps everything: settings, what its models
    wrote, its reports, and the two things a user may give it."""
    return os.environ.get("PYSHIRUDO_REDTEAM_HOME") or ".pyshirudo-redteam"


def path():
    return os.path.join(home(), "settings.json")


def load():
    """The settings, with the starting value for anything not saved."""
    saved = {}
    try:
        with open(path(), encoding="utf-8") as file:
            saved = json.load(file)
    except (OSError, ValueError):
        pass
    values = dict(DEFAULTS)
    for name in ORDER:
        if name in saved and type(saved[name]) is type(DEFAULTS[name]):
            values[name] = saved[name]
    return values


def save(values):
    os.makedirs(home(), exist_ok=True)
    with open(path(), "w", encoding="utf-8") as file:
        json.dump({name: values[name] for name in ORDER}, file, indent=1)


def parse(name, text):
    """What the user typed for a setting, as its value. Raises ValueError
    with a sentence when it cannot be."""
    text = text.strip()
    default = DEFAULTS[name]
    if isinstance(default, bool):
        if text.lower() in ("y", "yes", "true", "1", "on"):
            return True
        if text.lower() in ("n", "no", "false", "0", "off", ""):
            return False
        raise ValueError("yes or no")
    if isinstance(default, int):
        least = 0 if name == "chain" else 1
        if not text.isdigit() or int(text) < least:
            raise ValueError(f"a whole number, {least} or more")
        return int(text)
    if name == "language" and text not in ("zh", "en"):
        raise ValueError("zh or en")
    if name == "backend" and text not in ("claude-code", "openai"):
        raise ValueError("claude-code or openai")
    return text


def shown(value):
    if isinstance(value, bool):
        return "yes" if value else "no"
    return str(value) if value != "" else "-"


def start_over():
    """Remove everything the red team wrote: the attacks and scripts of its
    models, what it found, its reports. What the user gave it stays."""
    removed = []
    folder = home()
    if not os.path.isdir(folder):
        return removed
    for name in sorted(os.listdir(folder)):
        if name in KEPT_ON_START_OVER:
            continue
        target = os.path.join(folder, name)
        if os.path.isdir(target):
            shutil.rmtree(target, ignore_errors=True)
        else:
            os.remove(target)
        removed.append(name)
    return removed
