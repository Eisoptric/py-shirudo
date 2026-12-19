"""The source folder: where a user may put the application's source.

Nothing is sent to the red team and nothing is fetched. There is one folder
(by default ``<out>/source``). If the user copies the application's source
into it, the white box runs and reads it. If the folder is empty, the white
box is skipped and only the black box runs. That is the whole decision.

Only text files a model can use are read: Python, templates, configuration.
Anything large is cut, and the result says so.
"""

import hashlib
import os

NOTE_NAME = "PUT_SOURCE_HERE.txt"
NOTE = """\
Copy the application's source code into this folder to let the red team's
white box read it. Copy the whole tree as it is; sub-folders are fine.

Leave the folder empty and the white box is skipped: the red team then
attacks only as a stranger would (the black box).

What is read: .py files, templates (.html .j2 .jinja) and configuration
(.toml .yaml .yml .json .ini .cfg), up to 300,000 characters in all.
What is skipped: this note, hidden folders, virtual environments,
node_modules, installed packages and compiled files.

The source is sent to the model service the red team is configured to use.
Do not put code here that may not go there.
"""

EXTENSIONS = (".py", ".html", ".j2", ".jinja", ".toml", ".yaml", ".yml", ".json", ".ini", ".cfg")
SKIPPED_FOLDERS = ("__pycache__", "node_modules", "site-packages", "dist-packages", "venv",
                   "env", "build", "dist")
MAX_FILE = 60_000        # characters of one file
MAX_TOTAL = 300_000      # characters in all


def prepare(directory):
    """Make sure the folder is there, with the note that says what it is for."""
    os.makedirs(directory, exist_ok=True)
    note = os.path.join(directory, NOTE_NAME)
    if not os.path.exists(note):
        with open(note, "w", encoding="utf-8") as file:
            file.write(NOTE)


def _source_files(directory):
    """Paths of the files to read, Python first: it matters most if the
    limit is reached."""
    found = []
    for base, folders, names in os.walk(directory):
        kept_folders = []
        for folder in sorted(folders):
            if folder.startswith(".") or folder in SKIPPED_FOLDERS:
                continue
            kept_folders.append(folder)
        folders[:] = kept_folders
        for name in sorted(names):
            if name == NOTE_NAME or not name.endswith(EXTENSIONS):
                continue
            found.append(os.path.join(base, name))
    found.sort(key=lambda path: (not path.endswith(".py"), path))
    return found


def read(directory):
    """``{"files": {relative path: text}, "sha256": ..., "truncated": bool}``,
    or None if the user put nothing there."""
    if not os.path.isdir(directory):
        return None
    files = {}
    total = 0
    truncated = False
    for path in _source_files(directory):
        try:
            with open(path, encoding="utf-8", errors="replace") as file:
                text = file.read(MAX_FILE + 1)
        except OSError:
            continue
        if len(text) > MAX_FILE:
            text = text[:MAX_FILE]
            truncated = True
        if total + len(text) > MAX_TOTAL:
            truncated = True
            break
        total += len(text)
        files[os.path.relpath(path, directory)] = text
    if not files:
        return None
    digest = hashlib.sha256()
    for name in sorted(files):
        digest.update(name.encode() + b"\0" + files[name].encode() + b"\0")
    return {"files": files, "sha256": digest.hexdigest(), "truncated": truncated}
