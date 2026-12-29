"""The small JSON files the pipeline keeps between passes."""

import json
import os


def load(path, default=None):
    """The file's content, or ``default`` (an empty dictionary if not given)
    when there is no such file."""
    try:
        with open(path, encoding="utf-8") as file:
            return json.load(file)
    except FileNotFoundError:
        return {} if default is None else default


def save(path, value):
    """Write the whole file, or leave the old one: never a half-written file."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    temporary = path + ".tmp"
    with open(temporary, "w", encoding="utf-8") as file:
        json.dump(value, file, indent=1, sort_keys=True)
    os.replace(temporary, path)


def append_line(path, value):
    """One more line of a record that only grows."""
    with open(path, "a", encoding="utf-8") as file:
        file.write(json.dumps(value, sort_keys=True) + "\n")
