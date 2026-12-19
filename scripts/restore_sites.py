"""Reinstall the third-party packages the published runs used.

The operator installed each advisory's vulnerable and fixed release into
experiments/<run>/operator/scan/cases/<case>/site and site-fixed, and the red
team installed what its scripts asked for into experiments/<run>/redteam/
packages/<id>. Those copies are other projects' code, about two gigabytes, so
the repository keeps only their names, versions and wheel tags, in
third_party_sites.json, and this script puts them back from PyPI.

    python scripts/restore_sites.py            install every directory that is missing
    python scripts/restore_sites.py --check    only say which are missing

They were installed on linux/aarch64 under CPython 3.12 (python:3.12-slim on
Apple silicon), so the wheels are fetched for that platform, whatever this
machine is.
"""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIST = os.path.join(ROOT, "third_party_sites.json")


def _tag(dist_info):
    with open(os.path.join(dist_info, "WHEEL"), encoding="utf-8") as handle:
        return [line.split()[1] for line in handle if line.startswith("Tag:")]


def _name_version(dist_info):
    name = version = None
    with open(os.path.join(dist_info, "METADATA"), encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if line.startswith("Name:"):
                name = line.split(":", 1)[1].strip()
            elif line.startswith("Version:"):
                version = line.split(":", 1)[1].strip()
            if name and version or not line.strip():
                break
    return name, version


def _platforms(tags):
    found = sorted({tag.split("-")[2] for tag in tags} - {"any"})
    return found or ["manylinux_2_28_aarch64"]


def restore(check):
    with open(LIST, encoding="utf-8") as handle:
        listing = json.load(handle)
    missing = [d for d in listing["directories"] if not os.path.isdir(os.path.join(ROOT, d))]
    print(f"{len(missing)} of {len(listing['directories'])} directories missing")
    if check:
        return 1 if missing else 0
    for directory in missing:
        target = os.path.join(ROOT, directory)
        for dist in listing["directories"][directory]:
            if "installed_mark" in dist:
                continue
            command = [sys.executable, "-m", "pip", "install", "--quiet", "--no-deps",
                       "--disable-pip-version-check", "--target", target,
                       "--only-binary=:all:", "--python-version", listing["python"],
                       "--implementation", listing["implementation"]]
            for platform in _platforms(dist["tags"]):
                command += ["--platform", platform]
            subprocess.run(command + [f"{dist['name']}=={dist['version']}"], check=True)
        for dist in listing["directories"][directory]:
            if "installed_mark" in dist:
                with open(os.path.join(target, ".installed"), "w", encoding="utf-8") as handle:
                    handle.write(dist["installed_mark"])
        print("restored", directory)
    return 0


if __name__ == "__main__":
    sys.exit(restore("--check" in sys.argv))
