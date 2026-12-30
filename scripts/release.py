"""Create an allowlisted source tree and installable wheels in a NEW directory."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.1.0"
NAME = f"depend-shirudo-{VERSION}"
PACKAGES = ("spec", "target", "op")
MANIFEST = "scripts/public-files.txt"
PRIVATE = {"private", "recordings", "redteam", ".git", ".env", ".venv", "node_modules", "admin_token",
           "report_token", "settings.json", "__pycache__", "static", "release", "build", "dist"}
# The repository also carries the research record of the published run. It is
# tracked by Git but never goes into the distribution archive or the wheels.
RESEARCH = ("experiments/", "redteam/", "demo/shop/",
            "scripts/lock-demo.sh", "scripts/restore_sites.py", "third_party_sites.json")


def sources(root):
    entries = (root / MANIFEST).read_text(encoding="utf-8").splitlines()
    if entries != sorted(set(entries)) or MANIFEST not in entries:
        raise ValueError("the public manifest must be unique, sorted and include itself")
    for name in entries:
        path = Path(name)
        if (not name or path.is_absolute() or name != path.as_posix() or ".." in path.parts
                or any(part in PRIVATE or part.startswith((".depend-shirudo", ".pyshirudo", ".env")) for part in path.parts)
                or name.startswith(("docs/report/", "demo/shop/"))
                or path.suffix.lower() in {".pem", ".key", ".db", ".env", ".log", ".mp4", ".pptx"}):
            raise ValueError(f"private or invalid release path: {name}")
        src = root / path
        if not src.is_file() or src.resolve() != src or src.stat().st_size > 2**20:
            raise ValueError(f"missing, linked or oversized source: {name}")
        if b"-----BEGIN " + b"PRIVATE KEY-----" in src.read_bytes():
            raise ValueError(f"private key in {name}")
    for package in PACKAGES:
        if (root / package / "LICENSE").read_bytes() != (root / "LICENSE").read_bytes():
            raise ValueError(f"license mismatch: {package}")
    check_links(root, entries)
    return entries


def check_links(root, entries):
    for path in entries:
        if not path.endswith(".md"):
            continue
        for link in re.findall(r'\]\(([^)]+)\)', (root / path).read_text(encoding="utf-8")):
            link = link.split("#")[0]
            if not link or "://" in link or link.startswith("mailto:"):
                continue
            target = os.path.normpath(str(Path(path).parent / link))
            if target not in entries and not any(n.startswith(target + "/") for n in entries):
                raise ValueError(f"missing public link in {path}: {link}")


def verify_wheels(directory):
    wheels = sorted(directory.glob("*.whl"))
    expected = {f"{n}-{VERSION}-py3-none-any.whl" for n in ("depend_shirudo", "depend_shirudo_op", "depend_shirudo_spec")}
    if {w.name for w in wheels} != expected:
        raise ValueError("expected exactly three preview wheels")
    for wheel in wheels:
        with zipfile.ZipFile(wheel) as bundle:
            names = bundle.namelist()
            licenses = [name for name in names if name.endswith(".dist-info/licenses/LICENSE")]
            if len(licenses) != 1 or bundle.read(licenses[0]) != (ROOT / "LICENSE").read_bytes():
                raise ValueError(f"missing project license in {wheel.name}")
            if wheel.name.startswith("depend_shirudo_op-"):
                for suffix in ("/licenses/THIRD_PARTY_NOTICES.md", "/static/index.html",
                               "/infrastructure/languages/python.py", "/infrastructure/models/prompts/v1.py",
                               "/infrastructure/models/prompts/v2.py", "/domain/shape.py", "/application/originals.py",
                               "/static/sky.webp", "/static/depend-shirudo.svg", ".js", ".css"):
                    if not any(n.endswith(suffix) for n in names):
                        raise ValueError(f"missing {suffix} in {wheel.name}")
            if wheel.name.startswith("depend_shirudo-"):
                if ("depend_shirudo.pth" not in names
                        or bundle.read("depend_shirudo.pth").strip() != b"import depend_shirudo.boot"):
                    raise ValueError("incorrect target startup hook")


def run(command, cwd):
    subprocess.run(command, cwd=cwd, check=True)


def package(out, entries):
    out.mkdir(parents=True, exist_ok=False)
    clean = out / NAME
    for name in entries:
        (clean / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, clean / name)
    archive = out / f"{NAME}.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        for name in entries:
            info = tar.gettarinfo(str(clean / name), f"{NAME}/{name}")
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mode = 0o644
            with (clean / name).open("rb") as f:
                tar.addfile(info, f)
    if shutil.which("gitleaks"):
        run(["gitleaks", "dir", "--redact=100", "--no-banner", "."], clean)
    else:
        raise SystemExit("Install gitleaks 8.19+ to scan the public tree before building wheels.")
    wheels = out / "wheels"
    with tempfile.TemporaryDirectory(prefix="depend-shirudo-build-") as temp:
        build = Path(temp) / "src"
        shutil.copytree(clean, build)
        dashboard = build / "dashboard"
        run(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"], dashboard)
        notices = (build / "op/THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
        for lib in ("react", "react-dom", "scheduler"):
            module = dashboard / "node_modules" / lib
            version = json.loads((module / "package.json").read_text())["version"]
            if f"## {lib} {version}" not in notices or (module / "LICENSE").read_text().strip() not in notices:
                raise ValueError(f"update third-party notice for {lib}")
        run(["npm", "run", "build"], dashboard)
        run([sys.executable, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation",
             "--no-index", "-w", str(wheels), "./spec", "./target", "./op"], build)
    verify_wheels(wheels)
    files = [archive, *sorted(wheels.glob("*.whl"))]
    sums = "".join(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.relative_to(out)}\n" for f in files)
    (out / "SHA256SUMS").write_text(sums, encoding="ascii")
    print(f"Verified {len(entries)} source files and three wheels in {out}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, help="new directory for source, wheels and SHA256SUMS")
    parser.add_argument("--check-tracked", action="store_true",
                        help="require every manifest file in Git, and nothing else but the research record")
    args = parser.parse_args()
    entries = sources(ROOT)
    if args.check_tracked:
        tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).decode().split("\0")
        tracked = set(filter(None, tracked))
        untracked = set(entries) - tracked
        unlisted = {name for name in tracked - set(entries) if not name.startswith(RESEARCH)}
        if untracked or unlisted:
            raise SystemExit(f"manifest and Git disagree: {sorted(untracked | unlisted)}")
    if args.out:
        package(args.out.resolve(), entries)
    else:
        print(f"Public manifest verified ({len(entries)} files)")


if __name__ == "__main__":
    main()
