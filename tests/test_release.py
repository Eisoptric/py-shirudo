"""Publication is opt-in for each source file, including tests and docs."""

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("preview_release", ROOT / "scripts/release.py")
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


def test_public_file_list_and_local_links():
    files = set(release.sources(ROOT))
    assert {"LICENSE", "SECURITY.md", "README.zh-TW.md", "demo/preview/hello.py",
            "dashboard/package-lock.json", "op/THIRD_PARTY_NOTICES.md",
            ".github/workflows/ci.yml", "scripts/release.py"} <= files
    assert not any(path.startswith("demo/") and not path.startswith("demo/preview/")
                   for path in files)


def test_operator_modules_and_language_guide_are_in_the_archive():
    files = set(release.sources(ROOT))
    expected = {str(p.relative_to(ROOT)) for p in (ROOT / "op/src/depend_shirudo_op").rglob("*.py")
                if "static" not in p.parts}
    assert expected and expected <= files
    assert {"docs/languages.md", "tests/op/test_languages.py", "tests/op/test_prompts.py",
            "tests/op/test_compare.py", "tests/op/test_originals.py", "tests/op/test_shape.py",
            "tests/op/test_keep_best.py"} <= files


def manifest(root, extra):
    path = root / release.MANIFEST
    path.parent.mkdir()
    path.write_text("".join(name + "\n" for name in sorted([release.MANIFEST, extra])))


@pytest.mark.parametrize("name", [
    "recordings/run.json", "redteam/sample.py", "docs/report/results.md", "demo/shop/app.py",
    ".pyshirudo-test/trusted/pub", ".depend-shirudo-test/trusted/pub", "data/admin_token", "data/report_token", "service/.env.local",
    "deploy/example.pem", "dashboard/node_modules/x.js", "../outside", "/absolute",
])
def test_cannot_opt_private_files_in(tmp_path, name):
    manifest(tmp_path, name)
    with pytest.raises(ValueError, match="private or invalid"):
        release.sources(tmp_path.resolve())


def test_reject_link_even_when_target_is_inside_project(tmp_path):
    manifest(tmp_path, "innocent.txt")
    (tmp_path / "innocent.txt").symlink_to(tmp_path / release.MANIFEST)
    with pytest.raises(ValueError, match="linked"):
        release.sources(tmp_path.resolve())


def test_reject_private_key_in_ordinary_file(tmp_path):
    manifest(tmp_path, "notes.txt")
    (tmp_path / "notes.txt").write_bytes(b"-----BEGIN " + b"PRIVATE KEY-----\n")
    with pytest.raises(ValueError, match="private key"):
        release.sources(tmp_path.resolve())
