"""Reading the source of an installed release."""

from depend_shirudo_op.infrastructure import installed


def test_modules_are_read_from_where_the_release_was_installed(tmp_path):
    def install(package, version, site):
        (tmp_path / "asked").write_text(f"{package}=={version}")
        import os
        os.makedirs(os.path.join(site, "pkg", "sub"))
        os.makedirs(os.path.join(site, "pkg-1.0.dist-info"))
        for name, text in (("pkg/__init__.py", "A = 1\n"), ("pkg/core.py", "import os\n"),
                           ("pkg/sub/__init__.py", ""), ("pkg-1.0.dist-info/x.py", ""),
                           ("pkg/data.txt", "no")):
            with open(os.path.join(site, name), "w") as file:
                file.write(text)

    found = installed.modules("pkg", "1.0", str(tmp_path / "sites"), install)
    assert found == {"pkg": ("A = 1\n", True), "pkg.core": ("import os\n", False),
                     "pkg.sub": ("", True)}
    # The second time nothing is installed.
    again = installed.modules("pkg", "1.0", str(tmp_path / "sites"),
                              lambda *a: (_ for _ in ()).throw(AssertionError("installed twice")))
    assert again == found
