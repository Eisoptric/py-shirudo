"""Whether a module nobody imported yet can still be imported later."""

from depend_shirudo_op.domain import imports

PACKAGE = {
    "pkg": ("PLUGINS = ['gif', 'tiff']\n", True),
    "pkg.core": ("from . import PLUGINS\n"
                 "def init():\n"
                 "    for plugin in PLUGINS:\n"
                 "        __import__(f'pkg.{plugin}')\n"
                 "def show():\n"
                 "    from . import viewer\n", False),
    "pkg.gif": ("", False),
    "pkg.tiff": ("from . import tags\n", False),
    "pkg.tags": ("", False),
    "pkg.viewer": ("", False),
    "pkg.fonts": ("from . import glyphs\n", False),
    "pkg.glyphs": ("", False),
}


def verdicts(loaded, package=PACKAGE, outside=()):
    return {name: verdict.kind for name, verdict in imports.classify(package, loaded, outside).items()}


def test_an_import_inside_a_function_is_lazy():
    assert verdicts({"pkg", "pkg.core"})["pkg.viewer"] == imports.LAZY


def test_a_plugin_named_in_a_list_is_lazy_and_so_is_what_it_imports():
    found = imports.classify(PACKAGE, {"pkg", "pkg.core"})
    assert found["pkg.tiff"].kind == imports.LAZY
    assert found["pkg.tags"].path == ["pkg.core", "pkg.tiff", "pkg.tags"]


def test_what_nothing_loaded_can_import_is_never():
    found = verdicts({"pkg", "pkg.core"})
    assert found["pkg.fonts"] == imports.NEVER
    assert found["pkg.glyphs"] == imports.NEVER


def test_the_application_naming_a_module_makes_it_lazy():
    found = verdicts({"pkg", "pkg.core"}, outside=["def draw():\n    from pkg import fonts\n"])
    assert found["pkg.fonts"] == imports.LAZY
    assert found["pkg.glyphs"] == imports.LAZY


def test_a_name_nobody_can_read_is_unknown():
    package = dict(PACKAGE)
    package["pkg.core"] = ("def load(name):\n    __import__(name)\n", False)
    found = verdicts({"pkg", "pkg.core"}, package)
    assert found["pkg.fonts"] == imports.UNKNOWN


def test_an_import_only_a_type_checker_reads_does_not_count():
    package = dict(PACKAGE)
    package["pkg.core"] = ("from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    from . import fonts\n", False)
    assert verdicts({"pkg", "pkg.core"}, package)["pkg.fonts"] == imports.NEVER
