"""Only here to put one extra file into the wheel: depend_shirudo.pth, at the top
of site-packages. It is what makes `pip install` the whole installation: the
file imports depend_shirudo.boot when an interpreter starts, and that does nothing
unless DEPEND_SHIRUDO_* variables say where the tree is. Everything else about the
package is in pyproject.toml."""

import os

from setuptools import setup
from setuptools.command.build_py import build_py


class build_py_with_pth(build_py):
    def run(self):
        super().run()
        if not self.editable_mode:   # an editable install manages its own .pth files
            target = os.path.join(self.build_lib, "depend_shirudo.pth")
            with open(target, "w", encoding="utf-8") as f:
                f.write("import depend_shirudo.boot\n")


setup(cmdclass={"build_py": build_py_with_pth})
