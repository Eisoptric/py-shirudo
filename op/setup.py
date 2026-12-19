"""Prevent publishing an operator wheel with a missing dashboard."""
from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py


class DashboardBuild(build_py):
    def run(self):
        static = Path(__file__).parent / "src/pyshirudo_op/interface/static"
        if not self.editable_mode and not (
            (static / "index.html").is_file()
            and any((static / "assets").glob("*.js"))
            and any((static / "assets").glob("*.css"))
        ):
            raise RuntimeError("Build the dashboard first: cd dashboard && npm ci && npm run build")
        super().run()


setup(cmdclass={"build_py": DashboardBuild})
