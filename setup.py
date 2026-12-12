"""Build hook of the package (the settings are in pyproject.toml).

The wheel carries what `agentbrakes install` needs besides the guard modules: the installer script, its helper and
the Insurance package, copied from `core/` into `agentbrakes/_open/`. Files are copied as they are, byte for byte.
`core/agent-guard` itself is the package; its non-Python files are named in pyproject.toml (package-data).
"""
import os

from setuptools import setup
from setuptools.command.build_py import build_py

CORE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "core")
SINGLE_FILES = ("install.sh", "install_settings.py")
TREES = ("insurance",)


class BuildPy(build_py):
    def run(self):
        super().run()
        target = os.path.join(self.build_lib, "agentbrakes", "_open")
        for name in SINGLE_FILES:
            self.mkpath(target)
            self.copy_file(os.path.join(CORE, name), os.path.join(target, name))
        for tree in TREES:
            for folder, dirs, files in os.walk(os.path.join(CORE, tree)):
                dirs[:] = sorted(d for d in dirs if d != "__pycache__")
                for name in sorted(files):
                    if name.endswith(".pyc"):
                        continue
                    source = os.path.join(folder, name)
                    destination = os.path.join(target, os.path.relpath(source, CORE))
                    self.mkpath(os.path.dirname(destination))
                    self.copy_file(source, destination)


setup(cmdclass={"build_py": BuildPy})
