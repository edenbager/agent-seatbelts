"""Shared bits for the plain-Python tests (no pytest needed)."""
import pathlib
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent


class Checker:
    def __init__(self, name):
        self.name, self.failed, self.total = name, 0, 0

    def __call__(self, label, ok):
        self.total += 1
        self.failed += not ok
        if not ok:
            print(f"FAIL {self.name}: {label}")

    def done(self):
        print(f"{self.name}: {self.total - self.failed}/{self.total} passed")
        return 1 if self.failed else 0


def git(*args, cwd, ok=True):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t.invalid", "-c", "core.hooksPath=/dev/null",
                           *args], cwd=cwd, text=True, capture_output=True, check=ok)
