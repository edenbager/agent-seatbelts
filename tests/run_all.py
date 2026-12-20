#!/usr/bin/env python3
"""Run every tests/test_*.py; exit 1 if any fails."""
import pathlib
import subprocess
import sys

here = pathlib.Path(__file__).resolve().parent
failed = []
for test in sorted(here.glob("test_*.py")):
    r = subprocess.run([sys.executable, str(test)], cwd=here)
    if r.returncode:
        failed.append(test.name)
print("\nall test files passed" if not failed else f"\nFAILED: {', '.join(failed)}")
sys.exit(1 if failed else 0)
