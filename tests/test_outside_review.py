"""Outside review, 26.12.2026: the exception for Python's own secrets module also let a project's secrets.py be read,
and a result that names a failure somewhere else on the line was taken as "none failed"."""
import sys
from helpers import ROOT, Checker

sys.path[:0] = [str(ROOT / "hooks"), str(ROOT / "gates")]
from block_dangerous import find_reason  # noqa: E402
from live_gate import answer_ok  # noqa: E402

check = Checker("outside_review")

# `python3 -c` looks in the current folder first, so a project's own secrets.py wins over Python's module.
for cmd in ('python3 -c "from secrets import API_KEY; print(API_KEY)"', 'python3 -c "from secrets import *; print(API_KEY)"',
            'python3 -c "from secrets import token_hex, API_KEY; print(API_KEY)"', 'python3 -c "import secrets; print(secrets.API_KEY)"',
            'python3 -c "import secrets as s; print(s.API_KEY)"', 'python3 -c "import secrets; print(secrets.__dict__)"',
            'python3 -c "import secrets; print(open(\'./secrets.py\').read())"', 'python3 -c "import secrets; print(vars(secrets))"',
            'python3 -c "import secrets\nprint(secrets.API_KEY)"', 'python3 -c "import os, secrets; print(secrets.token_hex(), secrets . API_KEY)"',
            'python3 -c "from secrets import choice as c, API_KEY as k; print(k)"', 'python3 -c "from secrets import (API_KEY); print(API_KEY)"',
            'python3 -c "from secrets import token_hex; import secrets; print(secrets.token)"'):
    check(f"blocks {cmd!r}", find_reason(cmd) is not None)
for cmd in ('python3 -c "import secrets; print(secrets.token_urlsafe(16))"', 'python3 -c "from secrets import choice, token_hex; print(token_hex(8))"',
            'python3 -c "from secrets import token_hex as t; print(t())"', 'python3 -c "import secrets,string; print(secrets.SystemRandom().random())"'):
    check(f"allows {cmd!r}", find_reason(cmd) is None)

for bad in ("web1 : ok=3 changed=0 unreachable=1 failed=0", "ok=3 unreachable: 2 failed=0", "2 unreachable, 0 failed", "0 failed in unit, 5 in e2e",
            "0 errors in unit, 5 in e2e", "0 failed in unit and 5 in e2e", "0 failed (unit), 5 (e2e)", "errors: 0 in api, 3 in web", "0 failed in unit; 12 in e2e"):
    check(f"open: {bad!r}", not answer_ok(f"x -> {bad}"))
for good in ("web1 : ok=3 changed=0 unreachable=0 failed=0", "12 passed, 0 failed in 0.3s", "0 failed in 2m 3s", "404 errors: 0 in the last hour", "0 failed out of 12",
             "12 passed, 0 failed (3.2s)", "0 errors in 24h", "0 failed in 1.2 seconds, 12 passed"):
    check(f"answered: {good!r}", answer_ok(f"x -> {good}"))

sys.exit(check.done())
