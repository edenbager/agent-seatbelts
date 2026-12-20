#!/usr/bin/env python3
"""Stop an Edit or Write that is sure to go wrong, before it runs.

Two checks, each built after a real agent mistake:
1. Stale guard file: the agent edited a hook on a branch whose copy was 35 lines behind main, so its
   "fix" would have silently undone newer guard work. An edit to a guarded path (the `guarded` list in
   seatbelts.json) is denied when origin/main changed that file after this branch split off.
2. Made-up path: the agent called Edit with a placeholder path. A path with <, >, "/path/to/",
   "placeholder" or "..." in it is denied unless it exists: Write would create a junk file.

Two ways in:
- PreToolUse hook on Edit|Write (JSON on stdin).
- `python3 hooks/edit_guard.py --staged`: the pre-commit hook checks staged files, so a commit from any
  terminal is caught too.
origin/main is only as new as the last `git fetch`. Any error allows the edit: a broken check must never
trap a session.
"""
import json
import pathlib
import re
import subprocess
import sys

EDIT_TOOLS = {"Edit": "file_path", "Write": "file_path", "MultiEdit": "file_path", "NotebookEdit": "notebook_path"}
DEFAULT_GUARDED = ("hooks/", "gates/", "git-hooks/", ".github/")
PLACEHOLDER = re.compile(r"[<>]|/path/to/|placeholder|\.\.\.", re.IGNORECASE)


def git(cwd, *args):
    """Run git in cwd; return (rc, stripped stdout)."""
    out = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, timeout=10)
    return out.returncode, out.stdout.strip()


def guarded(root):
    """Guarded path prefixes from seatbelts.json, or None when this repo has no config (check off)."""
    cfg = pathlib.Path(root) / "seatbelts.json"
    if not cfg.is_file():
        return None
    return tuple(json.loads(cfg.read_text(encoding="utf-8")).get("guarded", DEFAULT_GUARDED))


def stale_reason(root, rel):
    """A reason string if origin/main changed rel after HEAD split off, else None."""
    prefixes = guarded(root)
    if not prefixes or not rel.startswith(prefixes):
        return None
    rc, base = git(root, "merge-base", "HEAD", "origin/main")
    if rc or not base:
        return None
    rc, _ = git(root, "diff", "--quiet", base, "origin/main", "--", rel)
    if rc != 1:  # 0 = main did not touch it since the split; anything else = git error, allow
        return None
    rc, _ = git(root, "diff", "--quiet", "HEAD", "origin/main", "--", rel)
    if rc == 0:  # the branch already holds main's copy (cherry-pick, merge): nothing to be behind
        return None
    _, branch = git(root, "branch", "--show-current")
    return (f"edit_guard: {rel} on branch {branch or 'HEAD'} is behind origin/main (main changed it after "
            f"this branch split off). Build on main's copy: start a fresh branch "
            f"with `git switch -c <b> --no-track origin/main`, or read `git show origin/main:{rel}` first. "
            f"origin/main is as new as your last `git fetch`.")


def check(payload):
    """PreToolUse: return a deny result for a stale guard file or a made-up path, else None."""
    key = EDIT_TOOLS.get(payload.get("tool_name"))
    path = (payload.get("tool_input") or {}).get(key or "", "")
    if not key or not path:
        return None
    if PLACEHOLDER.search(path) and not pathlib.Path(path).exists():  # a real placeholder.png is fine
        reason = (f"edit_guard: '{path}' looks like a made-up path. "
                  f"Find the real file first (ls, Glob or Read), then edit it.")
    else:
        file = pathlib.Path(path)
        folder = file.parent if file.parent.is_dir() else pathlib.Path(payload.get("cwd") or ".")
        rc, root = git(folder, "rev-parse", "--show-toplevel")
        if rc or not root:
            return None
        try:
            rel = file.resolve().relative_to(pathlib.Path(root).resolve()).as_posix()
        except ValueError:
            return None
        reason = stale_reason(root, rel)
    if not reason:
        return None
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                   "permissionDecisionReason": reason}}


def staged(root="."):
    """Pre-commit: print a reason per stale staged file; return 1 if any."""
    rc, names = git(root, "diff", "--cached", "--name-only", "--diff-filter=ACMR")
    reasons = [r for r in (stale_reason(root, n) for n in names.splitlines() if n) if r] if not rc else []
    for r in reasons:
        print(r, file=sys.stderr)
    return 1 if reasons else 0


def main():
    if sys.argv[1:] == ["--staged"]:
        try:
            sys.exit(staged())
        except Exception:
            sys.exit(0)
    try:
        result = check(json.loads(sys.stdin.read()))
        if result:
            print(json.dumps(result))
    except Exception:
        pass
    sys.exit(0)


if __name__ == "__main__":
    main()
