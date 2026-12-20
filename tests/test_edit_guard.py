"""edit_guard.py: a throwaway repo where origin/main changed a guard file after the branch split, plus made-up paths."""
import json, pathlib, subprocess, sys, tempfile
from helpers import ROOT, Checker, git

HOOK = ROOT / "hooks" / "edit_guard.py"
check = Checker("edit_guard")


def hook(payload):
    out = subprocess.run([sys.executable, str(HOOK)], input=json.dumps(payload), capture_output=True, text=True, timeout=30)
    return out.returncode, out.stdout


def edit(path, tool="Edit", cwd="."):
    key = "notebook_path" if tool == "NotebookEdit" else "file_path"
    return {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": {key: str(path)}, "cwd": str(cwd)}


denied = lambda out: '"deny"' in out

with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp).resolve()
    (root / "hooks").mkdir()
    (root / "docs").mkdir()
    (root / "seatbelts.json").write_text(json.dumps({"guarded": ["hooks/"]}))
    guard, other, doc = root / "hooks/a.py", root / "hooks/b.py", root / "docs/x.md"
    for f in (guard, other, doc):
        f.write_text("v1\n")
    git("init", "-q", "-b", "main", cwd=root)
    git("add", "-A", cwd=root)
    git("commit", "-qm", "one", cwd=root)
    git("switch", "-qc", "old", cwd=root)          # the stale branch splits off here
    git("switch", "-q", "main", cwd=root)
    guard.write_text("v2\n")                       # main changes a.py and docs after the split
    doc.write_text("v2\n")
    git("commit", "-qam", "two", cwd=root)
    git("update-ref", "refs/remotes/origin/main", "main", cwd=root)
    git("switch", "-q", "old", cwd=root)

    rc, out = hook(edit(guard))
    check("denies an edit to a guard file main changed", rc == 0 and denied(out))
    check("reason names the file and the fix", "hooks/a.py" in out and "git show origin/main" in out)
    check("Write is checked too", denied(hook(edit(guard, "Write"))[1]))
    check("allows a guard file main did not change", not hook(edit(other))[1])
    check("allows a non-guard file main changed", not hook(edit(doc))[1])
    check("ignores Read", not hook(edit(guard, "Read"))[1])

    git("switch", "-qc", "fresh", "main", cwd=root)
    check("allows the same file on a branch from main", not hook(edit(guard))[1])

    git("switch", "-q", "old", cwd=root)
    guard.write_text("v3\n")
    git("add", "hooks/a.py", cwd=root)
    staged = subprocess.run([sys.executable, str(HOOK), "--staged"], cwd=root, capture_output=True, text=True)
    check("--staged blocks a commit of the stale file", staged.returncode == 1 and "a.py" in staged.stderr)
    git("reset", "-q", "--hard", cwd=root)
    staged = subprocess.run([sys.executable, str(HOOK), "--staged"], cwd=root, capture_output=True, text=True)
    check("--staged passes with nothing stale staged", staged.returncode == 0)

    git("checkout", "main", "--", "hooks/a.py", cwd=root)
    git("commit", "-qm", "take main's a.py", cwd=root)
    check("allows an edit when the branch already has main's copy", not hook(edit(guard))[1])

    git("update-ref", "-d", "refs/remotes/origin/main", cwd=root)
    check("allows when there is no origin/main", not hook(edit(guard))[1])

    (root / "seatbelts.json").unlink()
    check("off in a repo with no seatbelts.json", not hook(edit(guard))[1])

for path in ("/home/x/<path>", "/path/to/file.py", "/tmp/PLACEHOLDER.md", "/a/.../b.py"):
    check(f"denies made-up path {path}", denied(hook(edit(path))[1]))
real = pathlib.Path(tempfile.mkdtemp()) / "placeholder.png"
real.write_text("x")
check("allows a real file named placeholder", not hook(edit(real))[1])
check("NotebookEdit path checked", denied(hook(edit("/path/to/n.ipynb", "NotebookEdit"))[1]))

for label, stdin in (("bad JSON", "{oops"), ("empty input", ""), ("missing keys", "{}")):
    out = subprocess.run([sys.executable, str(HOOK)], input=stdin, capture_output=True, text=True)
    check(f"{label} prints nothing, exits 0", out.returncode == 0 and not out.stdout and not out.stderr)

sys.exit(check.done())
