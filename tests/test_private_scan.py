"""private_scan.py: finds listed words in tracked and staged files, never prints the word, fails closed in CI."""
import os, pathlib, subprocess, sys, tempfile
from helpers import ROOT, Checker, git

SCAN = ROOT / "scripts" / "private_scan.py"
check = Checker("private_scan")


def run(repo, *args, env=None):
    e = {k: v for k, v in os.environ.items() if k not in ("CI", "PRIVATE_WORDS")}
    e.update(env or {})
    return subprocess.run([sys.executable, str(SCAN), *args], cwd=repo, capture_output=True, text=True, env=e)


with tempfile.TemporaryDirectory() as d:
    repo = pathlib.Path(d)
    git("init", "-q", "-b", "main", cwd=repo)
    (repo / "a.py").write_text("x = 1\nhome = '/home/acme-client/data'\n")
    (repo / "b.md").write_text("nothing here\n")
    git("add", "-A", cwd=repo)
    r = run(repo)
    check("no list locally: skipped, exit 0", r.returncode == 0 and "skipped" in r.stdout)
    r = run(repo, env={"CI": "true"})
    check("no list in CI: fails closed", r.returncode == 1)
    (repo / ".private-words").write_text("# my list\nAcme-Client\n")
    r = run(repo)
    check("finds a listed word, case-insensitive", r.returncode == 1 and "a.py:2" in r.stdout)
    check("never prints the word itself", "acme" not in r.stdout.lower())
    r = run(repo, env={"PRIVATE_WORDS": "nothing, zzz"})
    check("env list adds to the file list", "b.md:1" in r.stdout and "a.py:2" in r.stdout)
    (repo / ".private-words").write_text("zzz\n")
    (repo / ".gitignore").write_text(".private-words\n")
    git("add", "-A", cwd=repo)
    check("clean tree passes", run(repo).returncode == 0)
    (repo / "zzz-notes.md").write_text("ok\n")
    git("add", "zzz-notes.md", cwd=repo)
    r = run(repo, "--staged")
    check("--staged catches a private file name", r.returncode == 1 and "file name" in r.stdout)

    git("reset", "-q", "zzz-notes.md", cwd=repo)
    git("add", "-f", ".private-words", cwd=repo)
    r = run(repo, "--staged")
    check("--staged refuses to commit the private list itself", r.returncode == 1 and "is staged" in r.stdout)
    git("commit", "-qm", "oops", cwd=repo)
    r = run(repo, env={"CI": "true", "PRIVATE_WORDS": "zzz"})
    check("a tracked private list fails the full scan", r.returncode == 1 and "is tracked" in r.stdout)

sys.exit(check.done())
