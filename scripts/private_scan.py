#!/usr/bin/env python3
"""Block private words (names, client repos, home paths) from reaching a public repo.

gitleaks finds secrets; it can't know that a client's name or your home folder is private. This scan
reads YOUR list, which never lives in the repo:
- locally: .private-words at the repo root (git-ignored), one word or phrase per line, # for comments;
  a linked worktree without one uses the main checkout's
- in CI: the PRIVATE_WORDS secret, one per line or comma separated

  python3 scripts/private_scan.py            scan every tracked file
  python3 scripts/private_scan.py --staged   scan the staged copies only (pre-commit)

Matches are case-insensitive. A hit prints file:line and the list entry's number, never the word itself,
so a CI log doesn't leak what it guards. In CI (CI=true) an empty list fails: a scan with nothing to look
for would pass silently.
"""
import codecs
import os
import pathlib
import subprocess
import sys

LIST_FILE = ".private-words"


def load_words(root):
    raw = os.environ.get("PRIVATE_WORDS", "")
    path = pathlib.Path(root) / LIST_FILE
    if not path.is_file():  # a linked worktree doesn't get git-ignored files: use the main checkout's list
        common = subprocess.run(["git", "-C", root, "rev-parse", "--git-common-dir"], capture_output=True, text=True).stdout.strip()
        path = (pathlib.Path(root) / common).parent / LIST_FILE
    if path.is_file():
        raw += "\n" + path.read_text(encoding="utf-8-sig")  # -sig: skip a byte order mark
    words = []
    for line in raw.replace(",", "\n").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            words.append(line.lower())
    return words


def git(root, *args):
    return subprocess.run(["git", "-C", root, *args], capture_output=True, check=True).stdout


# A byte that isn't UTF-8 is read as Latin-1, so a Latin-1 file (or one stray byte) is scanned, not skipped.
codecs.register_error("latin1", lambda e: (e.object[e.start:e.end].decode("latin-1"), e.end))


def decode(raw):
    """The text of a file, or None for a binary one: not UTF-8, and holding a zero byte (git's own test for binary)."""
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return raw.decode("utf-16", "replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None if b"\0" in raw else raw.decode("utf-8", "latin1")


def files(root, staged):
    """(path, text) for each tracked or staged text file."""
    # -z: without it git writes a Hebrew or accented name as "\\327\\234...", and that file would be skipped.
    if staged:
        names = git(root, "diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR")
        read = lambda n: git(root, "show", f":{n}")
    else:
        names = git(root, "ls-files", "-z")
        read = lambda n: (pathlib.Path(root) / n).read_bytes()
    for name in os.fsdecode(names).split("\0"):
        if not name or name == LIST_FILE:
            continue
        try:
            text = decode(read(name))
        except (OSError, subprocess.CalledProcessError):
            continue  # gone
        if text is not None:  # gitleaks covers binaries
            yield name, text


def scan(root, words, staged=False):
    """List of 'file:line: private word #n' hits."""
    hits = []
    for name, text in files(root, staged):
        targets = [(0, name)] + list(enumerate(text.splitlines(), 1))
        for lineno, line in targets:
            low = line.lower()
            for n, word in enumerate(words, 1):
                if word in low:
                    where = f"{name}:{lineno}" if lineno else f"{name} (file name)"
                    hits.append(f"{where}: private word #{n}")
    return hits


def main(argv):
    root = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True).stdout.strip() or "."
    words = load_words(root)
    if not words:
        if os.environ.get("CI"):
            print("private_scan: FAIL no private words set (PRIVATE_WORDS secret is empty)")
            return 1
        print(f"private_scan: skipped, no {LIST_FILE} file (add one to turn this check on)")
        return 0
    staged = "--staged" in argv
    if staged and LIST_FILE in git(root, "diff", "--cached", "--name-only").decode().splitlines():
        print(f"private_scan: FAIL {LIST_FILE} is staged: your private list would be committed. "
              f"Run: git rm --cached {LIST_FILE} && echo {LIST_FILE} >> .gitignore")
        return 1
    if LIST_FILE in git(root, "ls-files").decode().splitlines():
        print(f"private_scan: FAIL {LIST_FILE} is tracked: your private list is in the repo. "
              f"Run: git rm --cached {LIST_FILE} && echo {LIST_FILE} >> .gitignore")
        return 1
    hits = scan(root, words, staged=staged)
    for h in hits:
        print(h.encode(sys.stdout.encoding, "backslashreplace").decode(sys.stdout.encoding))
    print(f"private_scan: {'FAIL' if hits else 'ok'} ({len(words)} words, {len(hits)} hits)")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
