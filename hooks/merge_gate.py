#!/usr/bin/env python3
"""PreToolUse hook: a default-deny merge gate for coding agents.

Wire it on Bash and on the GitHub MCP merge tool (see settings.example.json). Every merge is denied by default.
A human opens one PR at a time by starting the agent with MERGE_GATE_OVERRIDE=<PR number>, and even then only
when every file the PR changes is content (the safe_dirs / safe_files in seatbelts.json). A PR that touches
the guards themselves stays the human's to merge, so the agent can't weaken its own guards.

It reads the PR's files with git (refs/pull/<n>/head), not the GitHub API, so it needs no token.
Fails closed: if it can't read the config or the PR, the merge is blocked.
"""
import json
import os
import re
import shlex
import subprocess
import sys

OVERRIDE = "MERGE_GATE_OVERRIDE"
CONFIG = "seatbelts.json"
# Flags that take no value: anything else (--subject 5, -b 12) could hide which PR gh merges.
PLAIN_FLAGS = {"--merge", "-m", "--squash", "-s", "--rebase", "-r", "--delete-branch", "-d"}  # no --auto
# Zero or more flags, each with an optional value: `gh -R o/r pr merge`, `gh pr --repo=o/r merge`.
FLAGS = r"(?:\s+-\S+(?:\s+(?!pr\b|merge\b)[^-\s]\S*)?)*"
MERGE_FORMS = (
    r"\bgh" + FLAGS + r"\s+pr" + FLAGS + r"\s+merge\b",
    r"\bgh" + FLAGS + r"\s+alias\s+set\b",  # an alias could rename the merge
    r"pulls/[^\s/]+/merge\b",  # REST
    r"repos/\S+/merges\b",
    r"\b(?:mergePullRequest|enablePullRequestAutoMerge|mergeBranch|updateRefs?|createCommitOnBranch)\b",  # GraphQL
    # Writing a branch through the API is a merge by another name: moving a ref or committing a file.
    r"\bgh\b[^\n]*(?:git/refs|/contents/)[^\n]*(?:\s-X\s*['\"]?(?:PUT|PATCH|POST|DELETE)|--method|\s-[fF](?=\s|\w)|--raw-field|--field|--input)",
    r"\bgh\b[^\n]*(?:\s-X\s*['\"]?(?:PUT|PATCH|POST|DELETE)|--method|\s-[fF](?=\s|\w)|--raw-field|--field|--input)[^\n]*(?:git/refs|/contents/)",
    # The same API calls without gh.
    r"\b(?:curl|wget|http|xh)\b[^\n]*api\.github\.com[^\n]*(?:git/refs|/contents/|/merges?\b|/graphql)",
)


def load_config(root):
    """seatbelts.json from the project root: repo, safe_dirs, safe_files, main_branch."""
    with open(os.path.join(root, CONFIG), encoding="utf-8") as f:
        cfg = json.load(f)
    return {
        "repo": cfg["repo"].lower(),
        "safe_dirs": tuple(cfg.get("safe_dirs", [])),
        "safe_files": set(cfg.get("safe_files", [])),
        "main_branch": cfg.get("main_branch", "main"),
    }


def config_changed(root):
    """True when seatbelts.json here isn't the one on origin's default branch: an agent could widen safe_dirs just
    before it merges. Origin is asked for that branch, because main_branch comes from the file being checked."""
    def git(*args):
        return subprocess.run(["git", "-C", root, *args], capture_output=True, text=True, encoding="utf-8", timeout=60,
                              env={**os.environ, "GIT_NO_REPLACE_OBJECTS": "1"})
    default = re.search(r"^ref: refs/heads/(\S+)\s+HEAD", git("ls-remote", "--symref", "origin", "HEAD").stdout, re.M)
    if not default:
        deny("could not read origin's default branch")
    # The full ref name: a local branch or tag can also be called origin/main.
    ref = f"refs/remotes/origin/{default.group(1)}"
    if git("fetch", "-q", "origin", f"+refs/heads/{default.group(1)}:{ref}").returncode:
        deny("could not fetch origin's default branch")
    theirs = git("show", f"{ref}:./{CONFIG}")
    if theirs.returncode:
        return False  # none there yet: first setup
    with open(os.path.join(root, CONFIG), encoding="utf-8") as f:
        return f.read() != theirs.stdout


def safe(path, cfg):
    """Content: under a safe_dirs folder, or exactly one of safe_files (README.md.sh is not README.md)."""
    return path.startswith(cfg["safe_dirs"]) or path in cfg["safe_files"]


def allowed(paths, cfg):
    """True when the PR changes at least one file and every one is content."""
    return bool(paths) and all(safe(p, cfg) for p in paths)


def changed_files(root, number, main="main"):
    """The files PR <number> changes against origin/<main>, fetched fresh from origin."""
    def git(*args):
        return subprocess.run(["git", "-C", root, *args], capture_output=True, text=True,
                              check=True, timeout=60).stdout
    ref = f"refs/merge-gate/{number}"
    git("fetch", "-q", "origin", f"+refs/pull/{number}/head:{ref}", f"+refs/heads/{main}:refs/remotes/origin/{main}")
    # --no-renames lists both sides of a rename, so moving hooks/x.py into docs/ still names hooks/x.py.
    return git("diff", "--name-only", "--no-renames", f"origin/{main}...{ref}").splitlines()


def looks_like_merge(command):
    """True for a merge in any spelling the gate knows. Quotes and backslashes are dropped first, so
    `bash -c "..."` and `g\\h` count. A quoted mention counts too: blocking it is the safe side."""
    flat = re.sub(r"\\\n|[\"'\\]", "", command)
    short = re.sub(r"\"[^\"]*\"|'[^']*'", "q", command)  # a quoted flag value with spaces is one word
    return any(re.search(form, text) for form in MERGE_FORMS for text in (flat, short))


def deny(reason):
    print(f"Merge blocked: {reason}. A human merges this one.", file=sys.stderr)
    sys.exit(2)


def pr_from_gh(command):
    """(repo or None, PR number) from a `gh pr merge` command; None when the command runs no merge.
    Fails closed: a merge that is chained, wrapped (env gh, /path/to/gh), names a branch or URL instead
    of a number, or uses a flag that takes a value is blocked. A quoted mention (grep "gh pr merge") passes."""
    if not re.search(r"\bpr\s+merge\b", command):
        return None
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""  # bash reads a # inside a word as text; shlex would drop a second merge after it
    words = list(lexer)
    parts, part = [], []
    for w in words:
        if w and set(w) <= set("&|;()<>"):
            parts.append(part)
            part = []
        else:
            part.append(w)
    parts.append(part)
    merges = [p for p in parts if any(p[i:i + 2] == ["pr", "merge"] and p[i - 1].rsplit("/", 1)[-1] == "gh"
                                      for i in range(1, len(p)))]
    if not merges:
        return None
    if len(parts) > 1 or merges[0][:3] != ["gh", "pr", "merge"]:
        deny("run plain `gh pr merge <number>` alone, so the gate can read which PR it is")
    repo, numbers, rest = None, [], iter(merges[0][3:])
    for w in rest:
        if w in ("-R", "--repo"):
            repo = next(rest, "")
        elif w.startswith("--repo="):
            repo = w.split("=", 1)[1]
        elif w.isdigit():
            numbers.append(int(w))
        elif w not in PLAIN_FLAGS:
            deny(f"`{w}` isn't a plain merge flag; use `gh pr merge <number> --merge --delete-branch`")
    if len(numbers) != 1:
        deny("name exactly one PR number: `gh pr merge <number>`")
    return repo, numbers[0]


def main():
    try:
        event = json.load(sys.stdin)
        tool_input = event["tool_input"]
        override = os.environ.get(OVERRIDE, "")
        if "command" in tool_input and not looks_like_merge(tool_input["command"]):
            sys.exit(0)
        root = os.environ.get("CLAUDE_PROJECT_DIR", ".")
        cfg = load_config(root)
        if not override:
            deny("merges are off by default")
        if config_changed(root):
            deny(f"{CONFIG} here differs from the one on origin's default branch, and it decides what is safe to merge")
        if "command" in tool_input:  # Bash
            found = pr_from_gh(tool_input["command"])
            if found is None:
                deny("the override opens only a plain `gh pr merge <number>`")
            repo, number = found
            if repo is not None and repo.lower() != cfg["repo"]:
                deny("the override covers only this project's repo")
        else:  # GitHub MCP tool
            if f"{tool_input['owner']}/{tool_input['repo']}".lower() != cfg["repo"]:
                deny("the override covers only this project's repo")
            number = int(tool_input["pullNumber"])
        files = changed_files(root, number, cfg["main_branch"])
    except Exception as e:  # fail closed
        deny(f"could not read the PR's files ({type(e).__name__})")
    if not allowed(files, cfg):
        outside = [p for p in files if not safe(p, cfg)] or ["(no files)"]
        deny("it changes guard files (only content files are the agent's to merge): " + ", ".join(outside[:5]))
    if override != str(number):
        deny(f"the override names another PR, not {number}")
    sys.exit(0)


if __name__ == "__main__":
    main()
