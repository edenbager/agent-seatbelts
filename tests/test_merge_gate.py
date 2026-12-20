"""merge_gate.py: merge spellings, the override, content-only PRs, fail closed. Builds a throwaway origin with
two PRs (refs/pull/<n>/head): #1 changes docs only, #2 changes a hook."""
import contextlib, io, json, os, pathlib, subprocess, sys, tempfile
from helpers import ROOT, Checker, git

sys.path.insert(0, str(ROOT / "hooks"))
from merge_gate import allowed, looks_like_merge, pr_from_gh  # noqa: E402

check = Checker("merge_gate")
CFG = {"repo": "o/r", "safe_dirs": ("docs/", "notes/"), "safe_files": {"README.md"}, "main_branch": "main"}


def gh_exit(command):
    with contextlib.redirect_stderr(io.StringIO()):
        try:
            pr_from_gh(command)
        except SystemExit as e:
            return e.code
    return 0


check("allows a docs-only PR", allowed(["docs/a.md", "notes/b.md"], CFG))
check("blocks a PR that also touches a hook", not allowed(["docs/a.md", "hooks/merge_gate.py"], CFG))
check("blocks a PR with no files", not allowed([], CFG))
check("matches single files exactly", not allowed(["README.md.sh"], CFG) and not allowed(["README.md/x"], CFG))
check("reads the PR number", pr_from_gh("gh pr merge 66 --merge --delete-branch") == (None, 66))
check("ignores a quoted mention", pr_from_gh('grep -n "gh pr merge" docs/x.md') is None)
check("blocks a chained merge", gh_exit("gh pr merge 66 && git pull") == 2)
check("blocks a merge with no number", gh_exit("gh pr merge --merge") == 2)
check("blocks a wrapped merge", all(gh_exit(c) == 2 for c in
      ("env gh pr merge 70", "/opt/homebrew/bin/gh pr merge 70", "command gh pr merge 70")))
check("blocks a flag value that could hide the PR", gh_exit("gh pr merge --subject 5 70") == 2
      and gh_exit("gh pr merge -b 12 70") == 2)
check("blocks a branch name instead of a number", gh_exit("gh pr merge my-branch") == 2)
check("sees every merge spelling", all(looks_like_merge(c) for c in (
    "gh pr merge 5", "gh -R o/r pr merge 5", "gh pr -R o/r merge 5", "gh pr --repo=o/r merge 5",
    'bash -c "gh pr merge 5"', "cd x && gh pr merge", "/opt/homebrew/bin/gh pr merge 5", "g\\h pr 'merge' 5",
    "gh pr \\\nmerge 5", "gh api -X PUT repos/o/r/pulls/5/merge", "gh api repos/o/r/pulls/$N/merge -X PUT",
    "gh api repos/o/r/merges -f base=main", "gh api graphql -f query='mutation{mergePullRequest(input:{})}'",
    "gh alias set m 'pr merge'", 'gh pr --subject "a b" merge 5',
    "gh api -X PATCH repos/o/r/git/refs/heads/main -f sha=abc -F force=true",
    "gh api -X PUT repos/o/r/contents/hooks/merge_gate.py -f message=x -f content=eA== -f branch=main",
    "gh api repos/o/r/git/refs -f ref=refs/heads/x -f sha=abc",
    "gh api repos/o/r/git/refs/heads/main -fsha=abc", "gh api repos/o/r/git/refs/heads/main -Fsha=abc",
    'curl -X PATCH -H "Authorization: Bearer t" https://api.github.com/repos/o/r/git/refs/heads/main -d x',
    "curl -X PUT https://api.github.com/repos/o/r/pulls/5/merge")))
check("leaves other commands alone", not any(looks_like_merge(c) for c in (
    "gh pr view 5 --json mergeable", "gh pr list --state merged", "git merge origin/main",
    "git merge-base --is-ancestor a main", "gh pr create --title x --body-file b.md",
    "gh api repos/o/r/contents/README.md", "gh api repos/o/r/git/refs/heads/main --jq .object.sha")))


def run_gate(project_dir, number, repo="r", bash=False, override="", command=None):
    tool_input = ({"command": command or f"gh pr merge {number} --repo o/{repo} --merge"} if bash
                  else {"owner": "o", "repo": repo, "pullNumber": number})
    return subprocess.run([sys.executable, str(ROOT / "hooks/merge_gate.py")], input=json.dumps({"tool_input": tool_input}),
                          text=True, capture_output=True,
                          env={**os.environ, "CLAUDE_PROJECT_DIR": str(project_dir), "MERGE_GATE_OVERRIDE": override})


with tempfile.TemporaryDirectory() as d:
    origin, work, clone = (pathlib.Path(d, n) for n in ("origin.git", "work", "clone"))
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(origin)], check=True)
    subprocess.run(["git", "init", "-q", "-b", "main", str(work)], check=True)
    (work / "README.md").write_text("x")
    git("add", ".", cwd=work)
    git("commit", "-qm", "base", cwd=work)
    git("push", "-q", str(origin), "main", cwd=work)
    (work / "hooks").mkdir()
    (work / "hooks/guard.py").write_text("guard code\n" * 20)
    git("add", ".", cwd=work)
    git("commit", "-qm", "guard", cwd=work)
    git("push", "-q", str(origin), "main", cwd=work)
    for number, path in ((1, "docs/a.md"), (2, "hooks/merge_gate.py"), (3, None)):
        git("checkout", "-q", "-b", f"pr{number}", "main", cwd=work)
        if path is None:  # PR 3 moves a guard into a safe folder
            (work / "docs").mkdir(exist_ok=True)
            git("mv", "hooks/guard.py", "docs/guard.py", cwd=work)
        else:
            (work / path).parent.mkdir(parents=True, exist_ok=True)
            (work / path).write_text("y")
        git("add", ".", cwd=work)
        git("commit", "-qm", f"pr{number}", cwd=work)
        git("push", "-q", str(origin), f"HEAD:refs/pull/{number}/head", cwd=work)
    subprocess.run(["git", "clone", "-q", str(origin), str(clone)], check=True)
    check("fails closed with no seatbelts.json", run_gate(clone, 1, override="1").returncode == 2)
    (clone / "seatbelts.json").write_text(json.dumps({"repo": "o/r", "safe_dirs": ["docs/"], "safe_files": ["README.md"]}))
    for bash, kind in ((False, "tool call"), (True, "command")):
        check(f"denies a docs-only {kind} by default", run_gate(clone, 1, bash=bash).returncode == 2)
        check(f"override opens a docs-only {kind}", run_gate(clone, 1, bash=bash, override="1").returncode == 0)
        check(f"override for another PR stays shut ({kind})", run_gate(clone, 1, bash=bash, override="7").returncode == 2)
        check(f"override never opens another repo ({kind})",
              run_gate(clone, 1, repo="other", bash=bash, override="1").returncode == 2)
    blocked = run_gate(clone, 2, override="2")
    check("blocks a hooks PR and names the file", blocked.returncode == 2 and "hooks/merge_gate.py" in blocked.stderr)
    moved = run_gate(clone, 3, override="3")
    check("blocks a PR that moves a guard into a safe folder", moved.returncode == 2 and "hooks/guard.py" in moved.stderr)
    check("fails closed on a PR it can't read", run_gate(clone, 99999, override="99999").returncode == 2)
    check("override does not open a wrapped merge", all(
        run_gate(clone, 1, bash=True, override="1", command=c).returncode == 2
        for c in ("gh -R o/r pr merge 1", 'bash -c "gh pr merge 1"', "gh api -X PUT repos/o/r/pulls/1/merge")))
    check("override does not open a second merge hidden after a #",
          run_gate(clone, 1, bash=True, override="1", command="gh pr merge 1 -d#; gh pr merge 2").returncode == 2)
    check("override does not switch on auto-merge",
          run_gate(clone, 1, bash=True, override="1", command="gh pr merge 1 --auto").returncode == 2)
    check("lets other commands through", run_gate(clone, 1, bash=True, command="git status").returncode == 0)

sys.exit(check.done())
