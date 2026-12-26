# agent-seatbelts

Hooks and checks that stop a coding agent (built for Claude Code) from doing the five things that hurt most:
merging its own PRs, running destructive commands, reading secrets, skipping the checks, and weakening
the guards that judge it.

**Seatbelts, not a sandbox.** These catch honest mistakes by a capable agent. A determined script
(variables, base64, a Python file) can still get around a regex. Pair them with permission rules and a
human who merges.

## What's inside

| Guard | Stops | How |
|---|---|---|
| `hooks/merge_gate.py` | The agent merging a PR | PreToolUse hook. Default deny. Catches `gh pr merge`, REST and GraphQL merges, and `gh alias`. A human can open one content-only PR with `MERGE_GATE_OVERRIDE=<n>`. Fails closed. |
| `hooks/block_dangerous.py` | `rm -rf`, force push, `.env` reads, `curl \| sh`, `--no-verify` | PreToolUse hook on Bash. Finds the command wherever one can start: after `;`, inside `bash -c`, `$(...)`, `sudo`, `xargs`, `find -exec`. |
| `hooks/edit_guard.py` | Editing a stale copy of a guard; writing to a made-up path | PreToolUse hook on Edit/Write, and `--staged` in the pre-commit hook. |
| `git-hooks/pre-commit` | Secrets and private words in a commit | gitleaks, `scripts/private_scan.py`, then the stale-guard check. Runs from any terminal, agent or not. |
| `git-hooks/pre-push` | A direct push to main | Free private repos can't protect branches, so the hook does. |
| `.github/workflows/guard-files.yml` | A PR quietly weakening a guard | `pull_request_target` runs main's copy of the check, so a PR can't edit the check that judges it. |
| `gates/live_gate.py` | Shipping to a live system on a guess | Every check id in the rules file needs evidence (`tool -> output`) that names no failure, a `cannot: ...; limit: ...`, or `n/a: ...`. |

## Install (3 steps)

1. Copy `hooks/`, `gates/`, `git-hooks/`, `scripts/` and `.github/workflows/guard-files.yml` into your repo, then copy `seatbelts.example.json` to `seatbelts.json` and set your repo and safe paths.
2. Merge `settings.example.json` into `.claude/settings.json` (hooks plus deny rules).
3. Run `git config core.hooksPath git-hooks` once per clone (git then ignores any hooks you already have in `.git/hooks`, so move those over first), install [gitleaks](https://github.com/gitleaks/gitleaks), put your private words in `.private-words`, and add `.private-words` to `.gitignore` (the pre-commit hook refuses to commit it either way; a linked git worktree uses the main checkout's list). For CI, put the same list in a `PRIVATE_WORDS` repo secret.

In an empty new repo, push main once before step 3: after it, `pre-push` blocks every direct push to main, the first one too. (Already did step 3? Run `git push --no-verify -u origin main` yourself, once.)

Try the live gate: `python3 gates/live_gate.py gates/plan.example.md` prints `gate: PASS 12/12`.

Run the tests: `python3 tests/run_all.py` (Python 3.9+, git; no other dependencies).

## Limits (read these)

- **A guard only works where it runs.** Repo hooks run only in clients that load `.claude/settings.json`. Some cloud and web sessions don't, so there the written rule is the only gate. Check yours.
- **Regex is a seatbelt.** See the top of `block_dangerous.py` for what it can't see.
- **The live gate refuses when unsure.** "0 failed" and "no new errors" pass; "failure rate 0%" or "exit 1, as expected" doesn't. The gate prints the word it stopped on; if nothing failed, reword the line ("all requests answered", "blocked as expected").
- **Private words are read as text.** `private_scan.py` reads UTF-8, Latin-1 and UTF-16 with a byte order mark. Other encodings (a Windows Hebrew file, for example) can hide a non-English word.
- **Public repos must allow `pull_request_target`.** GitHub now blocks that trigger on public repos by default, so `guard-files` fails at startup until you add an Actions policy (Settings → Actions → Policies): target `.github/workflows/guard-files.yml`, restrict events to `pull_request_target`, restrict actors to yourself (see [GitHub's note](https://gh.io/securely-using-pull_request_target#default-policy-for-pull_request_target)). The workflow never checks out PR code, which is what makes it safe to allow.
- **Red isn't blocked.** On a free private repo GitHub can't make a check required, so `guard-files` going red means "a human should look", not "can't merge".
- **The deny rule beats the override.** `settings.example.json` denies `gh pr merge` outright. Keep that if no agent should ever merge; remove it if you want the `MERGE_GATE_OVERRIDE` path.

## Why each one exists

See [docs/LESSONS.md](docs/LESSONS.md): each guard was written after a real agent mistake.

## License

MIT
