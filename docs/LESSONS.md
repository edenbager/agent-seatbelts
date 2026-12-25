# Why each guard exists

Each guard came from a real mistake in daily work with a coding agent, between November and December 2026.

- **edit_guard (stale guard file).** The agent edited a hook on a branch whose copy was 35 lines behind main. Its "fix" would have quietly undone newer guard work. Now an edit to a guarded file that main changed after the branch split is denied.
- **edit_guard (made-up path).** The agent called Edit with a placeholder path. Write would have created a junk file. Paths with `<`, `>`, `/path/to/`, the word `placeholder` or `...` are denied unless they exist (`ImagePlaceholder.tsx` and `[...slug]` are real names).
- **live_gate.** Changes reached live systems with steps that were planned but never checked. The gate turns "I think it's fine" into one evidence line per check, and each later miss sharpened a row.
- **pre-commit audit.** An audit of the hooks asked that a hook stop on any unset variable or failed command, not carry on past it. `set -eu` does that, and each check exits 1 on its own.
- **merge_gate.** A rule that said "the agent never merges" was only text in a prompt. The gate made merging default-deny, with a per-PR override only a human can set before the session starts.
- **block_dangerous (13.12 swarm).** A team of reviewer agents was asked to break the hook and found working bypasses: abbreviated flags (`--no-verif`), quoted flags (`"--force"`), `find -exec rm -rf`, wrapper flags with values (`timeout -s KILL 10 rm -rf`). Each one is now a test case.
- **guard-files.** A PR can edit the very check that reviews it. `pull_request_target` runs main's copy, so the lock can't be removed in the same PR.
- **The lesson that surprised me.** The guards didn't run in cloud sessions at all, because those didn't load the repo's hook settings. There, the written rule was the only gate. That's why the README's first limit is "a guard only works where it runs".
- **Two outside reviews (20.12).** After going public, a fresh Claude reviewer and Gemini were each asked to break the hooks. Between them they found about 20 working bypasses, including `git push -fu`, `2>/dev/null rm -rf`, `r\m -rf`, `'r'm -rf`, `git config --unset core.hooksPath`, `git -ccore.hooksPath=/dev/null`, `curl | sudo -E bash` and a guard renamed into `docs/` to slip past the merge gate. Each one is now a test. The lesson: ask a second model to attack your guards before you trust them.
