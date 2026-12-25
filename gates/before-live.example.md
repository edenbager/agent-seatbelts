# Before live: checks every live plan answers

Gate: `python3 gates/live_gate.py <plan file>` reads the ids below and prints `gate: PASS n/n` or `gate: FAIL ... open: <ids>`.
A plan has one line per id, in one of three forms:
- `BLn: <tool or command> -> <output line>`
- `BLn: cannot: <reason>; limit: <what keeps the damage small>`
- `BLn: n/a: <reason>`
Words "not checked", "guess", "todo", "tbd" and "check/do/fix/verify/test later" fail the line. So does a result
that names a failure (fail, error, red, or a nonzero exit code), unless it plainly counts none: "0 failed", "errors: 0", "no new errors".
A sentence the gate can't read as zero is refused, even a true one: write "blocked as expected", not "exit 1, as expected". Every run checks every current id. A `## Not checked` section fails unless each bullet starts `cannot:`.
`GATE_SKIP="<reason>"` = a fault hurting customers now; it needs `--log`, so the skip is recorded.

Each row was added or sharpened after something reached a live system that it should have caught. Copy this file,
then edit the rows for your own systems. When a finding after live is one a row would have caught, sharpen that row.

- BL1 readers: list every live flow from the tool itself (not notes) and search each for the ids, names and fields the change touches.
- BL2 customer view: what the customer sees after the change, on a phone-width screen or the real channel, with a screenshot or the sent text, for every branch (each type, the "other" choice, a missing value). A form POST test sends real browser headers.
- BL3 baseline: the result for the inputs that matter and every value the after-check will compare, read on LIVE (never TEST) and written BEFORE the change, then again after.
- BL4 after-check: the daily check line that turns RED if this breaks. None = add that line first.
- BL5 rollback: one dry-run restore output line, and what makes the rollback stale.
- BL6 outside steps: each step on an outside site names where its button was seen on the live screen (a vendor page URL only with "from docs, not seen"); a screen that opens only later is "cannot:" with what to do if it is missing.
- BL7 owner's words: the plan quotes the owner's goal line and says how this change meets it; an untried option closer to those words is named with why it was ruled out.
- BL8 upkeep: what happens when the owner or staff add or edit a row, template or user later.
- BL9 consent and law: every automatic outbound message or call names the consent it relies on (where it is recorded, per contact) and the required wording (ad label, opt-out line). No recorded consent = no send.
- BL10 entry points: every webhook or public endpoint the change adds or uses checks who sent it (signature, secret or allowlist), rejects a replay where the sender supports it, validates the payload, and is rate capped.
- BL11 who sends: the plan names which account, number and agent sends, and that no agent can send from a personal account without a fresh yes for that send.
- BL12 AI rules: for an AI step, the model holds no write tools (code writes the record); every hard rule (money, promises, consent, legal wording) has a code check after the model; the same cases ran 3+ times; the stage is shadow, watched, or live.
