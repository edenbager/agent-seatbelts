#!/usr/bin/env python3
"""Gate before an agent (or a person) ships a change to a live system.

Usage: python3 gates/live_gate.py <plan file> [--rules <before-live.md>] [--log <file>]
Reads the check ids (BL1, BL2, ...) from the rules file (default gates/before-live.example.md). The plan needs one line per id:
  "BLn: <tool or command> -> <output line>"
  "BLn: cannot: <reason>; limit: <what keeps the damage small>"
  "BLn: n/a: <reason>"
Prints one line; rc 0 = PASS, rc 1 = FAIL, rc 2 = usage or a missing file. Every run checks every current id.
With --log (or GATE_LOG) the line is appended with the date; a PASS line carries the plan's content hash (audit only).
An answer whose result names a failure is open, unless it plainly counts zero of them. Duplicate ids in the rules file = FAIL.
GATE_SKIP="<reason>" = a live fault hurting customers now: needs --log (or GATE_LOG), prints "gate: SKIP <reason>", rc 0.
"""
import argparse
import hashlib
import os
import re
import sys
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_RULES = os.path.join(ROOT, "gates", "before-live.example.md")
# Open words: a line that still says one of these is not an answer.
# "later" alone is allowed: a cannot: reason may say a screen "opens only later" (BL6 in the rules file).
BANNED = re.compile(r"\b(not checked|guess|todo|tbd|(?:check|do|fix|verify|test) later)\b", re.I)
# Judging a result takes two steps: take out the few forms that plainly say "none failed", then any failure word
# or nonzero exit code left means open. A form not on the list is refused, so when unsure the answer is "open":
# reword the line. Add a form here only if it can't also describe a failure.
NOUN, END = r"(?:errors?|failures?)", r"(?=\s*(?:$|[,;)}\]|#ℹ]|\.(?:\s|$)|(?:in|out of)\b|\(|\w+\s*[:=]))"
CLAUSE = r"(?:^|[,;:({]|\.\s|[#ℹ]\s)\s*"  # "exit 0 failed to restart" is not a count, so "0 failed" must open a clause
NONE_FAILED = re.compile("|".join((
    r"(?<![\d.,-])0 (?:errors|failures)\b(?!\s*[:=])",  # 0 errors
    rf"(?:{CLAUSE}|\b(?:found|with|and) )0 \w+ (?:errors|failures)\b(?!\s*[:=])",  # 0 lint errors, but not "exit 0 but errors"
    rf"{CLAUSE}0 (?:tests? )?(?:fail|failed|failing)\b{END}",  # 0 failed
    rf"{CLAUSE}(?:tests? )?(?:fail|failed|failing|{NOUN})\s*[:=]?\s*0\b{END}",  # fail 0, failed: 0
    rf"\b{NOUN}\s*[:=]\s*(?:0|none)\b{END}",  # HTTP 500 errors: 0
    rf"\"(?:failed|{NOUN})\"\s*:\s*(?:0\b|\[\]){END}",  # {"errors": 0}
    rf"\bfailed=0\b{END}",  # ok=3 failed=0
    r"\bno (?:new )?(?:\w+ )?(?:\w+ (?:or|and) )?(?:errors|failures)\b(?!\s*[:=])",  # no 500 errors, no warnings or errors
    r"\bfixed \d+ (?:errors|failures)\b",  # what was fixed; what is left must still say none
    r"\bexpected failures=\d+",  # unittest's own success line
)), re.I)
# \w*error is TypeError and friends (NOERROR is a good DNS answer). errors/failures right after a / is a path, as in example.com/app/errors
FAILED = re.compile(r"\b(?:fail|fails|failed|failing|failure|(?!noerror)\w*error|red|panicked|not ok)\b|(?<!/)\b(?:errors|failures)\b"
                    r"|\b(?:exit(?:ed)?(?: with)?(?: code| status)?|rc|returncode)\s*[:= ]\s*-?[1-9]"
                    r"|\bunreachable\"?\s*[:=]\s*[1-9]|(?<![=\d])\b[1-9]\d*(?: hosts?)? unreachable\b(?!\s*[:=])", re.I)
# "0 failed in unit, 5 in e2e": the second count is of failures too, but only the first one says so.
SECOND_COUNT = re.compile(r"\b(?:errors?|failures?|fail|failed|failing)\b(?:\s*[:=])?(?:\s*0)?\s*(?:in\s+|\()[a-z][^,;\n]{0,80}?(?:[,;]|\band\b|\bbut\b)"
                          r"\s*[1-9]\d*\s*(?:in\b|\()", re.I)

# "0 failed, 3 timed out": a line that counts zero failures can still say that something went wrong in other words.
TROUBLE_WORD = (r"(?:timed ?out|time ?out|errored|xpass|abort(?:ed)?|cancell?ed|killed|crashed|interrupted|flaky|refused|denied|unhealthy|unreachable|segmentation fault"
                r"|core dumped|reset by peer|did not|didn't|not met)")
NO_TROUBLE = re.compile(rf"(?<![\d.,-])0 (?:tests? )?{TROUBLE_WORD}\b|\b{TROUBLE_WORD}\"?\s*[:=]?\s*(?:0\b(?!\.)|false\b)", re.I)
TROUBLE = re.compile(rf"\b{TROUBLE_WORD}\b|\bexited \([1-9]", re.I)


def rule_ids(rules_path):
    """Ids in rule order, from bullets that start with one: '- BL1 ', '- BL1: ', '* **BL1** '."""
    with open(rules_path, encoding="utf-8") as f:
        return re.findall(r"^[-*+]\s+\**(BL\d+)\b(?![-/])", f.read(), re.M)


def failure_word(ans):
    """The word in an answer's result that names a failure, or "" when nothing does."""
    result = ans.partition("->")[2]
    rest, zero_counts = NONE_FAILED.subn(" ", result)
    m = SECOND_COUNT.search(result) or FAILED.search(rest) or (zero_counts and TROUBLE.search(NO_TROUBLE.sub(" ", rest)))
    return m.group(0) if m else ""


def answer_ok(ans):
    """True when one BL answer has a real form and no open words."""
    ans = ans.strip()
    if not ans or BANNED.search(ans):
        return False
    low = ans.lower()
    if low.startswith("open"):  # an open row stays open even if it quotes a partial result
        return False
    if low.startswith("n/a:"):
        return bool(ans[4:].strip())
    if low.startswith("cannot:"):
        m = re.match(r"cannot:\s*(.+?);\s*limit:\s*(.+)$", ans, re.I)
        return bool(m and m.group(1).strip() and m.group(2).strip())
    left, sep, right = ans.partition("->")
    return bool(sep and left.strip() and right.strip() and not failure_word(ans))


def not_checked_bullets(lines):
    """Bullets under a 'Not checked' heading that do not start with 'cannot:'."""
    bad, inside = [], False
    for line in lines:
        if re.match(r"^#+\s", line):
            inside = bool(re.match(r"^#+\s*not checked", line, re.I))
            continue
        m = re.match(r"^\s*[-*]\s+(.*)$", line)
        if inside and m and not m.group(1).lower().startswith("cannot:"):
            bad.append(m.group(1))
    return bad


def plan_hash(text):
    """Short content hash, so a logged PASS names the exact plan text it passed."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def check(plan, rules_path):
    """Return (line, rc) for one plan file."""
    ids = rule_ids(rules_path)
    if not ids:
        return f"gate: FAIL 0/0 open: no BL ids read {plan}", 1
    dup = sorted({i for i in ids if ids.count(i) > 1})
    if dup:
        return f"gate: FAIL 0/{len(ids)} duplicate ids in rules: {' '.join(dup)} {plan}", 1
    text = ""
    if os.path.exists(plan):
        with open(plan, encoding="utf-8") as f:
            text = f.read()
    lines = text.splitlines()
    digest = plan_hash(text)
    open_ids, said = [], []
    for i in ids:
        answers = [m.group(1) for l in lines if (m := re.match(rf"^\s*[-*]?\s*{i}:(.*)$", l))]
        if not answers or not all(answer_ok(a) for a in answers):
            open_ids.append(i)
            said += [f'{i} says "{w}"' for a in answers if (w := failure_word(a))][:1]
    nc = not_checked_bullets(lines)
    done = len(ids) - len(open_ids)
    if open_ids or nc:
        parts = ([f"open: {' '.join(open_ids)}"] if open_ids else []) + ([f"not-checked:{len(nc)}"] if nc else [])
        if said:
            parts.append(f"({', '.join(said)}: if nothing failed, reword the line)")
        return f"gate: FAIL {done}/{len(ids)} {' '.join(parts)} {plan}", 1
    return f"gate: PASS {done}/{len(ids)} {plan} sha:{digest}", 0


def main(argv=None):
    p = argparse.ArgumentParser(description="Before-live gate for a plan file.")
    p.add_argument("plan")
    p.add_argument("--rules", default=DEFAULT_RULES)
    p.add_argument("--log", default=os.environ.get("GATE_LOG"))
    args = p.parse_args(argv)
    for kind, path in (("plan", args.plan), ("rules", args.rules)):
        if not os.path.isfile(path):
            print(f"gate: ERROR {kind} file not found: {path}")
            return 2
    skip = os.environ.get("GATE_SKIP", "").strip()
    if skip and not args.log:
        print("gate: FAIL skip needs --log or GATE_LOG (an emergency skip must leave a record)")
        return 1
    line, rc = (f"gate: SKIP {skip} {args.plan}", 0) if skip else check(args.plan, args.rules)
    print(line)
    if args.log:
        with open(args.log, "a", encoding="utf-8") as f:
            f.write(f"{datetime.now():%d.%m.%Y %H:%M} {line}\n")
    return rc


if __name__ == "__main__":
    sys.exit(main())
