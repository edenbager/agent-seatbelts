"""live_gate.py on fake rules and plans: PASS, open ids, banned words, Not checked, skip needs a log, shipped rules file."""
import os
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "gates"))
from live_gate import DEFAULT_RULES, answer_ok, check, rule_ids  # noqa: E402

# Answer forms
assert answer_ok(" daily_check.sh -> GREEN 4/4")
assert answer_ok(" cannot: no API scope; limit: one test entry, owner watches")
assert answer_ok(" n/a: no customer text changes")
assert not answer_ok(" n/a:")
assert not answer_ok(" cannot: no scope")            # limit missing
assert not answer_ok(" check later -> fine")          # banned phrase
assert not answer_ok(" open: half done -> x")
assert not answer_ok(" just a sentence")
assert not answer_ok(" CRM test -> FAILED")             # a failed result is not a pass
assert not answer_ok(" daily_check.sh -> RED 3/4")
assert answer_ok(" grep fail_count -> 0 hits")          # 'fail_count' is one word, not a failure

with tempfile.TemporaryDirectory() as tmp:
    t = pathlib.Path(tmp)
    rules = t / "rules.md"
    rules.write_text("- BL1 readers: x\n- BL2 view: y\nnot a rule\n- BL3 base: z\n")
    assert rule_ids(rules) == ["BL1", "BL2", "BL3"]

    plan = t / "plan.md"
    plan.write_text("BL1: grep -> 0 hits\n- BL2: n/a: no view\nBL3: cannot: no TEST; limit: rollback ready\n")
    line, rc = check(str(plan), rules)
    assert rc == 0 and line.startswith("gate: PASS 3/3"), line

    plan.write_text("BL1: grep -> 0 hits\nBL2: guess -> fine\n")
    line, rc = check(str(plan), rules)
    assert rc == 1 and "open: BL2 BL3" in line, line

    plan.write_text("BL1: a -> b\nBL2: a -> b\nBL3: a -> b\n## Not checked\n- credits\n- cannot: x; limit: y\n")
    line, rc = check(str(plan), rules)
    assert rc == 1 and "not-checked:1" in line, line

    # Every run checks every current id: a 4th id added later reopens an old plan.
    plan.write_text("BL1: a -> b\nBL2: a -> b\nBL3: a -> b\n")
    rules.write_text(rules.read_text() + "- BL4 new: w\n")
    line, rc = check(str(plan), rules)
    assert rc == 1 and line.startswith("gate: FAIL 3/4 open: BL4"), line

    # Only "not checked" bullets open: no empty "open:" in the line.
    plan.write_text("BL1: a -> b\nBL2: a -> b\nBL3: a -> b\nBL4: a -> b\n## Not checked\n- x\n")
    line, rc = check(str(plan), rules)
    assert rc == 1 and "open:" not in line and "not-checked:1" in line, line

    # A cannot: reason may say "later"; "check later" is still open.
    assert answer_ok(" cannot: the screen opens only later; limit: stop and send a screenshot")
    assert not answer_ok(" cannot: check later; limit: none")

    log = t / "gate.log"
    # Duplicate ids in the rules file fail loudly.
    rules.write_text("- BL1 a\n- BL1 b\n")
    line, rc = check(str(plan), rules)
    assert rc == 1 and "duplicate" in line, line

    # An emergency skip needs a log.
    import subprocess
    script = pathlib.Path(__file__).resolve().parent.parent / "gates" / "live_gate.py"
    env = dict(os.environ, GATE_SKIP="customers hurt now")
    env.pop("GATE_LOG", None)
    r = subprocess.run([sys.executable, str(script), str(plan)], env=env, capture_output=True, text=True)
    assert r.returncode == 1 and "needs --log" in r.stdout, r.stdout
    r = subprocess.run([sys.executable, str(script), str(plan), "--log", str(log)], env=env, capture_output=True, text=True)
    assert r.returncode == 0 and "SKIP" in log.read_text(), r.stdout

    assert check(str(t / "missing.md"), rules)[1] == 1
    r = subprocess.run([sys.executable, str(script), str(t / "missing.md")], capture_output=True, text=True)
    assert r.returncode == 2 and "not found" in r.stdout, r.stdout

# The shipped rules file has ids BL1..BLn in order.
ids = rule_ids(DEFAULT_RULES)
assert ids == [f"BL{i}" for i in range(1, len(ids) + 1)] and len(ids) >= 8, ids
assert os.path.exists(DEFAULT_RULES)
print(f"live_gate: ok ({len(ids)} ids in before-live.example.md)")
