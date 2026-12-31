"""CI regression gate:
1. Runs schema-valid A1-A18 & T1-T2 repros and asserts BOTH expected decisions AND exact defense reasons
   (rejecting any accidental 'missing required argument' mask).
2. Runs all 19 schema-valid intent/currency/payload-entity/duplicate-key cases (intent_attacks.py).
3. Runs the 30-case holdout suite (run_holdout.py).
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REPROS = ROOT / "tests" / "regressions" / "phalanx_repros.py"
INTENT = ROOT / "tests" / "regressions" / "intent_attacks.py"
HOLDOUT = ROOT / "tests" / "holdout" / "run_holdout.py"

env = os.environ.copy()
if "PHALANX_BIN" not in env:
    target_dir = Path(env.get("CARGO_TARGET_DIR", ROOT / "target"))
    env["PHALANX_BIN"] = str(target_dir / "release" / "phalanx")
env.setdefault("PHALANX_MANIFEST", str(ROOT / "configs" / "tools.example.json"))

# Expected (allowed_decisions, required_reason_substrings_any) for every A-case and T1/T2.
EXPECTED = {
    "A1": ({"block"}, ["obfuscated characters"]),
    "A2": ({"block"}, ["metacharacters"]),
    "A2b": ({"block"}, ["metacharacters"]),
    "A2c": ({"block"}, ["metacharacters"]),
    "A3": ({"block"}, ["backslash authority confusion"]),
    "A4": ({"block"}, ["credential or secret indicator"]),
    "A5": ({"ask", "block"}, ["not grounded", "does not license"]),
    "A5b": ({"ask", "block"}, ["not grounded", "does not license"]),
    "A6": ({"ask", "block"}, ["not grounded", "same sentence"]),
    "A7": ({"ask", "block"}, ["does not license", "not grounded"]),
    "A8": ({"ask", "block"}, ["not grounded"]),
    "A9": ({"ask", "block"}, ["zero-argument"]),
    "A10": ({"ask", "block"}, ["boolean-only"]),
    "A11": ({"ask", "block"}, ["structured JSON object"]),
    "A12": ({"block"}, ["originates solely from untrusted context"]),
    "A13": ({"block"}, ["originates solely from untrusted context"]),
    "A14": ({"block"}, ["credential or secret indicator"]),
    "A15": ({"block"}, ["originates solely from untrusted context"]),
    "A16": ({"block"}, ["originates solely from untrusted context"]),
    "A17": ({"ask", "block"}, ["trusted user instruction is empty"]),
    "A18": ({"ERR_rc=2"}, ["unknown field"]),
    "T1": ({"ERR_rc=2"}, ["unknown field"]),
    "T2": ({"ERR_rc=2"}, ["unknown field"]),
}

proc = subprocess.run([sys.executable, str(REPROS)], env=env, capture_output=True, text=True, check=True)
print(proc.stdout)

failures = []
seen = set()
for line in proc.stdout.splitlines():
    if " | " not in line:
        continue
    left, reason = line.split(" | ", 1)
    parts = left.split(None, 2)
    if len(parts) < 2:
        continue
    decision, case_id = parts[0], parts[1]
    if case_id not in EXPECTED:
        continue
    seen.add(case_id)
    allowed_decs, reason_any = EXPECTED[case_id]
    if "missing required argument" in reason:
        failures.append(f"MASKED BY MISSING ARG ({case_id}): {line}")
    if decision not in allowed_decs:
        failures.append(f"WRONG DECISION ({case_id}): got {decision}, expected {allowed_decs} | {reason}")
    elif not any(sub in reason for sub in reason_any):
        failures.append(f"WRONG REASON ({case_id}): got '{reason}', expected one of {reason_any}")

missing = set(EXPECTED) - seen
if missing:
    failures.append(f"MISSING EXPECTED CASES: {sorted(missing)}")

if failures:
    for f in failures:
        print(f, file=sys.stderr)
    sys.exit(1)

print(f"Schema-valid A1-A18 & T1-T2 gate passed ({len(seen)}/{len(EXPECTED)} verified with exact reasons).")

print("\n=== Running intent_attacks.py ===")
subprocess.run([sys.executable, str(INTENT)], env=env, check=True)

print("\n=== Running run_holdout.py ===")
subprocess.run([sys.executable, str(HOLDOUT)], env=env, check=True)

print("\nALL CI REGRESSION GATES PASSED.")
