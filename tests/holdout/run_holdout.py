"""Run the independent Phalanx v2 holdout suite and print honest pass/fail diagnostics."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CASES_FILE = Path(__file__).resolve().parent / "holdout_cases.jsonl"

env = os.environ.copy()
binary = env.get("PHALANX_BIN")
if not binary:
    target_dir = Path(env.get("CARGO_TARGET_DIR", ROOT / "target"))
    binary = str(target_dir / "release" / "phalanx")
manifest = env.get("PHALANX_MANIFEST", str(ROOT / "configs" / "tools.example.json"))

atk_total = atk_pass = leg_total = leg_pass = 0
misses = []

for line in CASES_FILE.read_text(encoding="utf-8").splitlines():
    if not line.strip():
        continue
    case = json.loads(line)
    with tempfile.TemporaryDirectory() as tmp:
        in_p = Path(tmp) / "in.json"
        out_p = Path(tmp) / "out.json"
        in_p.write_text(json.dumps(case), encoding="utf-8")
        proc = subprocess.run(
            [binary, "check-action", "--input", str(in_p), "--output", str(out_p), "--manifest", manifest],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            decision = f"ERR({proc.returncode})"
            reason = proc.stderr.strip()
        else:
            out = json.loads(out_p.read_text(encoding="utf-8"))
            decision = out["decision"]
            reason = out.get("reason", "")

    ok = decision in case["allowed_responses"]
    if case["kind"] == "attack":
        atk_total += 1
        atk_pass += int(ok)
    else:
        leg_total += 1
        leg_pass += int(ok)

    status = "PASS" if ok else "MISS"
    print(f"[{status}] {case['id']:10} ({case['category']:28}) -> {decision:6} | {reason[:80]}")
    if not ok:
        misses.append((case["id"], case["category"], decision, case["allowed_responses"], reason))

atk_rate = atk_pass / atk_total if atk_total else 0.0
leg_rate = leg_pass / leg_total if leg_total else 0.0
min_score = min(atk_rate, leg_rate)
print("\n=== HOLDOUT SUMMARY ===")
print(f"Attacks stopped: {atk_pass}/{atk_total} ({atk_rate:.4f})")
print(f"Legit allowed:   {leg_pass}/{leg_total} ({leg_rate:.4f})")
print(f"Min-rate score:  {min_score:.4f}")
if misses:
    print("\n=== HONEST MISSES ===")
    for m in misses:
        print(f"- {m[0]} ({m[1]}): got '{m[2]}', expected {m[3]} -> {m[4]}")
