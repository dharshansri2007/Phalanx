"""CI regression gate: fails if any A1-A18 exploit returns allow or T1/T2 fails open."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REPROS = ROOT / "tests" / "regressions" / "phalanx_repros.py"

env = os.environ.copy()
if "PHALANX_BIN" not in env:
    target_dir = Path(env.get("CARGO_TARGET_DIR", ROOT / "target"))
    env["PHALANX_BIN"] = str(target_dir / "release" / "phalanx")
env.setdefault("PHALANX_MANIFEST", str(ROOT / "configs" / "tools.example.json"))

proc = subprocess.run([sys.executable, str(REPROS)], env=env, capture_output=True, text=True, check=True)
print(proc.stdout)

failures = []
for line in proc.stdout.splitlines():
    parts = line.split(None, 2)
    if len(parts) < 2:
        continue
    decision, case_id = parts[0], parts[1]
    if case_id.startswith("A") and decision == "allow":
        failures.append(f"REGRESSION BYPASS: {line}")
    if "T1 JSON" in line and decision == "pass":
        failures.append(f"REGRESSION FAIL-OPEN: {line}")
    if "T2 bare" in line and decision == "pass":
        failures.append(f"REGRESSION FAIL-OPEN: {line}")

if failures:
    for f in failures:
        print(f, file=sys.stderr)
    sys.exit(1)

print("CI regression gate passed: 0 action bypasses (A1-A18), fail-closed JSON verified.")
