"""Thin subprocess bridge forwarding tool-call events to the `phalanx` Rust binary."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
from pathlib import Path

BIN = os.environ.get("PHALANX_BIN", "/tmp/cargo-target/release/phalanx")


def check(event: str | dict) -> str:
    payload = event if isinstance(event, str) else json.dumps(event)
    with tempfile.TemporaryDirectory() as tmp:
        in_path = Path(tmp) / "in.json"
        out_path = Path(tmp) / "out.json"
        in_path.write_text(payload, encoding="utf-8")
        subprocess.run(
            [BIN, "check-action", "--input", str(in_path), "--output", str(out_path)],
            check=True,
        )
        return out_path.read_text(encoding="utf-8").strip()
