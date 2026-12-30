"""Thin subprocess bridge forwarding text payloads to the `phalanx` Rust binary."""
from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path

BIN = os.environ.get("PHALANX_BIN", "/tmp/cargo-target/release/phalanx")


def screen(text: str) -> str:
    with tempfile.TemporaryDirectory() as tmp:
        in_path = Path(tmp) / "in.json"
        out_path = Path(tmp) / "out.json"
        in_path.write_text(text, encoding="utf-8")
        subprocess.run(
            [BIN, "check-text", "--input", str(in_path), "--output", str(out_path)],
            check=True,
        )
        return out_path.read_text(encoding="utf-8").strip()
