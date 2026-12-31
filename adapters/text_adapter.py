"""Thin subprocess bridge forwarding text payloads to the `phalanx` Rust binary."""
from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path

from adapters.action_adapter import _resolve_bin


def screen(text: str) -> str:
    binary = _resolve_bin()
    with tempfile.TemporaryDirectory() as tmp:
        in_path = Path(tmp) / "in.json"
        out_path = Path(tmp) / "out.json"
        in_path.write_text(text, encoding="utf-8")
        subprocess.run(
            [binary, "check-text", "--input", str(in_path), "--output", str(out_path)],
            check=True,
        )
        return out_path.read_text(encoding="utf-8").strip()
