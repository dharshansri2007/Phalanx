"""Thin subprocess bridge forwarding text payloads to the `phalanx` Rust binary."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

# Harnesses load this file by path from their own directory.
_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.append(_REPO_ROOT)

from adapters.action_adapter import _resolve_bin  # noqa: E402


def _check_text(binary: str, payload: str) -> subprocess.CompletedProcess[bytes] | str:
    with tempfile.TemporaryDirectory() as tmp:
        in_path = Path(tmp) / "in.json"
        out_path = Path(tmp) / "out.json"
        in_path.write_text(payload, encoding="utf-8", errors="replace")
        proc = subprocess.run(
            [binary, "check-text", "--input", str(in_path), "--output", str(out_path)],
            capture_output=True,
            timeout=float(os.environ.get("PHALANX_SERVE_TIMEOUT", "15")),
        )
        if proc.returncode != 0:
            return proc
        return out_path.read_text(encoding="utf-8").strip()


def screen(text: str) -> str:
    binary = _resolve_bin()
    result = _check_text(binary, text)
    # Exit 2 means the text looked like JSON but is not a text event: it is
    # still text to be screened.
    if not isinstance(result, str) and result.returncode == 2:
        result = _check_text(binary, json.dumps({"content": text}))
    if isinstance(result, str):
        return result
    result.check_returncode()
    raise RuntimeError("phalanx check-text produced no verdict")
