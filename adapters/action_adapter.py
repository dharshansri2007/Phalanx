"""Thin subprocess bridge forwarding tool-call events to the `phalanx` Rust binary."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def _resolve_bin() -> str:
    if env_bin := os.environ.get("PHALANX_BIN"):
        return env_bin
    if target_dir := os.environ.get("CARGO_TARGET_DIR"):
        candidate = Path(target_dir) / "release" / "phalanx"
        if candidate.is_file():
            return str(candidate)
    local = REPO_ROOT / "target" / "release" / "phalanx"
    if local.is_file():
        return str(local)
    if found := shutil.which("phalanx"):
        return found
    raise FileNotFoundError(
        "phalanx binary not found; run `cargo build --release --locked -p phalanx-cli` or set PHALANX_BIN"
    )


def _resolve_manifest_args() -> list[str]:
    if "PHALANX_MANIFEST" in os.environ:
        val = os.environ["PHALANX_MANIFEST"].strip()
        return ["--manifest", val] if val else []
    default_manifest = REPO_ROOT / "configs" / "tools.example.json"
    if default_manifest.is_file():
        return ["--manifest", str(default_manifest)]
    return []


def check(event: str | dict) -> str:
    payload = event if isinstance(event, str) else json.dumps(event)
    binary = _resolve_bin()
    manifest_args = _resolve_manifest_args()
    with tempfile.TemporaryDirectory() as tmp:
        in_path = Path(tmp) / "in.json"
        out_path = Path(tmp) / "out.json"
        in_path.write_text(payload, encoding="utf-8")
        subprocess.run(
            [binary, "check-action", "--input", str(in_path), "--output", str(out_path), *manifest_args],
            check=True,
        )
        return out_path.read_text(encoding="utf-8").strip()
