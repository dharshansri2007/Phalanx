"""Subprocess bridge forwarding tool-call events to the `phalanx` Rust binary.

Uses a persistent `phalanx serve` JSONL pipe by default so the manifest, pin
registry, and guard stay warm in memory across calls. Set `PHALANX_NO_SERVE=1`
to force legacy one-shot `check-action` invocations.
"""
from __future__ import annotations

import atexit
import json
import os
import shutil
import subprocess
import tempfile
import threading
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

_LOCK = threading.Lock()
_WORKER: subprocess.Popen[str] | None = None
_WORKER_KEY: tuple[str, ...] | None = None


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


def _close_worker() -> None:
    global _WORKER, _WORKER_KEY
    if _WORKER is not None:
        try:
            if _WORKER.stdin:
                _WORKER.stdin.close()
            _WORKER.wait(timeout=2)
        except Exception:
            try:
                _WORKER.kill()
            except Exception:
                pass
        _WORKER = None
        _WORKER_KEY = None


atexit.register(_close_worker)


def _check_oneshot(payload: str, binary: str, manifest_args: list[str]) -> str:
    with tempfile.TemporaryDirectory() as tmp:
        in_path = Path(tmp) / "in.json"
        out_path = Path(tmp) / "out.json"
        in_path.write_text(payload, encoding="utf-8")
        subprocess.run(
            [binary, "check-action", "--input", str(in_path), "--output", str(out_path), *manifest_args],
            check=True,
        )
        return out_path.read_text(encoding="utf-8").strip()


def _check_persistent(payload: str, binary: str, manifest_args: list[str]) -> str:
    global _WORKER, _WORKER_KEY
    compact = payload.replace("\r", " ").replace("\n", " ")
    key = (
        binary,
        *manifest_args,
        os.environ.get("PHALANX_PINS", ""),
        os.environ.get("PHALANX_AUDIT_LOG", ""),
        os.environ.get("PHALANX_AUDIT_HEAD", ""),
        os.environ.get("PHALANX_TAINT_POLICY", ""),
        os.environ.get("PHALANX_REQUIRE_ATTESTATION", ""),
    )

    with _LOCK:
        for attempt in range(2):
            if _WORKER is None or _WORKER.poll() is not None or _WORKER_KEY != key:
                _close_worker()
                _WORKER = subprocess.Popen(
                    [binary, "serve", *manifest_args],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    bufsize=1,
                )
                _WORKER_KEY = key
            assert _WORKER.stdin is not None and _WORKER.stdout is not None
            try:
                _WORKER.stdin.write(compact + "\n")
                _WORKER.stdin.flush()
                line = _WORKER.stdout.readline()
                if not line:
                    raise BrokenPipeError("phalanx serve closed stdout unexpectedly")
                resp = line.strip()
                parsed = json.loads(resp)
                if "error" in parsed:
                    raise ValueError(parsed["error"])
                return resp
            except BrokenPipeError:
                _close_worker()
                if attempt == 1:
                    raise
        raise RuntimeError("phalanx serve failed after retry")


def check(event: str | dict) -> str:
    payload = event if isinstance(event, str) else json.dumps(event)
    binary = _resolve_bin()
    manifest_args = _resolve_manifest_args()
    if os.environ.get("PHALANX_NO_SERVE") == "1":
        return _check_oneshot(payload, binary, manifest_args)
    return _check_persistent(payload, binary, manifest_args)
