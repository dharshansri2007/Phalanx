"""Subprocess bridge forwarding tool-call events to the `phalanx` Rust binary.

Uses a persistent `phalanx serve` JSONL pipe by default so the manifest, pin
registry, and guard stay warm in memory across calls. Every dict request carries
a unique correlation ID verified against the reply, reads enforce a timeout, and
ANY exception (including KeyboardInterrupt/timeout) kills the worker so a stale
verdict can never bleed into a subsequent call. Set `PHALANX_NO_SERVE=1` for
one-shot `check-action` invocations.
"""
from __future__ import annotations

import atexit
import itertools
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
_READER: threading.Thread | None = None
_WORKER_KEY: tuple[str, ...] | None = None
_REQ_COUNTER = itertools.count(1)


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
    global _WORKER, _WORKER_KEY, _READER
    proc = _WORKER
    reader, _READER = _READER, None
    _WORKER = None
    _WORKER_KEY = None
    if proc is not None:
        try:
            proc.kill()
        except Exception:
            pass
        try:
            if proc.stdin:
                proc.stdin.close()
        except Exception:
            pass
        try:
            proc.wait(timeout=2)
        except Exception:
            pass
        if reader is not None:
            reader.join(1)
        # Closing a stream another thread is still reading can deadlock.
        if reader is None or not reader.is_alive():
            try:
                if proc.stdout:
                    proc.stdout.close()
            except Exception:
                pass


atexit.register(_close_worker)


def _check_oneshot(payload: str, binary: str, manifest_args: list[str]) -> str:
    with tempfile.TemporaryDirectory() as tmp:
        in_path = Path(tmp) / "in.json"
        out_path = Path(tmp) / "out.json"
        in_path.write_text(payload, encoding="utf-8")
        subprocess.run(
            [binary, "check-action", "--input", str(in_path), "--output", str(out_path), *manifest_args],
            check=True,
            timeout=_timeout_s(),
        )
        return out_path.read_text(encoding="utf-8").strip()


def _timeout_s() -> float:
    return float(os.environ.get("PHALANX_SERVE_TIMEOUT", "15"))


def _read_line(stream, timeout_s: float) -> str:
    """`readline` with a deadline covering the whole line, on every platform.

    `select` only reports that *some* bytes arrived, so a partial line could
    block forever; it also does not work on Windows pipes.
    """
    global _READER
    result: list[str] = []
    failure: list[BaseException] = []

    def run() -> None:
        try:
            result.append(stream.readline())
        except BaseException as exc:  # re-raised in the caller
            failure.append(exc)

    _READER = threading.Thread(target=run, daemon=True)
    _READER.start()
    _READER.join(timeout_s)
    if _READER.is_alive():
        raise TimeoutError(f"phalanx serve timed out after {timeout_s:.1f}s")
    if failure:
        raise failure[0]
    return result[0]


def _check_persistent(
    event: str | dict,
    binary: str,
    manifest_args: list[str],
) -> str:
    global _WORKER, _WORKER_KEY
    timeout_s = _timeout_s()

    synthetic_id: str | None = None
    expected_id: str | None = None
    if isinstance(event, dict):
        ev = dict(event)
        if ev.get("id") is None:
            synthetic_id = f"phx-{os.getpid()}-{next(_REQ_COUNTER)}"
            ev["id"] = synthetic_id
        expected_id = str(ev["id"])
        compact = json.dumps(ev, separators=(",", ":"))
    else:
        compact = event.replace("\r", " ").replace("\n", " ")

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
                line = _read_line(_WORKER.stdout, timeout_s)
                if not line:
                    raise BrokenPipeError("phalanx serve closed stdout unexpectedly")
                resp = line.strip()
                parsed = json.loads(resp)
                if "error" in parsed:
                    raise ValueError(parsed["error"])
                if expected_id is not None and parsed.get("id") != expected_id:
                    raise RuntimeError(
                        f"phalanx serve response id mismatch (expected {expected_id!r}, got {parsed.get('id')!r})"
                    )
                if synthetic_id is not None:
                    parsed.pop("id", None)
                    return json.dumps(parsed, separators=(",", ":"))
                return resp
            except BrokenPipeError:
                _close_worker()
                if attempt == 1:
                    raise
            except BaseException:
                # Fail closed on ANY interruption, timeout, parse error, or mismatch
                # so unread stdout frames can never bleed into the next request.
                _close_worker()
                raise
        raise RuntimeError("phalanx serve failed after retry")


def check(event: str | dict) -> str:
    binary = _resolve_bin()
    manifest_args = _resolve_manifest_args()
    if os.environ.get("PHALANX_NO_SERVE") == "1":
        payload = event if isinstance(event, str) else json.dumps(event)
        return _check_oneshot(payload, binary, manifest_args)
    return _check_persistent(event, binary, manifest_args)
