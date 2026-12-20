"""Fail-silent, thread-safe Uroboros bridge for open-mcp-bucket hot paths.

Hardened per Red-Team Wave 1:
- Bounded candidate queue (maxsize=64) drained by a single lazy daemon worker thread (zero thread explosion).
- Windows NTFS symlink + junction detection (_is_link_or_junction) on both file and parent dir.
- 30s retry cooldown on transient load errors; zero lock held during exec_module.
- Zero disk writes on RO advise_route hints (shadow=False, emit_telemetry=False).
- Per-tool thread-safe telemetry counters (hits, misses, hints, quarantined, candidates_queued, candidates_dropped, errors).
"""
from __future__ import annotations

import importlib.util
import os
import queue
import threading
import time
from pathlib import Path
from typing import Any, Callable

_LOCK = threading.RLock()
_LOAD_LOCK = threading.Lock()
_EMBED_MOD: Any | None = None
_EMBED_PATH: Path | None = None
_EMBED_LAST_FAIL_MONO: float = 0.0
_RETRY_COOLDOWN_S: float = 30.0

_CAPTURE_QUEUE: queue.Queue[tuple[str, Callable[[], Any]]] = queue.Queue(maxsize=64)
_WORKER_STARTED = False

_STATS: dict[str, Any] = {
    "hits": 0,
    "misses": 0,
    "hints_attached": 0,
    "quarantined_hits": 0,
    "candidates_queued": 0,
    "candidates_dropped": 0,
    "errors": 0,
    "by_tool": {},
}


def _is_link_or_junction(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        isj = getattr(os.path, "isjunction", None)
        if callable(isj) and isj(str(path)):
            return True
        st = os.lstat(str(path))
        if getattr(st, "st_file_attributes", 0) & 0x0400:  # FILE_ATTRIBUTE_REPARSE_POINT
            return True
    except OSError:
        return True
    return False


def _bump(key: str, source_tool: str = "") -> None:
    with _LOCK:
        _STATS[key] = int(_STATS.get(key) or 0) + 1
        if source_tool:
            bt = _STATS.setdefault("by_tool", {})
            entry = bt.setdefault(
                source_tool,
                {"hits": 0, "misses": 0, "candidates_queued": 0, "candidates_dropped": 0, "errors": 0},
            )
            if key in entry:
                entry[key] = int(entry[key]) + 1


def _ensure_capture_worker() -> None:
    global _WORKER_STARTED
    with _LOCK:
        if _WORKER_STARTED:
            return

        def _drain() -> None:
            while True:
                tool_name, fn = _CAPTURE_QUEUE.get()
                try:
                    fn()
                except Exception:
                    _bump("errors", tool_name)
                finally:
                    _CAPTURE_QUEUE.task_done()

        t = threading.Thread(target=_drain, name="uro-cand-worker", daemon=True)
        t.start()
        _WORKER_STARTED = True


def _enqueue_capture(tool_name: str, fn: Callable[[], Any]) -> bool:
    _ensure_capture_worker()
    try:
        _CAPTURE_QUEUE.put_nowait((tool_name, fn))
        _bump("candidates_queued", tool_name)
        return True
    except queue.Full:
        _bump("candidates_dropped", tool_name)
        return False


def _load_embed(workspace_root: Path | str) -> Any | None:
    global _EMBED_MOD, _EMBED_PATH, _EMBED_LAST_FAIL_MONO
    embed_path = Path(workspace_root) / "operator-tools" / "uroboros-macros" / "uroboros_embed.py"
    now = time.monotonic()
    with _LOCK:
        if _EMBED_MOD is not None and _EMBED_PATH == embed_path:
            return _EMBED_MOD
        if (
            _EMBED_MOD is None
            and _EMBED_PATH == embed_path
            and _EMBED_LAST_FAIL_MONO > 0.0
            and (now - _EMBED_LAST_FAIL_MONO) < _RETRY_COOLDOWN_S
        ):
            return None

    # Serialize cold-start loads via _LOAD_LOCK while keeping _LOCK free for hot-path counters/pointers.
    with _LOAD_LOCK:
        now = time.monotonic()
        with _LOCK:
            if _EMBED_MOD is not None and _EMBED_PATH == embed_path:
                return _EMBED_MOD
            if (
                _EMBED_MOD is None
                and _EMBED_PATH == embed_path
                and _EMBED_LAST_FAIL_MONO > 0.0
                and (now - _EMBED_LAST_FAIL_MONO) < _RETRY_COOLDOWN_S
            ):
                return None

        loaded: Any | None = None
        try:
            if (
                _is_link_or_junction(embed_path.parent)
                or _is_link_or_junction(embed_path)
                or not embed_path.is_file()
            ):
                loaded = None
            else:
                spec = importlib.util.spec_from_file_location("open_mcp_uroboros_embed_shared", str(embed_path))
                if spec is not None and spec.loader is not None:
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)
                    loaded = mod
        except Exception:
            loaded = None

        with _LOCK:
            _EMBED_PATH = embed_path
            if loaded is not None:
                _EMBED_MOD = loaded
                _EMBED_LAST_FAIL_MONO = 0.0
                return loaded
            _EMBED_MOD = None
            _EMBED_LAST_FAIL_MONO = time.monotonic()
            return None


def get_hint_if_match(
    workspace_root: Path | str,
    query: str,
    *,
    source_tool: str,
    budget_ms: int = 25,
) -> dict[str, Any] | None:
    """Return compact uroboros_hint dict if a route matches or is quarantined, else None."""
    try:
        q = str(query or "").strip()
        if not q:
            return None
        embed = _load_embed(workspace_root)
        if embed is None or not hasattr(embed, "advise_route"):
            return None
        res = embed.advise_route(q[:512], budget_ms=budget_ms, emit_miss=False)
        if not isinstance(res, dict):
            _bump("misses", source_tool)
            return None
        matched = bool(res.get("matched"))
        quarantined = bool(res.get("quarantined"))
        if not (matched or quarantined):
            _bump("misses", source_tool)
            return None
        route_id = str(res.get("route") or res.get("route_id") or "").strip()[:96]
        if not route_id and not quarantined:
            _bump("misses", source_tool)
            return None
        _bump("hits", source_tool)
        _bump("hints_attached")
        if quarantined:
            _bump("quarantined_hits")
        return {
            "route_id": route_id,
            "quarantined": quarantined,
            "latency_ms": float(res.get("latency_ms") or 0.0),
        }
    except Exception:
        _bump("errors", source_tool)
        return None


def spawn_ssh_candidate(
    workspace_root: Path | str,
    tool: str,
    host: str,
    commands: list[str] | tuple[str, ...],
    *,
    ok: bool = True,
    route: str = "",
    rc: int | None = None,
) -> bool:
    """Non-blocking bounded-queue redacted SSH candidate capture (fail-silent)."""
    try:
        embed = _load_embed(workspace_root)
        if embed is None or not hasattr(embed, "record_ssh_candidate"):
            return False
        cmds_copy = [str(c) for c in (commands or ()) if str(c).strip()]
        if not cmds_copy:
            return False
        return _enqueue_capture(
            tool,
            lambda: embed.record_ssh_candidate(
                tool,
                host,
                cmds_copy,
                ok=ok,
                route=route,
                rc=rc,
            ),
        )
    except Exception:
        _bump("errors", tool)
        return False


def spawn_generic_candidate(
    workspace_root: Path | str,
    tool: str,
    signature: str,
    *,
    host: str = "local",
    ok: bool = True,
) -> bool:
    """Non-blocking bounded-queue redacted generic candidate capture (fail-silent)."""
    try:
        sig = str(signature or "").strip()
        if not sig:
            return False
        embed = _load_embed(workspace_root)
        if embed is None or not hasattr(embed, "record_candidate"):
            return False
        return _enqueue_capture(
            tool,
            lambda: embed.record_candidate(tool, sig, host=host, ok=ok),
        )
    except Exception:
        _bump("errors", tool)
        return False


def get_bridge_telemetry() -> dict[str, Any]:
    """Thread-safe snapshot of MCP-side Uroboros bridge counters."""
    with _LOCK:
        hits = int(_STATS.get("hits") or 0)
        misses = int(_STATS.get("misses") or 0)
        total = hits + misses
        return {
            "hits": hits,
            "misses": misses,
            "hit_rate_pct": round((hits / total) * 100.0, 2) if total > 0 else 0.0,
            "hints_attached": int(_STATS.get("hints_attached") or 0),
            "quarantined_hits": int(_STATS.get("quarantined_hits") or 0),
            "candidates_queued": int(_STATS.get("candidates_queued") or 0),
            "candidates_dropped": int(_STATS.get("candidates_dropped") or 0),
            "errors": int(_STATS.get("errors") or 0),
            "by_tool": {k: dict(v) for k, v in (_STATS.get("by_tool") or {}).items()},
        }
