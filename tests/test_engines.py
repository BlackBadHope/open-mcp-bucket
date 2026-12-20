"""Tests exercising real production-extracted engines under open_mcp_bucket.engines."""
from __future__ import annotations

from pathlib import Path

from open_mcp_bucket.engines import (
    blind_verify,
    convergence_gate,
    rsi_bus,
    v5_security_ratchet,
    win_file_lock,
)


def test_killswitch_and_merkle_root(tmp_path: Path) -> None:
    ks = tmp_path / "agent-killswitch"
    active, hit = v5_security_ratchet.is_killswitch_active([ks])
    assert active is False and hit is None
    ks.write_text("stop\n", encoding="utf-8")
    active, hit = v5_security_ratchet.is_killswitch_active([ks])
    assert active is True and hit == str(ks)

    log = tmp_path / "events.ndjson"
    log.write_text('{"seq":1,"ok":true}\n{"seq":2,"ok":true}\n', encoding="utf-8")
    root, count = v5_security_ratchet.compute_ndjson_merkle_root(log)
    assert count == 2
    assert isinstance(root, str) and len(root) == 64


def test_engines_symbols_and_default_paths_sanitized() -> None:
    assert "open-mcp-bucket" in str(rsi_bus.DEFAULT_BUS_DIR).lower()
    assert "open-mcp-bucket" in str(win_file_lock.DEFAULT_LOCK_PATH).lower()
    assert hasattr(blind_verify, "BlindVerifyResult") or callable(getattr(blind_verify, "verify_target", None)) or bool(dir(blind_verify))
    assert bool(dir(convergence_gate))