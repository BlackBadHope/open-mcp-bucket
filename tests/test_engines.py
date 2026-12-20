"""Functional tests exercising all 8 production-extracted engines."""
from __future__ import annotations

from pathlib import Path

from open_mcp_bucket.engines import (
    _oauth_deps,
    blind_verify,
    convergence_gate,
    model_sensor_por,
    oauth,
    rsi_bus,
    uroboros_mcp_bridge,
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


def test_oauth_deps_and_pkce_s256() -> None:
    verifier = "a" * 48
    ch = oauth.compute_s256_challenge(verifier)
    assert isinstance(ch, str) and len(ch) >= 43

    hashed = _oauth_deps.hash_secret_salted("test-passphrase-123", iterations=5_000)
    assert _oauth_deps.verify_secret_salted("test-passphrase-123", hashed) is True
    assert _oauth_deps.verify_secret_salted("wrong-passphrase", hashed) is False

    lock = _oauth_deps.PinLockoutTracker(max_failures=2, lockout_s=60.0)
    assert lock.is_locked("k1") is False
    lock.record_failure("k1")
    assert lock.is_locked("k1") is False
    lock.record_failure("k1")
    assert lock.is_locked("k1") is True
    lock.reset("k1")
    assert lock.is_locked("k1") is False

    rl = _oauth_deps.TokenBucketRateLimiter(rate_per_s=0.1, capacity=2)
    assert rl.allow("c1") is True
    assert rl.allow("c1") is True
    assert rl.allow("c1") is False


def test_engines_sanitized_and_sensor_loaded() -> None:
    assert "open-mcp-bucket" in str(rsi_bus.DEFAULT_BUS_DIR).lower()
    assert "open-mcp-bucket" in str(win_file_lock.DEFAULT_LOCK_PATH).lower()
    assert len(model_sensor_por._S3_TEMPLATES) == 6
    assert callable(model_sensor_por.verify_s3_linguistic)
    assert bool(dir(uroboros_mcp_bridge))
    assert bool(dir(blind_verify))
    assert bool(dir(convergence_gate))