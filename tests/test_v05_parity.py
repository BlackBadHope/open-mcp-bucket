"""Integration tests for v0.5.0 production-parity wiring (killswitch + long-poll + engines status)."""
from __future__ import annotations

import threading
import time
from pathlib import Path

from open_mcp_bucket.gateway import BucketGatewayState, GatewayConfig
from open_mcp_bucket.pool import WorkerPool


def test_engines_status_in_ro_batch(tmp_path: Path) -> None:
    ks = tmp_path / "killswitch"
    pool = WorkerPool(tmp_path / "bucket.db", tmp_path / "replies")
    gw = BucketGatewayState(pool=pool, config=GatewayConfig(killswitch_paths=(str(ks),)))
    ok, res = gw.call_tool("ro_batch", {"calls": [{"name": "bucket_engines_status"}]})
    assert ok is True and res["ok"] is True
    sub = res["results"][0]["result"]
    assert sub["version"] == "0.5.0"
    assert sub["killswitch_active"] is False
    assert "v5_security_ratchet" in sub["engines"]
    assert "model_sensor_por" in sub["engines"]
    assert "oauth" in sub["engines"]
    assert len(sub["engines"]) == 8


def test_killswitch_blocks_rw_fail_closed(tmp_path: Path) -> None:
    ks = tmp_path / "agent-killswitch"
    pool = WorkerPool(tmp_path / "bucket.db", tmp_path / "replies")
    gw = BucketGatewayState(pool=pool, config=GatewayConfig(killswitch_paths=(str(ks),)))
    lease = gw.request_lease("worker_1")["lease_id"]

    # Normal RW works when killswitch inactive
    ok, _ = gw.call_tool("bucket_worker_register", {"worker_id": "worker_1", "lease_id": lease})
    assert ok is True

    # Engage killswitch -> RW blocked fail-closed
    ks.write_text("stop\n", encoding="utf-8")
    ok, err = gw.call_tool("bucket_worker_register", {"worker_id": "worker_1", "lease_id": lease})
    assert ok is False and err["error"] == "killswitch_active"
    ok2, err2 = gw.call_tool(
        "bucket_task_dispatch",
        {"actor": "worker_1", "lease_id": lease, "topic": "t", "goal": "test task"},
    )
    assert ok2 is False and err2["error"] == "killswitch_active"

    # Remove killswitch -> RW resumes
    ks.unlink()
    ok3, _ = gw.call_tool("bucket_worker_register", {"worker_id": "worker_1", "lease_id": lease})
    assert ok3 is True


def test_long_poll_wait_wakes_on_dispatch_and_times_out(tmp_path: Path) -> None:
    pool = WorkerPool(tmp_path / "bucket.db", tmp_path / "replies")
    pool.register_worker("w1", vendor="generic")

    # Timeout case (no task)
    t0 = time.monotonic()
    idle = pool.wait_for_task("w1", timeout_s=0.15)
    assert idle["ok"] is True and idle["woke"] is False and idle["task"] is None
    assert (time.monotonic() - t0) < 1.5

    # Wake-up case: dispatch after 0.15s in background thread
    def _delayed_dispatch() -> None:
        time.sleep(0.15)
        pool.dispatch_task("audit", {"goal": "check parity"}, actor="orchestrator")

    th = threading.Thread(target=_delayed_dispatch, daemon=True)
    th.start()
    t1 = time.monotonic()
    woke = pool.wait_for_task("w1", timeout_s=5.0, topic="audit")
    elapsed = time.monotonic() - t1
    th.join(timeout=2.0)

    assert woke["ok"] is True and woke["woke"] is True
    assert woke["task"]["topic"] == "audit"
    assert elapsed < 2.0
