"""Unit and HTTP integration tests for open-mcp-bucket."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from open_mcp_bucket.adapters import AdapterRegistry, EchoAdapter
from open_mcp_bucket.arbiter import DualArbiter
from open_mcp_bucket.gateway import BucketGatewayState, GatewayConfig, make_http_server
from open_mcp_bucket.pool import WorkerPool
from open_mcp_bucket.router import DeterministicRouter, RouteSpec
from open_mcp_bucket.rsi_gate import RsiConvergenceGate, WaveFinding
from open_mcp_bucket.security import (
    constant_time_eq,
    is_origin_allowed,
    is_safe_path_within,
    mint_lease_id,
    mint_secret,
    scan_text_opsec,
    scrub_external_text,
    sha256_text,
)


def test_security_primitives_and_opsec_zero_echo(tmp_path: Path) -> None:
    tok = mint_secret("omb")
    assert tok.startswith("omb_") and len(tok) > 20
    assert mint_lease_id().startswith("lse_")
    assert constant_time_eq(tok, tok)
    assert not constant_time_eq(tok, tok + "x")

    assert is_origin_allowed(None, ("http://127.0.0.1",))
    assert is_origin_allowed("http://127.0.0.1:8765/", ("http://127.0.0.1:8765",))
    assert not is_origin_allowed("https://evil.example", ("http://127.0.0.1:8765",))

    fake_tok = ("s" + "k-") + ("A" * 28)
    fake_otp = "Your verification code is 482910"
    scrubbed = scrub_external_text(f"token={fake_tok} {fake_otp}")
    assert fake_tok not in scrubbed
    assert "482910" not in scrubbed

    fake_priv = "10." + "20.30.40"
    findings = scan_text_opsec("sample.py", f"host = '{fake_priv}'\nkey = '{fake_tok}'\n")
    rule_ids = {f.rule_id for f in findings}
    assert "PRIVATE_RFC1918_IP" in rule_ids
    assert "VENDOR_TOKEN" in rule_ids
    # Zero-echo: raw literals must not appear in OpsecFinding fields
    for f in findings:
        assert fake_priv not in f.detail
        assert fake_tok not in f.detail

    root = tmp_path / "root"
    root.mkdir()
    inside = root / "ok.txt"
    outside = tmp_path / "escape.txt"
    assert is_safe_path_within(root, inside)
    assert not is_safe_path_within(root, outside)


def test_worker_pool_lifecycle_por_and_ledger_tamper(tmp_path: Path) -> None:
    db = tmp_path / "bucket.db"
    pool = WorkerPool(db)
    pool.register_worker("w1", vendor="echo")
    d = pool.dispatch_task("audit", {"goal": "check-sha"})
    tid = d["task_id"]

    claimed = pool.claim_next_task("w1", lease_s=10, topic="audit")
    assert claimed is not None and claimed["task_id"] == tid
    assert pool.heartbeat(tid, "w1", extend_s=30)
    assert not pool.heartbeat(tid, "wrong-worker", extend_s=30)

    # Proof-of-Read
    ref = "spec-body-alpha"
    ch = pool.issue_por_challenge("w1", ref, ttl_s=60)
    assert not pool.verify_por_response(ch.challenge_id, "w1", "0" * 64)["ok"]
    ch2 = pool.issue_por_challenge("w1", ref, ttl_s=60)
    assert pool.verify_por_response(ch2.challenge_id, "w1", sha256_text(f"{ch2.nonce}:{ref}"))["ok"]

    rcpt = pool.submit_pointer_reply(tid, "w1", "Verified clean-room output.")
    assert rcpt["ok"] is True
    assert Path(rcpt["reply_path"]).exists()

    ok, count, err = pool.verify_ledger_chain()
    assert ok is True and count >= 4 and err is None

    # Tamper ledger directly and confirm detection
    with sqlite3.connect(str(db)) as conn:
        conn.execute("UPDATE ledger SET summary = 'TAMPERED' WHERE seq = 1")
    ok2, seq2, err2 = pool.verify_ledger_chain()
    assert ok2 is False and seq2 == 1 and err2 == "entry_hash_mismatch"


def test_worker_pool_reclaim_expired_lease(tmp_path: Path) -> None:
    db = tmp_path / "reclaim.db"
    pool = WorkerPool(db)
    pool.register_worker("w1")
    d = pool.dispatch_task("t", {"x": 1}, max_attempts=2)
    claimed = pool.claim_next_task("w1", lease_s=10)
    assert claimed is not None
    with sqlite3.connect(str(db)) as conn:
        conn.execute("UPDATE tasks SET lease_expires_at = ? WHERE task_id = ?", (time.time() - 5, d["task_id"]))
    assert pool.reclaim_expired_leases() == 1
    reclaimed = pool.claim_next_task("w1", lease_s=10)
    assert reclaimed is not None and reclaimed["attempts"] == 2


def test_arbiter_router_adapters_and_rsi_gate() -> None:
    arb = DualArbiter()
    assert arb.review_input("", "ro").allow is False
    assert arb.review_input("Deploy bgp change", "rw").requires_human_go is True
    assert arb.review_input("Audit clean-room module", "ro").allow is True
    assert arb.review_output("ok").allow is False
    assert arb.review_output("Verified GREEN_GATE", ("GREEN_GATE",)).allow is True

    calls = {"n": 0}

    def _handler(params: dict[str, object]) -> dict[str, object]:
        calls["n"] += 1
        return {"echo": params["item"]}

    router = DeterministicRouter()
    router.register(RouteSpec("status.get", "Demo route", {"item": r"^[a-z0-9_-]{1,16}$"}, _handler, cache_ttl_s=30))
    assert router.invoke("status.get", {"item": "node-1"}) == {"echo": "node-1"}
    assert router.invoke("status.get", {"item": "node-1"}) == {"echo": "node-1"}
    assert calls["n"] == 1
    with pytest.raises(ValueError):
        router.invoke("status.get", {"item": "bad;drop"})

    reg = AdapterRegistry()
    reg.register(EchoAdapter())
    assert reg.get("echo").invoke("ping").text == "ECHO: ping"

    gate = RsiConvergenceGate(max_pairs=2)
    v1 = gate.evaluate_pair(True, [WaveFinding("P1", "auth", "Missing Origin check")])
    assert v1.decision == "CONTINUE_RSI_WAVE"
    v2 = gate.evaluate_pair(True, [WaveFinding("P0", "sec", "Critical leak")])
    assert v2.decision == "VALID_HALT"

    gate_go = RsiConvergenceGate(max_pairs=3)
    v_go = gate_go.evaluate_pair(True, [WaveFinding("P2", "docs", "Minor note")])
    assert v_go.decision == "GREEN_GATE" and v_go.red_team_verdict == "GO"


def _post_json(url: str, body: dict, headers: dict[str, str] | None = None) -> tuple[int, dict, dict]:
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST", headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, dict(resp.headers), json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), json.loads(exc.read().decode("utf-8"))


def test_http_gateway_origin_auth_and_tool_flow(tmp_path: Path) -> None:
    token = mint_secret("omb")
    pool = WorkerPool(tmp_path / "gw.db")
    cfg = GatewayConfig(host="127.0.0.1", port=0, auth_token=token)
    state = BucketGatewayState(pool=pool, config=cfg)
    srv = make_http_server(state)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        url = f"http://127.0.0.1:{port}/mcp"
        # Disallowed origin -> 403
        code, _, _ = _post_json(url, {"jsonrpc": "2.0", "id": 1, "method": "ping"}, {"Origin": "https://evil.example"})
        assert code == 403

        # Missing auth -> 401
        code, _, _ = _post_json(url, {"jsonrpc": "2.0", "id": 1, "method": "ping"})
        assert code == 401

        auth = {"Authorization": f"Bearer {token}"}
        # 2026-07-28 stateless discover + Mcp-Method header
        code, hdrs, body = _post_json(url, {"jsonrpc": "2.0", "id": 1, "method": "server/discover"}, auth)
        assert code == 200 and body["result"]["protocolVersion"] == "2026-07-28"
        assert hdrs.get("Mcp-Method") == "server/discover"

        # tools/list exposes ToolAnnotations
        code, _, body = _post_json(url, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, auth)
        assert code == 200
        tools = {x["name"]: x for x in body["result"]["tools"]}
        assert tools["bucket_status"]["annotations"]["readOnlyHint"] is True
        assert tools["bucket_task_dispatch"]["annotations"]["readOnlyHint"] is False

        # Lease-gated RW rejected without valid lease
        code, _, body = _post_json(
            url,
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "bucket_worker_register", "arguments": {"lease_id": "bad", "worker_id": "w1"}},
            },
            auth,
        )
        assert code == 200 and body["result"]["isError"] is True

        # Request actor-scoped lease -> verify cross-actor denied -> valid actor succeeds
        _, _, lease_resp = _post_json(
            url,
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "bucket_request_lease", "arguments": {"actor": "w1"}},
            },
            auth,
        )
        lease_id = json.loads(lease_resp["result"]["content"][0]["text"])["lease_id"]

        # Cross-actor reuse must fail
        _, _, hijack_resp = _post_json(
            url,
            {
                "jsonrpc": "2.0",
                "id": 41,
                "method": "tools/call",
                "params": {"name": "bucket_worker_register", "arguments": {"lease_id": lease_id, "worker_id": "other"}},
            },
            auth,
        )
        assert hijack_resp["result"]["isError"] is True

        # Non-dict JSON-RPC params must return -32602
        _, _, bad_params = _post_json(url, {"jsonrpc": "2.0", "id": 42, "method": "tools/call", "params": ["bad"]}, auth)
        assert bad_params["error"]["code"] == -32602

        _, _, reg_resp = _post_json(
            url,
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "bucket_worker_register", "arguments": {"lease_id": lease_id, "worker_id": "w1"}},
            },
            auth,
        )
        assert reg_resp["result"]["isError"] is False

        # Dual-Arbiter must block sensitive keywords hidden inside payload
        _, _, blocked_payload = _post_json(
            url,
            {
                "jsonrpc": "2.0",
                "id": 55,
                "method": "tools/call",
                "params": {
                    "name": "bucket_task_dispatch",
                    "arguments": {
                        "lease_id": lease_id,
                        "actor": "w1",
                        "topic": "audit",
                        "goal": "Benign check",
                        "payload": {"cmd": "apply firewall rule"},
                    },
                },
            },
            auth,
        )
        assert blocked_payload["result"]["isError"] is True

        _, _, disp_resp = _post_json(
            url,
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "bucket_task_dispatch",
                    "arguments": {"lease_id": lease_id, "actor": "w1", "topic": "audit", "goal": "Verify clean-room repo"},
                },
            },
            auth,
        )
        assert disp_resp["result"]["isError"] is False

        # ro_batch executes allowlisted RO tools (pantheon_route + syzygy_match + aegis_opsec_scan) and blocks RW/stateful tools
        _, _, batch_resp = _post_json(
            url,
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "ro_batch",
                    "arguments": {
                        "calls": [
                            {"name": "pantheon_route", "arguments": {"task": "sqlite wal ledger atomic write", "top_k": 2}},
                            {"name": "syzygy_match", "arguments": {"task": "ssrf metadata redirect https", "top_k": 1}},
                            {"name": "aegis_opsec_scan", "arguments": {"text": "all clean here", "label": "note.txt"}},
                            {"name": "bucket_worker_register", "arguments": {"lease_id": lease_id, "worker_id": "w1"}},
                            {"name": "bucket_rsi_evaluate", "arguments": {"audit_done": True, "findings": []}},
                        ]
                    },
                },
            },
            auth,
        )
        batch_data = json.loads(batch_resp["result"]["content"][0]["text"])
        assert batch_data["count"] == 5
        assert batch_data["results"][0]["ok"] is True
        assert batch_data["results"][0]["result"]["system"] == "PANTHEON"
        assert batch_data["results"][1]["ok"] is True
        assert batch_data["results"][1]["result"]["top_relic_id"] == "RELIC_SSRF_DEFENSE_IN_DEPTH_V1"
        assert batch_data["results"][2]["ok"] is True
        assert batch_data["results"][2]["result"]["verdict"] == "PASS"
        assert batch_data["results"][3]["ok"] is False
        assert batch_data["results"][4]["ok"] is False
    finally:
        srv.shutdown()
        srv.server_close()
