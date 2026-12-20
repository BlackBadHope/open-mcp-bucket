"""Command-line interface for Open MCP Bucket.

Commands:
- `serve`: Start the Streamable HTTP MCP gateway (binds 127.0.0.1 by default).
- `init-env`: Generate a starter `.env` file with a CSPRNG bearer token.
- `doctor`: Inspect runtime Python version, pool health, and ledger integrity.
- `opsec-scan`: Run zero-echo OPSEC scan over a directory (exit 0 PASS / 1 BLOCKED).
- `demo`: Run an end-to-end local simulation of dispatch -> claim -> Pointer-Reply -> PoR -> RSI Gate.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

from .adapters import AdapterRegistry, EchoAdapter, OpenAICompatibleAdapter
from .arbiter import DualArbiter
from .gateway import BucketGatewayState, GatewayConfig, make_http_server
from .pool import WorkerPool
from .rsi_gate import RsiConvergenceGate, WaveFinding
from .security import mint_secret, scan_directory_opsec, sha256_text


def _cmd_serve(args: argparse.Namespace) -> int:
    db_path = Path(args.db).expanduser()
    pool = WorkerPool(db_path)
    adapters = AdapterRegistry()
    adapters.register(EchoAdapter())
    if os.environ.get("OPENAI_API_KEY") or os.environ.get("OMB_OPENAI_BASE_URL"):
        adapters.register(OpenAICompatibleAdapter())
    origins = tuple(o.strip() for o in str(args.allowed_origins).split(",") if o.strip())
    cfg = GatewayConfig(
        host=args.host,
        port=int(args.port),
        auth_token=os.environ.get("OMB_AUTH_TOKEN", ""),
        allowed_origins=origins,
    )
    state = BucketGatewayState(pool=pool, config=cfg, adapters=adapters)
    server = make_http_server(state)
    print(json.dumps({"ok": True, "listening": f"http://{cfg.host}:{cfg.port}/mcp", "auth_enabled": bool(cfg.auth_token)}))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def _cmd_init_env(args: argparse.Namespace) -> int:
    target = Path(args.out)
    if target.exists() and not args.force:
        print(json.dumps({"ok": False, "error": f"{target} already exists (pass --force to overwrite)"}))
        return 1
    token = mint_secret("omb")
    content = (
        f"OMB_AUTH_TOKEN={token}\n"
        "OMB_HOST=127.0.0.1\n"
        "OMB_PORT=8765\n"
        "OMB_DB_PATH=./data/open_mcp_bucket.db\n"
        "# Optional official BYO-key backend:\n"
        "# OPENAI_API_KEY=\n"
        "# OMB_OPENAI_BASE_URL=https://api.openai.com/v1\n"
    )
    target.write_text(content, encoding="utf-8")
    print(json.dumps({"ok": True, "wrote": str(target), "token_prefix": token[:8]}))
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    db_path = Path(args.db)
    report: dict[str, object] = {
        "python": sys.version.split()[0],
        "python_ok": sys.version_info >= (3, 10),
        "db_path": str(db_path),
        "db_exists": db_path.exists(),
    }
    if db_path.exists():
        pool = WorkerPool(db_path)
        ok, count_or_seq, err = pool.verify_ledger_chain()
        report["ledger_ok"] = ok
        report["ledger_entries"] = count_or_seq
        report["ledger_error"] = err
        report["pool"] = pool.status()
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report["python_ok"] and report.get("ledger_ok", True) else 1


def _cmd_opsec_scan(args: argparse.Namespace) -> int:
    target = Path(args.path)
    findings = scan_directory_opsec(target)
    payload = {
        "ok": len(findings) == 0,
        "verdict": "PASS" if not findings else "LEAK_BLOCKED",
        "count": len(findings),
        "findings": [
            {
                "rule_id": f.rule_id,
                "file": f.file,
                "line": f.line,
                "match_sha256_8": f.match_sha256_8,
                "match_len": f.match_len,
                "detail": f.detail,
            }
            for f in findings
        ],
    }
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0 if not findings else 1


def _cmd_demo(_args: argparse.Namespace) -> int:
    with tempfile.TemporaryDirectory(prefix="omb_demo_") as tmp:
        pool = WorkerPool(Path(tmp) / "bucket.db")
        arbiter = DualArbiter()
        echo = EchoAdapter()
        gate = RsiConvergenceGate(max_pairs=3)

        pool.register_worker("worker-alpha", vendor="echo")
        review = arbiter.review_input("Audit clean-room MCP schema", requested_surface="ro")
        if not review.allow:
            return 1
        dispatched = pool.dispatch_task("audit", {"goal": "Verify Pointer-Reply SHA-256"})
        claimed = pool.claim_next_task("worker-alpha", lease_s=60, topic="audit")
        assert claimed is not None

        ref = "clean-room-spec-v1"
        ch = pool.issue_por_challenge("worker-alpha", ref, ttl_s=60)
        por = pool.verify_por_response(ch.challenge_id, "worker-alpha", sha256_text(f"{ch.nonce}:{ref}"))

        out = echo.invoke(claimed["payload"]["goal"])
        reply_rcpt = pool.submit_pointer_reply(claimed["task_id"], "worker-alpha", out.text)
        ledger_ok, entries, ledger_err = pool.verify_ledger_chain()
        v1 = gate.evaluate_pair(audit_done=True, findings=[WaveFinding("P2", "docs", "Minor wording note")])

        print(json.dumps({
            "ok": bool(por["ok"] and ledger_ok and v1.decision == "GREEN_GATE"),
            "dispatched_task_id": dispatched["task_id"],
            "por_verified": por["ok"],
            "reply_sha256": reply_rcpt["reply_sha256"],
            "ledger_ok": ledger_ok,
            "ledger_entries": entries,
            "ledger_error": ledger_err,
            "rsi_verdict": v1.decision,
        }, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="open-mcp-bucket", description="Self-hosted modular MCP gateway & durable worker bucket.")
    sub = p.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("serve", help="Start the Streamable HTTP MCP gateway.")
    sp.add_argument("--host", default=os.environ.get("OMB_HOST", "127.0.0.1"))
    sp.add_argument("--port", type=int, default=int(os.environ.get("OMB_PORT", "8765")))
    sp.add_argument("--db", default=os.environ.get("OMB_DB_PATH", "./data/open_mcp_bucket.db"))
    sp.add_argument(
        "--allowed-origins",
        default="http://127.0.0.1,http://localhost,http://127.0.0.1:8765,http://localhost:8765",
    )
    sp.set_defaults(func=_cmd_serve)

    ie = sub.add_parser("init-env", help="Create a starter .env with a fresh CSPRNG bearer token.")
    ie.add_argument("--out", default=".env")
    ie.add_argument("--force", action="store_true")
    ie.set_defaults(func=_cmd_init_env)

    dr = sub.add_parser("doctor", help="Check Python runtime, database, and hash-chain ledger.")
    dr.add_argument("--db", default=os.environ.get("OMB_DB_PATH", "./data/open_mcp_bucket.db"))
    dr.set_defaults(func=_cmd_doctor)

    op = sub.add_parser("opsec-scan", help="Run zero-echo OPSEC scan on a directory.")
    op.add_argument("path", nargs="?", default=".")
    op.set_defaults(func=_cmd_opsec_scan)

    dm = sub.add_parser("demo", help="Run end-to-end local simulation.")
    dm.set_defaults(func=_cmd_demo)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
