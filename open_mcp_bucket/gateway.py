"""Modular Streamable HTTP MCP gateway (stdlib-only, zero mandatory dependencies).

Compatibility targets:
- MCP 2025-11-25 handshake (`initialize` / `notifications/initialized`)
- MCP 2026-07-28 stateless extensions (`server/discover`, `Mcp-Method` / `Mcp-Name` headers)

Security defaults:
- Binds to `127.0.0.1` by default
- Validates HTTP `Origin` header (`403 Forbidden` on disallowed origin)
- Enforces constant-time auth token check when configured
- Splits read-only vs lease-gated write tools with server-side `ToolAnnotations`
- Scrubs sensitive tokens/OTPs/reset URLs from returned text
"""
from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .adapters import AdapterRegistry, EchoAdapter
from . import engines as _engines_pkg
from .aegis import AegisHarness
from .engines.v5_security_ratchet import DEFAULT_KILLSWITCH_PATHS, is_killswitch_active
from .arbiter import DualArbiter
from .pantheon import PantheonRouter
from .pool import WorkerPool
from .router import DeterministicRouter
from .rsi_gate import RsiConvergenceGate, WaveFinding
from .syzygy import SyzygyMatcher
from .security import (
    constant_time_eq,
    is_origin_allowed,
    mint_lease_id,
    scrub_external_text,
)

MCP_PROTOCOL_LATEST = "2026-07-28"
MCP_PROTOCOL_COMPAT = ("2026-07-28", "2025-11-25", "2025-03-26")
_MAX_LEASES = 1024


def _scrub_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return scrub_external_text(obj)
    if isinstance(obj, list):
        return [_scrub_obj(x) for x in obj]
    if isinstance(obj, dict):
        return {str(k): _scrub_obj(v) for k, v in obj.items()}
    return obj


@dataclass
class GatewayConfig:
    host: str = "127.0.0.1"
    port: int = 8765
    auth_token: str = ""
    allow_unauthenticated_loopback: bool = False
    allowed_origins: tuple[str, ...] = (
        "http://127.0.0.1",
        "http://localhost",
        "http://127.0.0.1:8765",
        "http://localhost:8765",
    )
    rw_lease_ttl_s: int = 300
    max_body_bytes: int = 1024 * 1024
    server_name: str = "open-mcp-bucket"
    server_version: str = "0.5.0"
    killswitch_paths: tuple[str, ...] = tuple(str(p) for p in DEFAULT_KILLSWITCH_PATHS)


@dataclass
class ActiveLease:
    lease_id: str
    actor: str
    expires_at: float
    scopes: tuple[str, ...] = field(default_factory=lambda: ("rw",))


class BucketGatewayState:
    """Thread-safe container uniting Pool, Router, Arbiter, Adapters, and RSI Gate."""

    def __init__(
        self,
        pool: WorkerPool,
        config: GatewayConfig | None = None,
        router: DeterministicRouter | None = None,
        arbiter: DualArbiter | None = None,
        adapters: AdapterRegistry | None = None,
        rsi_gate: RsiConvergenceGate | None = None,
        pantheon: PantheonRouter | None = None,
        syzygy: SyzygyMatcher | None = None,
        aegis: AegisHarness | None = None,
    ) -> None:
        self.pool = pool
        self.config = config or GatewayConfig()
        self.router = router or DeterministicRouter()
        self.arbiter = arbiter or DualArbiter()
        self.adapters = adapters or AdapterRegistry()
        if not self.adapters.list_names():
            self.adapters.register(EchoAdapter())
        self.rsi_gate = rsi_gate or RsiConvergenceGate()
        self.pantheon = pantheon or PantheonRouter()
        self.syzygy = syzygy or SyzygyMatcher()
        self.aegis = aegis or AegisHarness(arbiter=self.arbiter, rsi_gate=self.rsi_gate)
        self._lease_lock = threading.Lock()
        self._leases: dict[str, ActiveLease] = {}

    def _prune_leases_locked(self, now: float) -> None:
        expired = [k for k, v in self._leases.items() if v.expires_at < now]
        for k in expired:
            self._leases.pop(k, None)
        if len(self._leases) >= _MAX_LEASES:
            oldest = sorted(self._leases.items(), key=lambda kv: kv[1].expires_at)
            for k, _ in oldest[: len(self._leases) - _MAX_LEASES + 1]:
                self._leases.pop(k, None)

    def _killswitch_status(self) -> tuple[bool, str | None]:
        return is_killswitch_active(self.config.killswitch_paths)

    def request_lease(self, actor: str, ttl_s: int | None = None) -> dict[str, Any]:
        clean_actor = str(actor or "").strip()
        if not clean_actor:
            raise ValueError("actor must be non-empty")
        ttl = max(30, min(int(ttl_s or self.config.rw_lease_ttl_s), 3600))
        lease_id = mint_lease_id()
        now = time.time()
        exp = now + ttl
        with self._lease_lock:
            self._prune_leases_locked(now)
            self._leases[lease_id] = ActiveLease(lease_id=lease_id, actor=clean_actor, expires_at=exp)
        return {"ok": True, "lease_id": lease_id, "actor": clean_actor, "expires_at": exp, "ttl_s": ttl}

    def validate_lease(self, lease_id: str | None, expected_actor: str | None = None) -> bool:
        if not lease_id:
            return False
        now = time.time()
        with self._lease_lock:
            self._prune_leases_locked(now)
            lease = self._leases.get(str(lease_id).strip())
            if lease is None or lease.expires_at < now:
                return False
            if expected_actor and lease.actor != expected_actor:
                return False
            return True

    def tool_definitions(self) -> list[dict[str, Any]]:
        ro = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
        rw = {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False}
        return [
            {
                "name": "bucket_status",
                "description": "Return durable worker-pool status, task counts, and ledger epoch.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
                "annotations": ro,
            },
            {
                "name": "bucket_verify_ledger",
                "description": "Verify integrity of the SHA-256 hash-chained audit ledger.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
                "annotations": ro,
            },
            {
                "name": "bucket_routes_list",
                "description": "List registered deterministic read-only routes.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
                "annotations": ro,
            },
            {
                "name": "bucket_route_invoke",
                "description": "Invoke a pre-registered deterministic read-only route with strict validation.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "route_id": {"type": "string"},
                        "params": {"type": "object"},
                    },
                    "required": ["route_id"],
                    "additionalProperties": False,
                },
                "annotations": ro,
            },
            {
                "name": "bucket_adapters_list",
                "description": "List registered ToS-compliant LLM vendor adapters.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
                "annotations": ro,
            },
            {
                "name": "bucket_arbiter_review",
                "description": "Run Dual-Arbiter input blast-radius review before dispatching work.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "goal": {"type": "string"},
                        "requested_surface": {"type": "string", "enum": ["ro", "rw"]},
                    },
                    "required": ["goal"],
                    "additionalProperties": False,
                },
                "annotations": ro,
            },
            {
                "name": "bucket_request_lease",
                "description": "Mint a time-bounded CSPRNG write lease required for state-mutating calls.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "actor": {"type": "string"},
                        "ttl_s": {"type": "integer"},
                    },
                    "required": ["actor"],
                    "additionalProperties": False,
                },
                "annotations": rw,
            },
            {
                "name": "bucket_worker_register",
                "description": "Register or refresh a worker in the durable pool (lease required).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "lease_id": {"type": "string"},
                        "worker_id": {"type": "string"},
                        "vendor": {"type": "string"},
                    },
                    "required": ["lease_id", "worker_id"],
                    "additionalProperties": False,
                },
                "annotations": rw,
            },
            {
                "name": "bucket_task_dispatch",
                "description": "Enqueue a task into the durable worker pool (lease + arbiter checked).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "lease_id": {"type": "string"},
                        "topic": {"type": "string"},
                        "goal": {"type": "string"},
                        "payload": {"type": "object"},
                        "actor": {"type": "string"},
                    },
                    "required": ["lease_id", "topic", "goal"],
                    "additionalProperties": False,
                },
                "annotations": rw,
            },
            {
                "name": "bucket_task_claim",
                "description": "Atomically claim the next pending task with a time-bounded lease.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "lease_id": {"type": "string"},
                        "worker_id": {"type": "string"},
                        "lease_s": {"type": "integer"},
                        "topic": {"type": "string"},
                    },
                    "required": ["lease_id", "worker_id"],
                    "additionalProperties": False,
                },
                "annotations": rw,
            },
            {
                "name": "bucket_task_submit_reply",
                "description": "Submit a SHA-256 verified Pointer-Reply for a claimed task.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "lease_id": {"type": "string"},
                        "task_id": {"type": "string"},
                        "worker_id": {"type": "string"},
                        "content": {"type": "string"},
                    },
                    "required": ["lease_id", "task_id", "worker_id", "content"],
                    "additionalProperties": False,
                },
                "annotations": rw,
            },
            {
                "name": "bucket_rsi_evaluate",
                "description": "Evaluate a Dual-Wave RSI pair (Audit + Blind Red Team findings).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "audit_done": {"type": "boolean"},
                        "findings": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "severity": {"type": "string"},
                                    "area": {"type": "string"},
                                    "detail": {"type": "string"},
                                },
                                "required": ["severity", "area", "detail"],
                            },
                        },
                    },
                    "required": ["audit_done"],
                    "additionalProperties": False,
                },
                "annotations": ro,
            },
            {
                "name": "pantheon_route",
                "description": "Select top-k engineering skill cards using MMR cosine routing with attached SYZYGY relic matches.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "task": {"type": "string"},
                        "top_k": {"type": "integer"},
                    },
                    "required": ["task"],
                    "additionalProperties": False,
                },
                "annotations": ro,
            },
            {
                "name": "syzygy_match",
                "description": "Match a task against verified engineering relics ranked by Bayesian LCB95.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "task": {"type": "string"},
                        "top_k": {"type": "integer"},
                    },
                    "required": ["task"],
                    "additionalProperties": False,
                },
                "annotations": ro,
            },
            {
                "name": "aegis_opsec_scan",
                "description": "Run zero-echo OPSEC scan on a text payload without echoing matched literals.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "text": {"type": "string"},
                        "label": {"type": "string"},
                    },
                    "required": ["text"],
                    "additionalProperties": False,
                },
                "annotations": ro,
            },
            {
                "name": "ro_batch",
                "description": "Execute 1 to 8 allowlisted read-only tool calls in a single MCP round-trip.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "calls": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "name": {"type": "string"},
                                    "arguments": {"type": "object"},
                                },
                                "required": ["name"],
                            },
                        },
                    },
                    "required": ["calls"],
                    "additionalProperties": False,
                },
                "annotations": ro,
            },
        ]

    def call_tool(self, name: str, arguments: dict[str, Any] | None) -> tuple[bool, dict[str, Any]]:
        if arguments is None:
            args: dict[str, Any] = {}
        elif isinstance(arguments, dict):
            args = dict(arguments)
        else:
            return False, {"ok": False, "error": "arguments_must_be_object"}
        try:
            if name == "bucket_status":
                return True, self.pool.status()
            if name == "bucket_engines_status":
                ks_active, ks_path = self._killswitch_status()
                return True, {"ok": True, "version": self.config.server_version, "engines": list(_engines_pkg.__all__), "killswitch_active": ks_active, "killswitch_path": ks_path}
            if name == "bucket_verify_ledger":
                ok, count_or_seq, err = self.pool.verify_ledger_chain()
                return True, {"ok": ok, "entries_or_seq": count_or_seq, "error": err}
            if name == "bucket_routes_list":
                return True, {"routes": self.router.list_routes()}
            if name == "bucket_route_invoke":
                out = self.router.invoke(str(args["route_id"]), args.get("params"))
                return True, {"ok": True, "result": out}
            if name == "bucket_adapters_list":
                return True, {"adapters": self.adapters.list_names()}
            if name == "bucket_arbiter_review":
                dec = self.arbiter.review_input(
                    str(args["goal"]),
                    str(args.get("requested_surface", "ro")),
                )
                return True, {
                    "allow": dec.allow,
                    "requires_human_go": dec.requires_human_go,
                    "reason": dec.reason,
                    "route": dec.route,
                }
            if name == "bucket_request_lease":
                return True, self.request_lease(str(args["actor"]), args.get("ttl_s"))
            if name == "bucket_rsi_evaluate":
                raw_findings = args.get("findings") or []
                return True, self.aegis.evaluate_rsi_pair(bool(args.get("audit_done", False)), raw_findings)
            if name == "pantheon_route":
                task = str(args["task"])
                raw_k = args.get("top_k", 2)
                if isinstance(raw_k, bool):
                    raise ValueError("top_k_must_be_int")
                top_k = max(1, min(16, int(raw_k)))
                res = self.pantheon.route(task, top_k=top_k)
                res["syzygy"] = self.syzygy.match(task, top_k=1)
                return True, res
            if name == "syzygy_match":
                raw_k = args.get("top_k", 2)
                if isinstance(raw_k, bool):
                    raise ValueError("top_k_must_be_int")
                top_k = max(1, min(16, int(raw_k)))
                return True, self.syzygy.match(str(args["task"]), top_k=top_k)
            if name == "aegis_opsec_scan":
                raw_text = str(args["text"])
                if len(raw_text) > 65536:
                    return False, {"ok": False, "error": "text_too_large"}
                return True, self.aegis.scan_text(str(args.get("label", "payload.txt")), raw_text)
            if name == "ro_batch":
                ro_allow = frozenset({
                    "bucket_status",
                    "bucket_engines_status",
                    "bucket_verify_ledger",
                    "bucket_routes_list",
                    "bucket_route_invoke",
                    "bucket_adapters_list",
                    "bucket_arbiter_review",
                    "pantheon_route",
                    "syzygy_match",
                    "aegis_opsec_scan",
                })
                calls = args.get("calls")
                if not isinstance(calls, list) or not (1 <= len(calls) <= 8):
                    return False, {"ok": False, "error": "calls_must_be_list_of_1_to_8"}
                results = []
                for idx, item in enumerate(calls):
                    if not isinstance(item, dict):
                        results.append({"index": idx, "ok": False, "error": "expected_object"})
                        continue
                    sub_name = str(item.get("name", ""))
                    if sub_name not in ro_allow:
                        results.append({"index": idx, "name": sub_name, "ok": False, "error": "op_not_allowed_in_ro_batch"})
                        continue
                    sub_ok, sub_res = self.call_tool(sub_name, item.get("arguments"))
                    results.append({"index": idx, "name": sub_name, "ok": sub_ok, "result": sub_res})
                return True, {"ok": all(r["ok"] for r in results), "count": len(results), "results": results}

            # Actor-scoped lease-gated RW operations (killswitch fail-closed)
            if name in {"bucket_worker_register", "bucket_task_dispatch", "bucket_task_claim", "bucket_task_submit_reply", "bucket_worker_wait"}:
                ks_active, ks_path = self._killswitch_status()
                if ks_active:
                    return False, {"ok": False, "error": "killswitch_active", "killswitch_path": ks_path}
            if name == "bucket_worker_wait":
                wid = str(args["worker_id"])
                if not self.validate_lease(args.get("lease_id"), expected_actor=wid):
                    return False, {"ok": False, "error": "invalid_or_unscoped_lease"}
                return True, self.pool.wait_for_task(
                    worker_id=wid,
                    timeout_s=float(args.get("timeout_s", 25.0)),
                    topic=args.get("topic"),
                    lease_s=int(args.get("lease_s", 120)),
                )
            if name == "bucket_worker_register":
                wid = str(args["worker_id"])
                if not self.validate_lease(args.get("lease_id"), expected_actor=wid):
                    return False, {"ok": False, "error": "invalid_or_unscoped_lease"}
                return True, self.pool.register_worker(
                    worker_id=wid,
                    vendor=str(args.get("vendor", "generic")),
                )
            if name == "bucket_task_dispatch":
                actor = str(args.get("actor", "gateway"))
                if not self.validate_lease(args.get("lease_id"), expected_actor=actor):
                    return False, {"ok": False, "error": "invalid_or_unscoped_lease"}
                goal = str(args["goal"])
                payload = dict(args.get("payload") or {})
                combined = f"{goal}\n{json.dumps(payload, ensure_ascii=False)}"
                dec = self.arbiter.review_input(combined, requested_surface="rw")
                if not dec.allow:
                    return False, {
                        "ok": False,
                        "error": dec.reason,
                        "requires_human_go": dec.requires_human_go,
                        "route": dec.route,
                    }
                payload.setdefault("goal", goal)
                return True, self.pool.dispatch_task(
                    topic=str(args["topic"]),
                    payload=payload,
                    actor=actor,
                )
            if name == "bucket_task_claim":
                wid = str(args["worker_id"])
                if not self.validate_lease(args.get("lease_id"), expected_actor=wid):
                    return False, {"ok": False, "error": "invalid_or_unscoped_lease"}
                claimed = self.pool.claim_next_task(
                    worker_id=wid,
                    lease_s=int(args.get("lease_s", 120)),
                    topic=args.get("topic"),
                )
                return True, {"ok": True, "task": claimed}
            if name == "bucket_task_submit_reply":
                wid = str(args["worker_id"])
                if not self.validate_lease(args.get("lease_id"), expected_actor=wid):
                    return False, {"ok": False, "error": "invalid_or_unscoped_lease"}
                scrubbed = scrub_external_text(str(args["content"]))
                return True, self.pool.submit_pointer_reply(
                    task_id=str(args["task_id"]),
                    worker_id=wid,
                    content=scrubbed,
                )
            return False, {"ok": False, "error": f"unknown_tool:{name}"}
        except (KeyError, ValueError, RuntimeError, TypeError, AttributeError) as exc:
            return False, {"ok": False, "error": str(exc)}

    def handle_jsonrpc(self, msg: dict[str, Any]) -> tuple[str, dict[str, Any] | None]:
        req_id = msg.get("id")
        if msg.get("jsonrpc") != "2.0":
            return MCP_PROTOCOL_LATEST, {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32600, "message": "Invalid Request: jsonrpc must be '2.0'"},
            }
        method = str(msg.get("method", ""))
        params = msg.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return MCP_PROTOCOL_LATEST, {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: expected object"},
            }

        if method == "notifications/initialized":
            return MCP_PROTOCOL_LATEST, None
        if method == "ping":
            return MCP_PROTOCOL_LATEST, {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method in ("initialize", "server/discover"):
            req_ver = str(params.get("protocolVersion", "")).strip()
            negotiated = req_ver if req_ver in MCP_PROTOCOL_COMPAT else MCP_PROTOCOL_LATEST
            return negotiated, {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": negotiated,
                    "supportedVersions": list(MCP_PROTOCOL_COMPAT),
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {
                        "name": self.config.server_name,
                        "version": self.config.server_version,
                    },
                },
            }
        if method == "tools/list":
            return MCP_PROTOCOL_LATEST, {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": self.tool_definitions()},
            }
        if method == "tools/call":
            tname = str(params.get("name", ""))
            targs = params.get("arguments")
            if targs is not None and not isinstance(targs, dict):
                return MCP_PROTOCOL_LATEST, {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Invalid arguments: expected object"},
                }
            ok, payload = self.call_tool(tname, targs)
            text = json.dumps(_scrub_obj(payload), ensure_ascii=False)
            return MCP_PROTOCOL_LATEST, {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "isError": not ok,
                    "content": [{"type": "text", "text": text}],
                },
            }
        return MCP_PROTOCOL_LATEST, {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def make_http_server(state: BucketGatewayState) -> ThreadingHTTPServer:
    """Create a ThreadingHTTPServer serving `/health` and `/mcp` Streamable HTTP."""

    class McpHandler(BaseHTTPRequestHandler):
        timeout = 15

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, body: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _check_origin(self) -> bool:
            origins = self.headers.get_all("Origin") or []
            if len(origins) > 1:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "multiple_origins_forbidden"})
                return False
            origin = origins[0] if origins else None
            if not is_origin_allowed(origin, state.config.allowed_origins):
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "origin_forbidden"})
                return False
            return True

        def _check_origin_and_auth(self) -> bool:
            if not self._check_origin():
                return False
            expected = state.config.auth_token.strip()
            if not expected:
                is_loopback = state.config.host in ("127.0.0.1", "localhost", "::1")
                if state.config.allow_unauthenticated_loopback and is_loopback:
                    return True
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "auth_not_configured"})
                return False
            auth_hdr = self.headers.get("Authorization", "")
            supplied = auth_hdr[7:].strip() if auth_hdr.lower().startswith("bearer ") else ""
            if not constant_time_eq(supplied, expected):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
                return False
            return True

        def do_GET(self) -> None:
            if self.path.rstrip("/") == "/health":
                if not self._check_origin():
                    return
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "service": state.config.server_name,
                        "status": "ready",
                    },
                )
                return
            if not self._check_origin_and_auth():
                return
            if self.path.rstrip("/") == "":
                st = state.pool.status()
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "service": state.config.server_name,
                        "version": state.config.server_version,
                        "protocol": MCP_PROTOCOL_LATEST,
                        "state_epoch": st["state_epoch"],
                    },
                )
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

        def do_POST(self) -> None:
            if not self._check_origin_and_auth():
                return
            if self.path.rstrip("/") != "/mcp":
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_content_length"})
                return
            if length < 0 or length > state.config.max_body_bytes:
                self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "payload_too_large"})
                return
            raw = self.rfile.read(length)
            try:
                msg = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_json"})
                return
            if not isinstance(msg, dict):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "expected_json_object"})
                return
            method = str(msg.get("method", ""))
            negotiated, resp = state.handle_jsonrpc(msg)
            headers = {"MCP-Protocol-Version": negotiated}
            if method:
                headers["Mcp-Method"] = method
            if method == "tools/call":
                params = msg.get("params")
                if isinstance(params, dict):
                    tname = str(params.get("name", ""))
                    if tname:
                        headers["Mcp-Name"] = tname
            if resp is None:
                self.send_response(HTTPStatus.ACCEPTED)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.end_headers()
                return
            self._send_json(HTTPStatus.OK, resp, extra_headers=headers)

    return ThreadingHTTPServer((state.config.host, state.config.port), McpHandler)
