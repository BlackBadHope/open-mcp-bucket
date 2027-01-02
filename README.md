> **Canonical Source of Truth:** `open-mcp-bucket` is now unified inside **[`BlackBadHope/integrity-harness`](https://github.com/BlackBadHope/integrity-harness)** (`open-mcp-bucket` CLI).  
> This standalone repository is retained as a mirror for existing links.

# open-mcp-bucket (v0.5.0)

Self-hosted modular **MCP Streamable HTTP gateway**, durable **SQLite WAL worker pool**, and **production-extracted RSI / security engines** — with zero ISP, personal, or anti-bot/bypass code.

## What Is Real Production Code vs Clean-Room MVP

| Component | Status | Notes |
| --- | --- | --- |
| `open_mcp_bucket/engines/v5_security_ratchet.py` | **Production-extracted** | Win32 write-through atomic replace, symlink/hardlink guards, irreversible session taint, Merkle root anchoring, killswitch checks |
| `open_mcp_bucket/engines/rsi_bus.py` | **Production-extracted** | Ed25519-signed job/event bus with replay & taint guards (requires `cryptography`) |
| `open_mcp_bucket/engines/convergence_gate.py` | **Production-extracted** | AST/convergence gate for Dual-Wave RSI |
| `open_mcp_bucket/engines/blind_verify.py` | **Production-extracted** | Blind verifier runner & digest attestation |
| `open_mcp_bucket/engines/win_file_lock.py` | **Production-extracted** | Cross-session Win32 `LockFileEx` kernel lock |
| `open_mcp_bucket/engines/oauth.py` | **Production-extracted** | OAuth 2.1 + PKCE S256 + RFC 7591 DCR + SQLite token store, wired to real `_oauth_deps.py` (PBKDF2-SHA256, lockout, rate limiter) |
| `open_mcp_bucket/engines/model_sensor_por.py` | **Production-extracted** | 813-line Proof-of-Reasoning (PoR) model tier sensor (EN lipogram/acrostic templates) |
| `open_mcp_bucket/engines/uroboros_mcp_bridge.py` | **Production-extracted** | Fail-silent thread-safe Uroboros hot-path bridge with NTFS junction/symlink detection |
| `open_mcp_bucket/gateway.py` | **Real stdlib HTTP server** | MCP `2025-11-25` + `2026-07-28` headers, `ro_batch` (1–8 RO calls), Origin check, actor-scoped leases |
| `open_mcp_bucket/pool.py` | **Real stdlib SQLite WAL pool** | `BEGIN IMMEDIATE`, contiguous `seq` SHA-256 Action Log, FIFO claim/heartbeat/reclaim/handoff, constant-time PoR |
| `open_mcp_bucket/adapters.py` | **Real SSRF-hardened adapter** | HTTPS enforcement, IPv4-mapped IPv6 unwrapping, metadata/link-local blocking, redirects disabled |
| `open_mcp_bucket/pantheon.py`, `syzygy.py`, `router.py`, `aegis.py`, `rsi_gate.py` | **Lightweight OSS stubs** | Minimal stdlib interfaces bundling synthetic public-safe cards/relics (bring your own registry or model backend) |

## Quickstart (real server & checks)

```bash
python -m venv .venv
source .venv/bin/activate  # or .venv\Scripts\activate on Windows
pip install -e ".[dev,crypto]"

pytest
open-mcp-bucket init-env
open-mcp-bucket opsec-scan .
open-mcp-bucket serve --host 127.0.0.1 --port 8765
```

> `open-mcp-bucket demo` is kept only as a local smoke test using `EchoAdapter` and synthetic data — do not mistake it for live vendor orchestration.

## Docker

```bash
docker compose up --build
```

Binds to `127.0.0.1:8765` as non-root user `omb` with a loopback `/health` probe.

## ToS & OPSEC Boundary

- Uses **only** official self-hosted MCP endpoints and ToS-compliant vendor APIs (`OpenAICompatibleAdapter` or local Ollama/vLLM).
- Contains **zero** ISP/private data, **zero** cookie/OAuth extractors, **zero** CAPTCHA/anti-bot bypasses, and **zero** social-media automation.

## License

Apache License 2.0 (see `LICENSE`).