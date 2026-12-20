# Open MCP Bucket

Self-hosted, modular **Model Context Protocol (MCP)** connector, **Aegis Harness**, and durable **Infinite Worker Bucket** — built with the Python standard library and zero mandatory third-party dependencies.

## Unified Modular Stack

- **Streamable HTTP MCP Gateway** (`2025-11-25` + `2026-07-28` `server/discover`, `Mcp-Method`, `Mcp-Name`, `protocolVersion` negotiation, `ro_batch` for 1-8 allowlisted read-only calls)
- **Aegis Harness** (`aegis.py`) — fail-closed Bearer auth default, strict `Origin` check (rejecting `null` and duplicates), actor-scoped CSPRNG write leases, taint labeling (`CLEAN` / `TAINTED_EXTERNAL`), `Dual-Arbiter` input/payload review, and zero-echo OPSEC scanning (`aegis_opsec_scan`)
- **UROBOROS Deterministic Router** (`router.py`) — pre-compiled regex parameter validation, scalar-only enforcement, bounded LRU/TTL cache
- **Action Log / Integrity Ledger & Durable Worker Pool** (`pool.py`) — SQLite WAL (`isolation_level=None` + `BEGIN IMMEDIATE`), contiguous `seq` SHA-256 hash chain, FIFO `dispatch / claim / heartbeat / reclaim / SHIFT_HANDOFF`, ownership-first atomic `Pointer-Reply`, and constant-time `Proof-of-Read` (PoR)
- **PANTHEON Skill/Route Selector** (`pantheon.py`) — deterministic token-cosine + MMR diversity selector with synthetic open-source engineering cards
- **SYZYGY Relic Matcher** (`syzygy.py`) — Bayesian Beta LCB95 ranking of reusable engineering patterns and `aufhebung_rule` synthesis
- **RSI Dual-Wave Convergence Gate** (`rsi_gate.py`) — Audit + Blind Red Team pair evaluation (`GREEN_GATE` / `CONTINUE_RSI_WAVE` / `VALID_HALT`, capped at 3 pairs)
- **ToS-Compliant Vendor Adapters** (`adapters.py`) — `EchoAdapter` and SSRF-hardened `OpenAICompatibleAdapter` (DNS resolution, IPv4-mapped IPv6 unwrapping, metadata block, remote HTTPS enforcement, redirects disabled)

## Architecture

```mermaid
flowchart LR
    Browser["Browser / IDE / MCP Client"] --> GW["Streamable HTTP Gateway\n(Origin + Bearer + Leases + ro_batch)"]
    GW --> Aegis["Aegis Harness\n(Dual-Arbiter + Taint + OPSEC)"]
    GW --> URO["UROBOROS Router\n(Regex + LRU/TTL Cache)"]
    GW --> PAN["PANTHEON + SYZYGY\n(MMR + Beta LCB95)"]
    GW --> RSI["RSI Dual-Wave Gate\n(Audit + Blind Red Team)"]
    Aegis --> Pool["Durable Worker Pool\n(SQLite WAL + Action Log)"]
    Pool --> Adapters["Vendor Adapters\n(Echo / OpenAI-Compat / Local)"]
    Pool --> Receipts["SHA-256 Pointer-Replies\n+ Proof-of-Read"]
```

## Quickstart (2 minutes)

```bash
python -m venv .venv
source .venv/bin/activate  # or .venv\Scripts\activate on Windows
pip install -e .

open-mcp-bucket init-env
open-mcp-bucket demo
open-mcp-bucket opsec-scan .
open-mcp-bucket serve --host 127.0.0.1 --port 8765
```

Readiness probe:

```bash
curl http://127.0.0.1:8765/health
```

## Docker

```bash
docker compose up --build
```

Runs as non-root user `omb` with a minimal unauthenticated `/health` readiness check while keeping `/mcp` strictly fail-closed authenticated.

## Scope & ToS Boundary

Consumer web-UI scrapers, OAuth/cookie extractors, anti-bot/CAPTCHA bypass code, and private infrastructure datasets are intentionally excluded. All bundled PANTHEON cards and SYZYGY relics are synthetic open-source engineering patterns.

## License

Apache License 2.0 (`LICENSE`).
