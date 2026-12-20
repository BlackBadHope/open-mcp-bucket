"""Clean-room skill selector engine (stdlib-only, MMR cosine ranking)."""
from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Any, Iterable

from .security import sha256_text

_WORD_RE = re.compile(r"(?u)\w{2,}")


def _words(text: str) -> list[str]:
    return _WORD_RE.findall(str(text or "").lower())


def _tf(items: list[str]) -> dict[str, float]:
    out: dict[str, float] = {}
    for w in items:
        out[w] = out.get(w, 0.0) + 1.0
    norm = math.sqrt(sum(v * v for v in out.values())) or 1.0
    return {k: v / norm for k, v in out.items()}


def _cos(a: dict[str, float], b: dict[str, float]) -> float:
    if len(a) > len(b):
        a, b = b, a
    return sum(v * b.get(k, 0.0) for k, v in a.items())


@dataclass(frozen=True)
class SkillCard:
    card_id: str
    domain_id: str
    title: str
    keywords: tuple[str, ...]
    guidance: str

    def card_digest(self) -> str:
        return sha256_text(f"{self.card_id}|{self.title}|{self.guidance}")[:16]


def default_oss_cards() -> list[SkillCard]:
    """Synthetic engineering cards bundled with open-mcp-bucket."""
    return [
        SkillCard("BOUNDARY::GATEWAY", "gateway", "Fail-Closed Gateway and Leases", ("gateway", "origin", "lease", "mcp", "header"), "Reject invalid Origins and bind write leases to actors."),
        SkillCard("STORAGE::WAL_LEDGER", "storage", "SQLite WAL Queue and Action Log", ("sqlite", "wal", "queue", "ledger", "sha256", "atomic"), "Use BEGIN IMMEDIATE and ownership-first atomic writes."),
        SkillCard("SWARM::WORKER_POOL", "workers", "Durable Worker Pool and PoR", ("worker", "pool", "claim", "heartbeat", "reclaim", "handoff", "por"), "Enforce lease expiry in SQL and verify PoR in constant time."),
        SkillCard("VERIFY::DUAL_WAVE_RSI", "rsi", "Dual-Wave RSI Convergence", ("rsi", "audit", "redteam", "pytest", "gate", "green"), "Require zero P0/P1 findings from both audit and blind red team."),
        SkillCard("ROUTE::UROBOROS", "router", "Deterministic RO Route Compiler", ("router", "uroboros", "regex", "cache", "ttl", "lru", "batch"), "Pre-compile regex validators and cap LRU TTL cache size."),
        SkillCard("RELEASE::OPSEC", "release", "Open-Source Release Hygiene", ("oss", "opsec", "license", "apache", "docker", "deploy", "public"), "Run zero-echo OPSEC scans and keep ToS-sensitive code private."),
    ]


class PantheonRouter:
    """Deterministic MMR-based skill selector."""

    def __init__(self, cards: Iterable[SkillCard] | None = None) -> None:
        self._cards = list(cards) if cards is not None else default_oss_cards()
        self._vecs = {
            c.card_id: _tf(_words(f"{c.title} {' '.join(c.keywords)} {c.guidance}"))
            for c in self._cards
        }

    def list_cards(self) -> list[dict[str, Any]]:
        return [
            {"card_id": c.card_id, "domain_id": c.domain_id, "title": c.title, "card_sha256": c.card_digest()}
            for c in self._cards
        ]

    def route(self, task: str, top_k: int = 2, mmr_lambda: float = 0.72) -> dict[str, Any]:
        q_vec = _tf(_words(task))
        lam = float(mmr_lambda)
        if not math.isfinite(lam):
            lam = 0.72
        lam = max(0.0, min(1.0, lam))
        limit = max(1, min(int(top_k), len(self._cards))) if self._cards else 0
        if not q_vec or limit == 0:
            return {"ok": True, "system": "PANTHEON", "selected_count": 0, "cards": [], "pruned_reasons": {}}
        remaining = sorted(
            ((_cos(q_vec, self._vecs[c.card_id]), c) for c in self._cards),
            key=lambda x: x[0],
            reverse=True,
        )
        selected: list[tuple[float, float, SkillCard]] = []
        while remaining and len(selected) < limit:
            best_idx, best_mmr, best_gain = 0, -1e9, 1.0
            for idx, (sim, cand) in enumerate(remaining):
                if not selected:
                    mmr, gain = sim, 1.0
                else:
                    dup = max(_cos(self._vecs[cand.card_id], self._vecs[s[2].card_id]) for s in selected)
                    mmr = lam * sim - (1.0 - lam) * dup
                    gain = max(0.0, 1.0 - dup)
                if mmr > best_mmr:
                    best_idx, best_mmr, best_gain = idx, mmr, gain
            sv, chosen = remaining.pop(best_idx)
            selected.append((sv, best_gain, chosen))
        pruned = {c.card_id: ("low_score" if s <= 0.05 else "tab_cap") for s, c in remaining}
        return {
            "ok": True,
            "system": "PANTHEON",
            "router_mode": "token_cosine_mmr_stdlib",
            "selected_count": len(selected),
            "cards": [
                {
                    "card_id": c.card_id,
                    "domain_id": c.domain_id,
                    "title": c.title,
                    "score": round(s, 4),
                    "mmr_gain": round(g, 4),
                    "guidance": c.guidance,
                    "card_sha256": c.card_digest(),
                }
                for s, g, c in selected
            ],
            "pruned_reasons": pruned,
        }
