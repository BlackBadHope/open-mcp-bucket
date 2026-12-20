"""Clean-room SYZYGY relic/context matcher (stdlib-only).

Matches incoming engineering tasks against reusable verified patterns ("relics")
scored by token similarity weighted by Bayesian lower-confidence bound (LCB95).
Ships with synthetic public-safe relics only.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Any, Iterable

from .security import sha256_text

_TOKEN_RE = re.compile(r"(?u)\w{2,}")


def _tokenize(text: str) -> set[str]:
    return set(_TOKEN_RE.findall(str(text or "").lower()))


def _beta_lcb95(successes: int, failures: int) -> tuple[float, float]:
    s = max(0, int(successes))
    f = max(0, int(failures))
    alpha = s + 1.0
    beta = f + 1.0
    total = alpha + beta
    mean = alpha / total
    var = (alpha * beta) / (total * total * (total + 1.0))
    lcb95 = max(0.0, mean - 1.645 * math.sqrt(max(0.0, var)))
    return mean, lcb95


@dataclass(frozen=True)
class SyzygyRelic:
    relic_id: str
    title: str
    keywords: tuple[str, ...]
    aufhebung_rule: str
    successes: int = 3
    failures: int = 0

    def fingerprint(self) -> str:
        raw = f"{self.relic_id}|{self.title}|{' '.join(self.keywords)}|{self.aufhebung_rule}"
        return sha256_text(raw)[:16]


def default_oss_relics() -> list[SyzygyRelic]:
    """Synthetic engineering relics bundled with open-mcp-bucket."""
    return [
        SyzygyRelic(
            relic_id="RELIC_SAFE_DEPLOY_CONVERGENCE_V1",
            title="Atomic Deploy, Zero-Mock QA & Fail-Closed Auth Convergence",
            keywords=("deploy", "auth", "fail", "closed", "atomic", "test", "smoke", "health", "release", "gate"),
            aufhebung_rule="Combine fast static/OPSEC gates (<1s) with real loopback HTTP integration probes so speed never weakens verification.",
            successes=6,
            failures=0,
        ),
        SyzygyRelic(
            relic_id="RELIC_OWNERSHIP_FIRST_REPLY_V1",
            title="Ownership-First Atomic Pointer-Reply",
            keywords=("pointer", "reply", "sha256", "worker", "overwrite", "race", "sqlite", "lease", "claim"),
            aufhebung_rule="Verify active lease ownership and expiration inside BEGIN IMMEDIATE before writing a temp file and atomically calling os.replace.",
            successes=5,
            failures=0,
        ),
        SyzygyRelic(
            relic_id="RELIC_SSRF_DEFENSE_IN_DEPTH_V1",
            title="Strict SSRF Guard for Official Vendor Adapters",
            keywords=("ssrf", "adapter", "url", "dns", "ipv6", "metadata", "redirect", "https", "openai", "ollama"),
            aufhebung_rule="Enforce HTTPS for remote hosts, unwrap IPv4-mapped IPv6 literals, block link-local/metadata IPs via DNS resolution, and disable redirects.",
            successes=4,
            failures=0,
        ),
        SyzygyRelic(
            relic_id="RELIC_ZERO_ECHO_OPSEC_V1",
            title="Zero-Echo Public Repository OPSEC Gate",
            keywords=("opsec", "secret", "leak", "token", "public", "oss", "scan", "redaction", "pii", "ip"),
            aufhebung_rule="Never print matched secret literals in scan logs; report only rule_id, file:line, match length, and truncated SHA-256 fingerprint.",
            successes=5,
            failures=0,
        ),
    ]


class SyzygyMatcher:
    """Matches tasks to verified engineering relics using overlap x LCB95."""

    def __init__(self, relics: Iterable[SyzygyRelic] | None = None) -> None:
        self._relics: list[SyzygyRelic] = list(relics) if relics is not None else default_oss_relics()

    def match(self, task: str, top_k: int = 2) -> dict[str, Any]:
        q = _tokenize(task)
        if not q or not self._relics:
            return {"ok": True, "recommended_mode": "off", "matches": []}
        scored: list[dict[str, Any]] = []
        for r in self._relics:
            r_tokens = set(k.lower() for k in r.keywords) | _tokenize(r.title)
            overlap = len(q & r_tokens)
            if overlap == 0:
                continue
            sim = overlap / math.sqrt(len(q) * len(r_tokens))
            mean, lcb95 = _beta_lcb95(r.successes, r.failures)
            rank_score = sim * (0.5 + 0.5 * lcb95)
            scored.append({
                "relic_id": r.relic_id,
                "title": r.title,
                "score": round(rank_score, 4),
                "posterior_mean": round(mean, 4),
                "lcb95": round(lcb95, 4),
                "aufhebung_rule": r.aufhebung_rule,
                "card_sha256": r.fingerprint(),
            })
        scored.sort(key=lambda x: x["score"], reverse=True)
        chosen = scored[: max(1, int(top_k))]
        if not chosen:
            return {"ok": True, "recommended_mode": "off", "matches": []}
        return {
            "ok": True,
            "recommended_mode": "relic",
            "top_relic_id": chosen[0]["relic_id"],
            "top_relic_title": chosen[0]["title"],
            "top_score": chosen[0]["score"],
            "matches": chosen,
        }
