"""Dual-Arbiter routing: Input Arbiter (scope/blast radius) + Output Arbiter (verification)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class ArbiterDecision:
    allow: bool
    requires_human_go: bool
    reason: str
    route: str


class DualArbiter:
    """Separates task admission/blast-radius checks from worker output acceptance."""

    def __init__(self, protected_keywords: Iterable[str] = ("prod_deploy", "billing", "firewall", "bgp")) -> None:
        self.protected_keywords = tuple(k.lower() for k in protected_keywords)

    def review_input(self, goal: str, requested_surface: str = "ro") -> ArbiterDecision:
        text = str(goal or "").strip()
        if not text:
            return ArbiterDecision(allow=False, requires_human_go=False, reason="empty_goal", route="reject")
        surface = str(requested_surface or "ro").strip().lower()
        lowered = text.lower()
        if surface == "rw" and any(k in lowered for k in self.protected_keywords):
            return ArbiterDecision(
                allow=False,
                requires_human_go=True,
                reason="protected_blast_radius",
                route="owner_go_gate",
            )
        return ArbiterDecision(
            allow=True,
            requires_human_go=False,
            reason="approved",
            route="pool_dispatch" if surface == "ro" else "rw_leased_dispatch",
        )

    def review_output(self, reply_text: str, required_markers: Iterable[str] = ()) -> ArbiterDecision:
        text = str(reply_text or "").strip()
        if len(text) < 5:
            return ArbiterDecision(allow=False, requires_human_go=False, reason="empty_or_short_reply", route="retry_worker")
        missing = [m for m in required_markers if m not in text]
        if missing:
            return ArbiterDecision(
                allow=False,
                requires_human_go=False,
                reason=f"missing_markers:{','.join(missing)}",
                route="retry_worker",
            )
        return ArbiterDecision(allow=True, requires_human_go=False, reason="verified", route="accept")
