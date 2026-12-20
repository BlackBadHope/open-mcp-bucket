"""Dual-Wave RSI Convergence Gate (Audit Wave + Blind Red Team Wave -> Green Gate / NO GO)."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class WaveFinding:
    severity: str  # "P0" | "P1" | "P2"
    area: str
    detail: str


@dataclass(frozen=True)
class PairVerdict:
    pair_index: int
    audit_done: bool
    red_team_verdict: str  # "GO" | "NO_GO"
    p0_count: int
    p1_count: int
    p2_count: int
    decision: str  # "GREEN_GATE" | "CONTINUE_RSI_WAVE" | "VALID_HALT"
    findings: list[WaveFinding] = field(default_factory=list)


class RsiConvergenceGate:
    """Enforces max-pairs cap and fail-closed Green Gate transition."""

    def __init__(self, max_pairs: int = 3) -> None:
        if max_pairs < 1:
            raise ValueError("max_pairs must be >= 1")
        self.max_pairs = max_pairs
        self.history: list[PairVerdict] = []

    def evaluate_pair(self, audit_done: bool, findings: list[WaveFinding]) -> PairVerdict:
        severities = [str(f.severity or "").strip().upper() for f in findings]
        p0 = sum(1 for s in severities if s == "P0")
        p1 = sum(1 for s in severities if s == "P1")
        p2 = sum(1 for s in severities if s == "P2")
        pair_index = len(self.history) + 1
        rt_go = bool(audit_done and p0 == 0 and p1 == 0)
        if rt_go:
            decision = "GREEN_GATE"
        elif pair_index >= self.max_pairs:
            decision = "VALID_HALT"
        else:
            decision = "CONTINUE_RSI_WAVE"
        verdict = PairVerdict(
            pair_index=pair_index,
            audit_done=audit_done,
            red_team_verdict="GO" if rt_go else "NO_GO",
            p0_count=p0,
            p1_count=p1,
            p2_count=p2,
            decision=decision,
            findings=list(findings),
        )
        self.history.append(verdict)
        return verdict
