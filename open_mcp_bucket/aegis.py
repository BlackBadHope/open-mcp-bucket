"""Clean-room Aegis Harness unifying Dual-Arbiter, Taint tracking, OPSEC scan, and RSI Gate."""
from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

from .arbiter import ArbiterDecision, DualArbiter
from .rsi_gate import RsiConvergenceGate, WaveFinding
from .security import (
    TAINT_CLEAN,
    TAINT_EXTERNAL,
    scan_directory_opsec,
    scan_text_opsec,
    scrub_external_text,
)


class AegisHarness:
    """Single security & governance facade bundled inside the MCP gateway."""

    def __init__(
        self,
        arbiter: DualArbiter | None = None,
        rsi_gate: RsiConvergenceGate | None = None,
    ) -> None:
        self.arbiter = arbiter or DualArbiter()
        self.rsi_gate = rsi_gate or RsiConvergenceGate(max_pairs=3)
        self._lock = threading.Lock()
        self._session_taint: dict[str, str] = {}

    @property
    def taint_state(self) -> str:
        with self._lock:
            return self._session_taint.get("default", TAINT_CLEAN)

    def get_taint(self, session_id: str = "default") -> str:
        with self._lock:
            return self._session_taint.get(session_id or "default", TAINT_CLEAN)

    def mark_external_input(self, text: str, session_id: str = "default") -> str:
        """Mark session taint as TAINTED_EXTERNAL and return scrubbed text."""
        sid = session_id or "default"
        with self._lock:
            if len(self._session_taint) > 1024 and sid not in self._session_taint:
                self._session_taint.pop(next(iter(self._session_taint)), None)
            self._session_taint[sid] = TAINT_EXTERNAL
        return scrub_external_text(text)

    def review_action(self, goal: str, surface: str = "ro") -> ArbiterDecision:
        return self.arbiter.review_input(goal, requested_surface=surface)

    def scan_text(self, rel_path: str, text: str, session_id: str = "default") -> dict[str, Any]:
        findings = scan_text_opsec(rel_path, text)
        return {
            "ok": len(findings) == 0,
            "verdict": "PASS" if not findings else "LEAK_BLOCKED",
            "taint": self.get_taint(session_id),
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

    def scan_dir(self, root: str | Path) -> dict[str, Any]:
        findings = scan_directory_opsec(Path(root))
        return {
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

    def evaluate_rsi_pair(self, audit_done: bool, raw_findings: list[dict[str, Any]]) -> dict[str, Any]:
        if not isinstance(raw_findings, list):
            raise ValueError("findings_must_be_list")
        findings = []
        for f in raw_findings:
            if not isinstance(f, dict):
                raise ValueError("finding_item_must_be_object")
            findings.append(
                WaveFinding(
                    severity=str(f.get("severity", "P2")).strip().upper(),
                    area=str(f.get("area", "general")),
                    detail=str(f.get("detail", "")),
                )
            )
        v = self.rsi_gate.evaluate_pair(bool(audit_done), findings)
        return {
            "pair_index": v.pair_index,
            "red_team_verdict": v.red_team_verdict,
            "decision": v.decision,
            "p0_count": v.p0_count,
            "p1_count": v.p1_count,
            "p2_count": v.p2_count,
        }
