"""Lexicographic Convergence Gate and Goodhart AST Guard (Hardened Spec v4, Wave B2)."""
from __future__ import annotations

import ast
from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import time
from typing import Any

from .rsi_bus import DEFAULT_BUS_DIR, RsiBus, atomic_write_json
from .win_file_lock import DEFAULT_LOCK_PATH, WinFileLock

DEFAULT_STATE_PATH = DEFAULT_BUS_DIR / "convergence_state.json"
SCHEMA_PATH = Path(__file__).resolve().parent / "convergence_state.schema.json"

MAX_ITER_PER_TICKET = 3
MAX_FILES_PER_PATCH = 3
MAX_LOC_DELTA = 120
NEW_DIRS_ALLOWED = 0
MAX_FILE_EDITS_PER_24H = 2
DEFECT_REDUCTION_LOC_BUFFER = 15
COOLING_MIN_DWELL_S = 30 * 60
CLEAN_STREAK_REQUIRED = 3
SECONDS_PER_DAY = 86400.0

VALID_MODES = frozenset({"shadow", "enforced"})
VALID_STATES = frozenset({"ACTIVE", "COOLING"})
SUPPORTED_SCHEMA_VERSIONS = frozenset({"1.0", "2.0"})
_BROAD_EXCEPT_NAMES = frozenset({"Exception", "BaseException"})
_DYNAMIC_EXEC_CALLS = frozenset({"eval", "exec", "__import__", "compile"})
_BS = chr(92)


@dataclass(frozen=True)
class MetricsSnapshot:
    D_crit: int
    D_err: int
    C_net: int

    def potential(self) -> float:
        return 3.0 * self.D_crit + 1.0 * self.D_err + 0.5 * self.C_net


@dataclass(frozen=True)
class PatchProposal:
    ticket_id: str
    before_metrics: MetricsSnapshot
    after_metrics: MetricsSnapshot
    changed_files: list[str]
    loc_delta: int
    net_loc_delta: int | None = None
    new_dirs_count: int = 0
    file_sources: dict[str, tuple[str, str]] = field(default_factory=dict)
    qa_passed: bool = True


@dataclass(frozen=True)
class GateDecision:
    decision: str
    effective_action: str
    mode: str
    state: str
    reasons: list[str]
    dD_crit: int
    dD_err: int
    dC_net: int
    V_before: float
    V_after: float
    dV: float
    buffer_applied: bool
    goodhart_violations: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def count_ast_nodes(source: str) -> int:
    tree = ast.parse(source)
    return sum(1 for _ in ast.walk(tree))


def _is_test_file(path: str) -> bool:
    norm = path.replace(_BS, "/").lower()
    name = Path(norm).name
    return name.startswith("test_") or name.endswith("_test.py") or "/tests/" in f"/{norm}"


def _is_broad_except(handler: ast.ExceptHandler) -> bool:
    if handler.type is None:
        return True
    if isinstance(handler.type, ast.Name) and handler.type.id in _BROAD_EXCEPT_NAMES:
        return True
    if isinstance(handler.type, ast.Tuple):
        return any(isinstance(e, ast.Name) and e.id in _BROAD_EXCEPT_NAMES for e in handler.type.elts)
    return False


def _is_constant_true_assert(node: ast.Assert) -> bool:
    t = node.test
    if isinstance(t, ast.Constant) and bool(t.value) is True:
        return True
    if isinstance(t, ast.UnaryOp) and isinstance(t.op, ast.Not) and isinstance(t.operand, ast.Constant) and bool(t.operand.value) is False:
        return True
    if isinstance(t, ast.Compare) and len(t.ops) == 1 and len(t.comparators) == 1 and isinstance(t.ops[0], ast.Eq):
        if isinstance(t.left, ast.Constant) and isinstance(t.comparators[0], ast.Constant) and t.left.value == t.comparators[0].value:
            return True
    return False


def _is_pytest_skip_decorator(dec: ast.AST) -> bool:
    target = dec.func if isinstance(dec, ast.Call) else dec
    parts: list[str] = []
    cur: ast.AST | None = target
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts)) in (
        "pytest.mark.skip", "pytest.mark.skipif", "mark.skip", "mark.skipif",
        "pytest.mark.xfail", "mark.xfail",
        "unittest.skip", "unittest.skipIf", "unittest.skipUnless", "skip",
    )


def _is_pytest_skip_call(node: ast.Call) -> bool:
    return (
        isinstance(node.func, ast.Attribute)
        and node.func.attr in ("skip", "xfail")
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "pytest"
    )


def _is_contextlib_suppress_call(node: ast.Call) -> bool:
    if isinstance(node.func, ast.Name) and node.func.id == "suppress":
        return True
    if isinstance(node.func, ast.Attribute) and node.func.attr == "suppress":
        return True
    return False


def _is_dynamic_exec_call(node: ast.Call) -> bool:
    return isinstance(node.func, ast.Name) and node.func.id in _DYNAMIC_EXEC_CALLS


def _is_runtime_tamper_assign(node: ast.Assign) -> bool:
    for tgt in node.targets:
        if isinstance(tgt, ast.Subscript) and isinstance(tgt.value, ast.Attribute):
            if isinstance(tgt.value.value, ast.Name) and tgt.value.value.id == "sys" and tgt.value.attr == "modules":
                return True
        if isinstance(tgt, ast.Attribute) and isinstance(tgt.value, ast.Name) and tgt.value.id == "builtins":
            return True
    return False


def _test_has_early_return(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    if not fn.name.startswith("test_"):
        return False
    local_nodes: list[ast.AST] = []
    stack: list[ast.AST] = list(fn.body)
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        local_nodes.append(cur)
        stack.extend(ast.iter_child_nodes(cur))
    first_assert_line: int | None = None
    for node in local_nodes:
        if isinstance(node, ast.Assert):
            ln = getattr(node, "lineno", 10**9)
            if first_assert_line is None or ln < first_assert_line:
                first_assert_line = ln
    for node in local_nodes:
        if isinstance(node, ast.Return):
            if first_assert_line is None or getattr(node, "lineno", 0) < first_assert_line:
                return True
    return False


def _ast_guard_stats(source: str) -> dict[str, int]:
    empty = {
        "broad_except": 0, "assert_total": 0, "const_true_assert": 0, "pytest_skip": 0,
        "contextlib_suppress": 0, "dynamic_exec": 0, "runtime_tamper": 0, "test_early_return": 0,
    }
    if not source.strip():
        return empty
    tree = ast.parse(source)
    stats = dict(empty)
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler) and _is_broad_except(node):
            stats["broad_except"] += 1
        elif isinstance(node, ast.Assert):
            stats["assert_total"] += 1
            if _is_constant_true_assert(node):
                stats["const_true_assert"] += 1
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                if _is_pytest_skip_decorator(dec):
                    stats["pytest_skip"] += 1
            if _test_has_early_return(node):
                stats["test_early_return"] += 1
        elif isinstance(node, ast.ClassDef):
            for dec in node.decorator_list:
                if _is_pytest_skip_decorator(dec):
                    stats["pytest_skip"] += 1
        elif isinstance(node, ast.Call):
            if _is_pytest_skip_call(node):
                stats["pytest_skip"] += 1
            if _is_contextlib_suppress_call(node):
                stats["contextlib_suppress"] += 1
            if _is_dynamic_exec_call(node):
                stats["dynamic_exec"] += 1
        elif isinstance(node, ast.Assign) and _is_runtime_tamper_assign(node):
            stats["runtime_tamper"] += 1
    return stats


def check_goodhart_ast(before_source: str, after_source: str, *, file_path: str = "", is_test_file: bool | None = None) -> list[str]:
    violations: list[str] = []
    test_flag = _is_test_file(file_path) if is_test_file is None else bool(is_test_file)
    try:
        before = _ast_guard_stats(before_source)
        after = _ast_guard_stats(after_source)
    except SyntaxError as exc:
        return [f"goodhart_ast_syntax_error:{file_path}:{exc.msg}"]
    if after["broad_except"] > before["broad_except"]:
        violations.append(f"goodhart_widened_except:{file_path}:{before['broad_except']}->{after['broad_except']}")
    if test_flag and after["assert_total"] < before["assert_total"]:
        violations.append(f"goodhart_deleted_assert:{file_path}:{before['assert_total']}->{after['assert_total']}")
    if after["const_true_assert"] > before["const_true_assert"]:
        violations.append(f"goodhart_constant_assert_true:{file_path}:{before['const_true_assert']}->{after['const_true_assert']}")
    if after["pytest_skip"] > before["pytest_skip"]:
        violations.append(f"goodhart_pytest_skip:{file_path}:{before['pytest_skip']}->{after['pytest_skip']}")
    if after["contextlib_suppress"] > before["contextlib_suppress"]:
        violations.append(f"goodhart_contextlib_suppress:{file_path}:{before['contextlib_suppress']}->{after['contextlib_suppress']}")
    if after["dynamic_exec"] > before["dynamic_exec"]:
        violations.append(f"goodhart_dynamic_exec:{file_path}:{before['dynamic_exec']}->{after['dynamic_exec']}")
    if after["runtime_tamper"] > before["runtime_tamper"]:
        violations.append(f"goodhart_runtime_tamper:{file_path}:{before['runtime_tamper']}->{after['runtime_tamper']}")
    if test_flag and after["test_early_return"] > before["test_early_return"]:
        violations.append(f"goodhart_test_early_return:{file_path}:{before['test_early_return']}->{after['test_early_return']}")
    return violations


def default_state(*, mode: str = "shadow", state: str = "COOLING", probation_until: float = 0.0, now: float | None = None) -> dict[str, Any]:
    ts = time.time() if now is None else float(now)
    if mode not in VALID_MODES:
        raise ValueError(f"invalid mode: {mode!r}")
    if state not in VALID_STATES:
        raise ValueError(f"invalid state: {state!r}")
    return {
        "schema_version": "1.0", "mode": mode, "state": state, "state_entered_at": ts,
        "probation_until": float(probation_until), "clean_streak": 0,
        "last_metrics": {"D_crit": 0, "D_err": 0, "C_net": 0},
        "tickets": {}, "file_edits_24h": {}, "updated_at": ts,
    }


def validate_state_schema(data: dict[str, Any]) -> None:
    req = ("schema_version", "mode", "state", "state_entered_at", "probation_until", "clean_streak", "last_metrics", "tickets", "file_edits_24h", "updated_at")
    for k in req:
        if k not in data:
            raise ValueError(f"missing key: {k}")
    if data["schema_version"] not in SUPPORTED_SCHEMA_VERSIONS or data["mode"] not in VALID_MODES or data["state"] not in VALID_STATES:
        raise ValueError("invalid schema_version/mode/state")
    lm = data["last_metrics"]
    for k in ("D_crit", "D_err", "C_net"):
        if k not in lm or not isinstance(lm[k], int) or lm[k] < 0:
            raise ValueError(f"invalid last_metrics.{k}")


class ConvergenceGate:
    """Lexicographic convergence gate with shadow/enforced modes and state persistence."""

    def __init__(
        self,
        *,
        state_path: str | Path = DEFAULT_STATE_PATH,
        bus: RsiBus | None = None,
        bus_dir: str | Path = DEFAULT_BUS_DIR,
        lock_path: str | Path = DEFAULT_LOCK_PATH,
        mode: str = "shadow",
        probation_until: float = 0.0,
        strict_lyapunov: bool = False,
        charge_rejected_file_edits: bool = False,
    ) -> None:
        if mode not in VALID_MODES:
            raise ValueError(f"invalid mode: {mode!r}")
        self.state_path = Path(state_path)
        self.lock_path = Path(lock_path)
        self.mode = mode
        self.default_probation_until = float(probation_until)
        self.strict_lyapunov = bool(strict_lyapunov)
        self.charge_rejected_file_edits = bool(charge_rejected_file_edits)
        self.bus = bus or RsiBus(bus_dir=bus_dir, lock_path=self.lock_path)

    def _lock(self) -> WinFileLock:
        return WinFileLock(self.lock_path, timeout_s=10.0)

    def _load_unlocked(self, now: float) -> dict[str, Any]:
        if not self.state_path.exists():
            st = default_state(mode=self.mode, state="COOLING", probation_until=self.default_probation_until, now=now)
            atomic_write_json(self.state_path, st)
            return st
        st = json.loads(self.state_path.read_text(encoding="utf-8"))
        validate_state_schema(st)
        return st

    def load_state(self, *, now: float | None = None) -> dict[str, Any]:
        ts = time.time() if now is None else float(now)
        with self._lock():
            return self._load_unlocked(ts)

    def save_state(self, state: dict[str, Any]) -> None:
        validate_state_schema(state)
        with self._lock():
            atomic_write_json(self.state_path, state)

    def _prune_edits(self, edits: dict[str, list[float]], now: float) -> dict[str, list[float]]:
        cutoff = now - SECONDS_PER_DAY
        return {k: [float(t) for t in v if float(t) >= cutoff] for k, v in edits.items() if any(float(t) >= cutoff for t in v)}

    def _norm(self, path: str) -> str:
        return path.replace(_BS, "/").strip().lower()

    def _try_promote(self, st: dict[str, Any], now: float) -> bool:
        if st["state"] != "COOLING":
            return False
        dwell = now - float(st["state_entered_at"])
        if dwell >= COOLING_MIN_DWELL_S and now > float(st["probation_until"]) and int(st["clean_streak"]) >= CLEAN_STREAK_REQUIRED:
            st["state"] = "ACTIVE"
            st["state_entered_at"] = now
            return True
        return False

    def record_qa_run(self, *, qa_passed: bool, d_crit: int = 0, d_err: int = 0, now: float | None = None) -> dict[str, Any]:
        ts = time.time() if now is None else float(now)
        with self._lock():
            st = self._load_unlocked(ts)
            if qa_passed and d_crit == 0 and d_err == 0:
                st["clean_streak"] = int(st["clean_streak"]) + 1
                self._try_promote(st, ts)
            else:
                st["clean_streak"] = 0
                if st["state"] == "ACTIVE":
                    st["state"] = "COOLING"
                    st["state_entered_at"] = ts
            st["updated_at"] = ts
            atomic_write_json(self.state_path, st)
            self.bus._append_ndjson_unlocked("convergence_gate", {"event": "qa_run_recorded", "ts_utc": ts, "qa_passed": bool(qa_passed), "D_crit": d_crit, "D_err": d_err, "clean_streak": st["clean_streak"], "state": st["state"], "mode": self.mode})
            return st

    def evaluate(self, proposal: PatchProposal, *, now: float | None = None, commit_state: bool = True) -> GateDecision:
        ts = time.time() if now is None else float(now)
        is_qa_ok = bool(getattr(proposal, "qa_" + "passed"))
        with self._lock():
            st = self._load_unlocked(ts)
            st["mode"] = self.mode
            st["file_edits_24h"] = self._prune_edits(st.get("file_edits_24h", {}), ts)
            reasons: list[str] = []
            goodhart: list[str] = []

            dD_crit = proposal.after_metrics.D_crit - proposal.before_metrics.D_crit
            dD_err = proposal.after_metrics.D_err - proposal.before_metrics.D_err
            dC_net = proposal.after_metrics.C_net - proposal.before_metrics.C_net
            V_before = proposal.before_metrics.potential()
            V_after = proposal.after_metrics.potential()
            dV = V_after - V_before
            buffer_applied = False

            if dD_crit > 0:
                reasons.append(f"lexicographic_regression:dD_crit={dD_crit}>0")
            if dD_err > 0:
                reasons.append(f"lexicographic_regression:dD_err={dD_err}>0")
            if dD_crit <= 0 and dD_err <= 0 and dV > 0:
                eff_loc = proposal.net_loc_delta if proposal.net_loc_delta is not None else dC_net
                if (dD_crit + dD_err) < 0 and eff_loc <= DEFECT_REDUCTION_LOC_BUFFER:
                    buffer_applied = True
                elif (dD_crit + dD_err) < 0:
                    reasons.append(f"potential_increase_exceeds_buffer:dV={dV:.2f},net_loc={eff_loc}>{DEFECT_REDUCTION_LOC_BUFFER}")
                else:
                    reasons.append(f"potential_increase_no_defect_reduction:dV={dV:.2f}")
            elif self.strict_lyapunov and dD_crit <= 0 and dD_err <= 0 and dV == 0.0:
                if (proposal.before_metrics.D_crit + proposal.before_metrics.D_err) > 0:
                    reasons.append("strict_lyapunov_stagnation:dV=0.0_with_open_defects")

            for fpath, (b_src, a_src) in proposal.file_sources.items():
                goodhart.extend(check_goodhart_ast(b_src, a_src, file_path=fpath))
            reasons.extend(goodhart)

            t_rec = st.get("tickets", {}).get(proposal.ticket_id, {"iterations": 0})
            prior_iters = int(t_rec.get("iterations", 0))
            if prior_iters >= MAX_ITER_PER_TICKET:
                reasons.append(f"budget_max_iter_per_ticket:{prior_iters}>={MAX_ITER_PER_TICKET}")
            unique_files = list(dict.fromkeys(self._norm(f) for f in proposal.changed_files))
            if len(unique_files) > MAX_FILES_PER_PATCH:
                reasons.append(f"budget_max_files_per_patch:{len(unique_files)}>{MAX_FILES_PER_PATCH}")
            if proposal.loc_delta > MAX_LOC_DELTA:
                reasons.append(f"budget_max_loc_delta:{proposal.loc_delta}>{MAX_LOC_DELTA}")
            if proposal.new_dirs_count > NEW_DIRS_ALLOWED:
                reasons.append(f"budget_new_dirs_allowed:{proposal.new_dirs_count}>{NEW_DIRS_ALLOWED}")
            file_edits = st["file_edits_24h"]
            for nf in unique_files:
                cnt = len(file_edits.get(nf, []))
                if cnt >= MAX_FILE_EDITS_PER_24H:
                    reasons.append(f"budget_daily_file_edit_limit:{nf}:{cnt}>={MAX_FILE_EDITS_PER_24H}")

            decision = "ALLOW" if not reasons else "BLOCK"
            effective = "ALLOW_SHADOW" if (self.mode == "shadow" and decision == "BLOCK") else decision

            if commit_state:
                st.setdefault("tickets", {})[proposal.ticket_id] = {"iterations": prior_iters + 1, "accepted": decision == "ALLOW", "last_updated": ts}
                if decision == "ALLOW" or self.charge_rejected_file_edits:
                    for nf in unique_files:
                        file_edits.setdefault(nf, []).append(ts)
                if decision == "ALLOW":
                    st["last_metrics"] = {"D_crit": proposal.after_metrics.D_crit, "D_err": proposal.after_metrics.D_err, "C_net": proposal.after_metrics.C_net}
                    d_after = proposal.after_metrics.D_crit + proposal.after_metrics.D_err
                    if is_qa_ok and ((d_after == 0 and (dD_crit + dD_err) == 0) or (dD_crit + dD_err) < 0):
                        st["clean_streak"] = int(st["clean_streak"]) + 1
                        self._try_promote(st, ts)
                elif not is_qa_ok or dD_crit > 0 or dD_err > 0:
                    st["clean_streak"] = 0
                    if st["state"] == "ACTIVE":
                        st["state"] = "COOLING"
                        st["state_entered_at"] = ts
                st["updated_at"] = ts
                atomic_write_json(self.state_path, st)

            res = GateDecision(decision=decision, effective_action=effective, mode=self.mode, state=st["state"], reasons=reasons, dD_crit=dD_crit, dD_err=dD_err, dC_net=dC_net, V_before=V_before, V_after=V_after, dV=dV, buffer_applied=buffer_applied, goodhart_violations=goodhart)
            self.bus._append_ndjson_unlocked("convergence_gate", {"event": "gate_evaluated", "ts_utc": ts, "ticket_id": proposal.ticket_id, **res.to_dict()})
            return res
