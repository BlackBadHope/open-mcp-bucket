"""Two-phase Blind Verification and Context Pack Builder (Hardened Spec v4, Wave B3)."""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import re
import subprocess
import sys
from typing import Callable, Sequence

MAX_CONTEXT_PACK_BYTES = 48 * 1024
TARGET_RESERVE_RATIO = 0.30
_NL = chr(10)

_DISALLOWED_ERRORS = (
    "SyntaxError",
    "IndentationError",
    "TabError",
    "ImportError",
    "ModuleNotFoundError",
    "NameError",
    "TypeError",
    "AttributeError",
    "ZeroDivisionError",
    "FileNotFoundError",
    "KeyError",
)
_ASSERTION_EVIDENCE_RE = re.compile(r"(AssertionError|^E +assert )", re.MULTILINE)


@dataclass(frozen=True)
class CommandOutcome:
    returncode: int
    stdout: str
    stderr: str

    @property
    def combined_output(self) -> str:
        if self.stdout and self.stderr:
            return self.stdout + _NL + self.stderr
        return self.stdout or self.stderr


@dataclass(frozen=True)
class BlindVerifyResult:
    passed: bool
    reason: str
    before_outcome: CommandOutcome
    after_outcome: CommandOutcome | None = None


def run_pytest_command(
    test_target: str | Path,
    *,
    cwd: str | Path | None = None,
    timeout_s: float = 60.0,
    extra_args: Sequence[str] = (),
    isolated: bool = False,
) -> CommandOutcome:
    py_flags = ["-I", "-B"] if isolated else []
    cmd = [sys.executable, *py_flags, "-m", "pytest", "-q", "--tb=short", *extra_args, str(test_target)]
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd is not None else None,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
    )
    return CommandOutcome(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)


def _normalize_outcome_hash(outcome: CommandOutcome) -> str:
    cleaned = re.sub(r"in\s+[0-9]+\.[0-9]+s", "in <T>s", outcome.combined_output)
    payload = f"rc={outcome.returncode}\n{cleaned.strip()}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def verify_hermetic_double_run(
    run_fn: Callable[[], CommandOutcome],
) -> tuple[bool, str, str, str]:
    """Spec v5 (Council 4 P0): N=2 deterministic double-run with output hash parity."""
    r1 = run_fn()
    r2 = run_fn()
    h1 = _normalize_outcome_hash(r1)
    h2 = _normalize_outcome_hash(r2)
    if r1.returncode != r2.returncode:
        return False, f"nondeterministic_returncode:{r1.returncode}!={r2.returncode}", h1, h2
    if h1 != h2:
        return False, "nondeterministic_output_hash_mismatch", h1, h2
    if r1.returncode != 0:
        return False, f"hermetic_run_failed:rc={r1.returncode}", h1, h2
    return True, "DETERMINISTIC_PASS", h1, h2


def classify_fail_before(outcome: CommandOutcome) -> tuple[bool, str]:
    if outcome.returncode == 0:
        return False, "fail_before_unexpected_pass"
    combined = outcome.combined_output
    for err_name in _DISALLOWED_ERRORS:
        if re.search(r"(?<![A-Za-z0-9_])" + err_name + r"(?![A-Za-z0-9_])", combined):
            return False, f"fail_before_disallowed_error:{err_name}"
    if outcome.returncode in (2, 3, 4, 5):
        return False, f"fail_before_non_assertion_exit_code:{outcome.returncode}"
    if not _ASSERTION_EVIDENCE_RE.search(combined):
        return False, "fail_before_missing_assertion_evidence"
    return True, "ok"


def verify_two_phase(
    *,
    run_before: Callable[[], CommandOutcome],
    apply_patch: Callable[[], None],
    run_after: Callable[[], CommandOutcome],
) -> BlindVerifyResult:
    before = run_before()
    ok_before, before_reason = classify_fail_before(before)
    if not ok_before:
        return BlindVerifyResult(passed=False, reason=before_reason, before_outcome=before, after_outcome=None)
    apply_patch()
    after = run_after()
    if after.returncode != 0:
        return BlindVerifyResult(passed=False, reason=f"fail_after_patch:rc={after.returncode}", before_outcome=before, after_outcome=after)
    return BlindVerifyResult(passed=True, reason="PASS", before_outcome=before, after_outcome=after)


def _truncate_utf8(text: str, max_bytes: int, marker: str = "...[TRUNCATED]") -> tuple[str, bool]:
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text, False
    mark = _NL + marker + _NL
    mark_bytes = mark.encode("utf-8")
    if max_bytes <= len(mark_bytes):
        return encoded[:max_bytes].decode("utf-8", errors="ignore"), True
    keep = max_bytes - len(mark_bytes)
    return encoded[:keep].decode("utf-8", errors="ignore") + mark, True


@dataclass(frozen=True)
class ContextPack:
    text: str
    total_bytes: int
    primary_bytes: int
    extra_bytes: int
    truncated: bool
    escalate_frontier: bool
    omitted_sections: list[str] = field(default_factory=list)


def build_context_pack(
    *,
    target_file_path: str,
    target_file_content: str,
    diff_content: str,
    extra_sections: Sequence[tuple[str, str]] = (),
    max_bytes: int = MAX_CONTEXT_PACK_BYTES,
    target_reserve_ratio: float = TARGET_RESERVE_RATIO,
    auto_escalate_on_overflow: bool = True,
) -> ContextPack:
    if max_bytes <= 0:
        raise ValueError("max_bytes must be > 0")
    if not (0.30 <= target_reserve_ratio <= 1.0):
        raise ValueError("target_reserve_ratio must be in [0.30, 1.0]")
    primary_raw = (
        f"=== TARGET FILE: {target_file_path} ===" + _NL
        + target_file_content + _NL
        + "=== DIFF ===" + _NL
        + diff_content + _NL
    )
    primary_raw_bytes = len(primary_raw.encode("utf-8"))
    min_primary_reserve = int(max_bytes * target_reserve_ratio)
    truncated = False
    omitted_sections: list[str] = []
    if primary_raw_bytes > max_bytes:
        primary_text, _ = _truncate_utf8(primary_raw, max_bytes)
        primary_bytes = len(primary_text.encode("utf-8"))
        return ContextPack(
            text=primary_text,
            total_bytes=primary_bytes,
            primary_bytes=primary_bytes,
            extra_bytes=0,
            truncated=True,
            escalate_frontier=bool(auto_escalate_on_overflow),
            omitted_sections=[name for name, _ in extra_sections],
        )
    primary_text = primary_raw
    primary_bytes = primary_raw_bytes
    remaining_for_extras = max_bytes - max(primary_bytes, min_primary_reserve)
    extra_chunks: list[str] = []
    extra_used = 0
    for sec_name, sec_body in extra_sections:
        block = f"=== {sec_name} ===" + _NL + sec_body + _NL
        block_bytes = len(block.encode("utf-8"))
        if extra_used + block_bytes <= remaining_for_extras:
            extra_chunks.append(block)
            extra_used += block_bytes
        else:
            avail = remaining_for_extras - extra_used
            if avail > 64:
                clipped, _ = _truncate_utf8(block, avail)
                extra_chunks.append(clipped)
                extra_used += len(clipped.encode("utf-8"))
                truncated = True
            else:
                truncated = True
                omitted_sections.append(sec_name)
    full_text = primary_text + "".join(extra_chunks)
    total_bytes = len(full_text.encode("utf-8"))
    if total_bytes > max_bytes:
        full_text, _ = _truncate_utf8(full_text, max_bytes)
        total_bytes = len(full_text.encode("utf-8"))
        truncated = True
    return ContextPack(
        text=full_text,
        total_bytes=total_bytes,
        primary_bytes=primary_bytes,
        extra_bytes=total_bytes - primary_bytes,
        truncated=truncated,
        escalate_frontier=bool(truncated and auto_escalate_on_overflow),
        omitted_sections=omitted_sections,
    )
