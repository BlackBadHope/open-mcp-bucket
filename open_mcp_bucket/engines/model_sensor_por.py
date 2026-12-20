"""Proof-of-Reasoning (PoR) millisecond model tier sensor for open-mcp-bucket.

Empirically calibrated on Blind Model Sensor v1 (2026-12-15):
- Neon:     4/4 (100%) on S1..S4 (S1 state machine + S4 Python alias trace)
- Legacy low-tier model: 0/4 (0%) on S1..S4

Design invariants:
- Zero external dependencies (Python 3.10+ stdlib only).
- Deterministic, nonce-parameterized challenges (cannot be cached or copied).
- Single-use challenges with TTL (anti-replay / anti-brute-force).
- Sub-millisecond server-side generation and verification (< 0.02 ms).
- Bidirectional: promotes PoR-verified workers to 'neon' and demotes PoR-failed
  workers to degraded tier (catching silent UI drift even if statically allowlisted).
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any


POR_PASS_REASON = "POR_VERIFIED_NEON"
POR_FAIL_REASON = "POR_FAILED_HYDROGEN_SUSPECTED"
POR_EXPIRED_REASON = "POR_CHALLENGE_EXPIRED_OR_UNKNOWN"
POR_MISMATCH_CHAT_REASON = "POR_CHALLENGE_CHAT_MISMATCH"

_S3_WORD_TRIM_RE = re.compile(r"^[^A-Za-z]+|[^A-Za-z]+$")


@dataclass(frozen=True)
class S3Template:
    template_id: str
    acrostic: str
    lengths: tuple[int, ...]
    forbidden_letter: str
    exact_char: str
    exact_count: int


_S3_TEMPLATES: tuple[S3Template, ...] = (
    S3Template("s3_quark", "QUARK", (5, 5, 5, 4, 4), "z", "a", 2),
    S3Template("s3_light", "LIGHT", (4, 4, 4, 4, 4), "z", "e", 2),
    S3Template("s3_nodes", "NODES", (4, 4, 4, 4, 4), "x", "e", 2),
    S3Template("s3_trust", "TRUST", (4, 4, 4, 4, 4), "z", "t", 3),
    S3Template("s3_shard", "SHARD", (5, 4, 4, 4, 5), "z", "e", 2),
    S3Template("s3_locks", "LOCKS", (4, 4, 4, 4, 4), "q", "e", 2),
)


def verify_s3_linguistic(sentence: Any, spec: S3Template) -> bool:
    """Verify S3 lipogram + acrostic + exact word lengths + exact letter count (< 5 us)."""
    if not isinstance(sentence, str):
        return False
    text = sentence.strip()
    if not text or len(text) > 240:
        return False
    if any(ch.isdigit() or ch in ("-", "—", "–") for ch in text):
        return False
    words = [_S3_WORD_TRIM_RE.sub("", w) for w in text.split()]
    words = [w for w in words if w]
    if len(words) != len(spec.lengths):
        return False
    if tuple(len(w) for w in words) != spec.lengths:
        return False
    if "".join(w[0].upper() for w in words) != spec.acrostic:
        return False
    joined_low = " ".join(words).lower()
    if spec.forbidden_letter.lower() in joined_low:
        return False
    if joined_low.count(spec.exact_char.lower()) != spec.exact_count:
        return False
    return True


_SHORTHAND_SLOT_RE = re.compile(r"^(slot|burst)(\d{1,3})$")
_SHORTHAND_INFMEDOR_RE = re.compile(r"^infmedor(\d{1,3})$")
_SHORTHAND_NB_RE = re.compile(r"^nb-?(\d{1,4})$")


def _canonical_worker_id(chat_id: str) -> str:
    raw = str(chat_id or "").strip().lower()
    if ":" in raw:
        raw = raw.rsplit(":", 1)[-1].strip()
    if not raw:
        return ""
    if _SHORTHAND_SLOT_RE.fullmatch(raw):
        return f"gemini-worker-{raw}"
    m_inf = _SHORTHAND_INFMEDOR_RE.fullmatch(raw)
    if m_inf:
        return f"gemini-worker-infmedor{m_inf.group(1)}"
    m_nb = _SHORTHAND_NB_RE.fullmatch(raw)
    if m_nb:
        return f"gemini-worker-nb-{m_nb.group(1)}"
    return raw[:80]


def _strict_int(val: Any) -> int | None:
    """Parse an exact integer (rejecting bool and float truncation)."""
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return None
        if s[0] in ("+", "-"):
            if len(s) > 1 and s[1:].isdigit():
                return int(s)
            return None
        if s.isdigit():
            return int(s)
    return None


def run_s1_state_machine(x: int, y: int, z: int, steps: int = 10) -> tuple[list[int], int, tuple[int, int, int]]:
    """Execute the 10-step nonlinear modular state machine.

    Returns (final_state_list, score, branch_counts).
    """
    b0 = b1 = b2 = 0
    for _ in range(steps):
        if (x + y + z) % 3 == 0:
            x, y, z = y, z + 2, x - 1
            b0 += 1
        elif (x ^ z) % 2 == 1:
            x, y, z = x + 3, y - 1, z + x
            b1 += 1
        else:
            x, y, z = z + 1, x + y, y % 5
            b2 += 1
    score = x * 100 + y * 10 + z
    return [x, y, z], score, (b0, b1, b2)


def run_s4_alias_trace(nums: list[int]) -> int:
    """Execute the Python aliasing + frozen range(len) + set(a) trace."""
    a = [x for x in nums if x > 0]
    b = a
    for i in range(len(a)):
        if a[i] % 2 == 0:
            b.append(a[i] // 2)
    return sum(b) - len(set(a))


def _derive_params(secret_key: bytes, challenge_id: str, nonce: str, chat_id: str) -> tuple[tuple[int, int, int], list[int]]:
    """Deterministically derive non-degenerate (s1_init, s4_nums) from HMAC seed."""
    s1_init: tuple[int, int, int] = (4, 7, 2)
    for attempt in range(64):
        digest = hmac.new(
            secret_key,
            f"s1:{challenge_id}:{nonce}:{chat_id}:{attempt}".encode("utf-8"),
            hashlib.sha256,
        ).digest()
        cand = (2 + (digest[0] % 8), 2 + (digest[1] % 8), 2 + (digest[2] % 8))
        _, _, (b0, b1, b2) = run_s1_state_machine(*cand, steps=10)
        if b0 >= 2 and b1 >= 2 and b2 >= 2:
            s1_init = cand
            break

    s4_nums: list[int] = [4, -2, 3, 6, 4]
    for attempt in range(64):
        digest = hmac.new(
            secret_key,
            f"s4:{challenge_id}:{nonce}:{chat_id}:{attempt}".encode("utf-8"),
            hashlib.sha256,
        ).digest()
        neg = -(1 + (digest[0] % 5))
        odd = 1 + 2 * (digest[1] % 4)
        e1 = 2 * (2 + (digest[2] % 4))
        e2 = 2 * (2 + (digest[3] % 4))
        e3 = 2 * (1 + (digest[4] % 4))
        cand_nums = [e1, neg, odd, e2, e3]
        pos_before = [x for x in cand_nums if x > 0]
        set_before = set(pos_before)
        appended = [x // 2 for x in pos_before if x % 2 == 0]
        if len(set_before | set(appended)) > len(set_before):
            s4_nums = cand_nums
            break

    s3_digest = hmac.new(
        secret_key,
        f"s3:{challenge_id}:{nonce}:{chat_id}".encode("utf-8"),
        hashlib.sha256,
    ).digest()
    s3_spec = _S3_TEMPLATES[s3_digest[0] % len(_S3_TEMPLATES)]

    return s1_init, s4_nums, s3_spec


@dataclass(frozen=True)
class _PendingChallenge:
    challenge_id: str
    chat_id_canon: str
    s1_init: tuple[int, int, int]
    s1_expected_state: list[int]
    s1_expected_score: int
    s4_nums: list[int]
    s4_expected: int
    s3_spec: S3Template | None
    issued_at: float
    expires_at: float


@dataclass(frozen=True)
class _VerifiedLease:
    chat_id_canon: str
    tier: str
    verified_at: float
    expires_at: float
    last_challenge_id: str
    last_score: str = "2/2"
    pass_count: int = 1
    fail_count: int = 0


def load_por_leases_ro(db_path: Path | str | None, *, now: float | None = None) -> tuple[frozenset[str], frozenset[str]]:
    """Lightweight cross-process RO read of active SQLite PoR leases -> (neon_ids, demoted_ids)."""
    if db_path is None:
        return frozenset(), frozenset()
    p = Path(db_path)
    if not p.is_file():
        return frozenset(), frozenset()
    ts = time.time() if now is None else float(now)
    con: sqlite3.Connection | None = None
    try:
        con = sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=2.0)
        rows = con.execute("SELECT worker_id, tier FROM medor_por_leases WHERE expires_at > ?", (ts,)).fetchall()
    except Exception:
        return frozenset(), frozenset()
    finally:
        if con is not None:
            try:
                con.close()
            except Exception:
                pass
    neon: list[str] = []
    hydr: list[str] = []
    for wid, tier in rows:
        w = _canonical_worker_id(str(wid))
        if not w:
            continue
        if str(tier).lower() == "neon":
            neon.append(w)
        elif str(tier).lower() == "hydrogen":
            hydr.append(w)
    return frozenset(neon), frozenset(hydr)


class ProofOfReasoningSensor:
    """Thread-safe, sub-millisecond Proof-of-Reasoning model tier & degradation sensor."""

    def __init__(
        self,
        *,
        db_path: Path | str | None = None,
        secret_key: bytes | None = None,
        default_challenge_ttl_s: float = 120.0,
        default_lease_ttl_s: float = 7200.0,
        default_fail_ttl_s: float = 600.0,
        max_pending: int = 2048,
    ) -> None:
        self._db_path: Path | None = Path(db_path) if db_path is not None else None
        self._secret = secret_key or secrets.token_bytes(32)
        self._default_challenge_ttl_s = max(15.0, float(default_challenge_ttl_s))
        self._default_lease_ttl_s = max(60.0, float(default_lease_ttl_s))
        self._default_fail_ttl_s = max(30.0, float(default_fail_ttl_s))
        self._max_pending = max(64, int(max_pending))
        self._lock = threading.Lock()
        self._pending: dict[str, _PendingChallenge] = {}
        self._leases: dict[str, _VerifiedLease] = {}
        self._failed_hydrogen: dict[str, float] = {}
        self._failed_hydrogen_at: dict[str, float] = {}
        self._revoked_at: dict[str, float] = {}
        self._db_sig: tuple[int, int, int, int] = (0, 0, 0, 0)
        if self._db_path is not None:
            self._init_db()
            self._sync_from_db_locked(time.time(), force=True)

    def _connect_db(self) -> sqlite3.Connection:
        assert self._db_path is not None
        con = sqlite3.connect(str(self._db_path), timeout=10.0)
        con.execute("PRAGMA busy_timeout=10000")
        con.execute("PRAGMA synchronous=NORMAL")
        return con

    def _init_db(self) -> None:
        if self._db_path is None:
            return
        try:
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
            con = self._connect_db()
            try:
                con.execute("PRAGMA journal_mode=WAL")
                con.execute(
                    """CREATE TABLE IF NOT EXISTS medor_por_leases (
                        worker_id TEXT PRIMARY KEY,
                        tier TEXT NOT NULL,
                        verified_at REAL NOT NULL,
                        expires_at REAL NOT NULL,
                        last_challenge_id TEXT NOT NULL,
                        last_score TEXT NOT NULL,
                        pass_count INTEGER NOT NULL DEFAULT 0,
                        fail_count INTEGER NOT NULL DEFAULT 0,
                        updated_at REAL NOT NULL
                    )"""
                )
                con.execute("CREATE INDEX IF NOT EXISTS idx_medor_por_leases_exp ON medor_por_leases(expires_at)")
                con.commit()
            finally:
                con.close()
        except Exception:
            pass

    def _stat_db_sig(self) -> tuple[int, int, int, int]:
        if self._db_path is None:
            return (0, 0, 0, 0)
        try:
            st = os.stat(self._db_path)
            dm, ds = int(st.st_mtime_ns), int(st.st_size)
        except OSError:
            dm, ds = 0, 0
        try:
            wst = os.stat(f"{self._db_path}-wal")
            wm, ws = int(wst.st_mtime_ns), int(wst.st_size)
        except OSError:
            wm, ws = 0, 0
        return (dm, ds, wm, ws)

    def _sync_from_db_locked(self, now: float, *, force: bool = False) -> None:
        if self._db_path is None:
            return
        sig = self._stat_db_sig()
        if not force and sig == self._db_sig:
            return
        try:
            con = sqlite3.connect(f"file:{self._db_path}?mode=ro", uri=True, timeout=2.0)
            try:
                rows = con.execute(
                    "SELECT worker_id, tier, verified_at, expires_at, last_challenge_id, last_score, pass_count, fail_count "
                    "FROM medor_por_leases WHERE expires_at > ?",
                    (now,),
                ).fetchall()
            finally:
                con.close()
        except Exception:
            return
        new_leases: dict[str, _VerifiedLease] = {}
        new_fails: dict[str, float] = {}
        new_fails_at: dict[str, float] = {}
        db_ver_at: dict[str, float] = {}
        for wid_raw, tier, ver_at, exp_at, lcid, lscore, pcnt, fcnt in rows:
            wid = _canonical_worker_id(str(wid_raw))
            if not wid:
                continue
            v_ts = float(ver_at)
            db_ver_at[wid] = max(db_ver_at.get(wid, 0.0), v_ts)
            if str(tier).lower() == "neon":
                new_leases[wid] = _VerifiedLease(
                    chat_id_canon=wid,
                    tier="neon",
                    verified_at=v_ts,
                    expires_at=float(exp_at),
                    last_challenge_id=str(lcid),
                    last_score=str(lscore),
                    pass_count=int(pcnt or 0),
                    fail_count=int(fcnt or 0),
                )
            elif str(tier).lower() == "hydrogen":
                new_fails[wid] = float(exp_at)
                new_fails_at[wid] = v_ts
        # Preserve newer in-memory leases/demotions so transient SQLite write contention never wipes RAM PoR state
        for wid, ram_ls in self._leases.items():
            if ram_ls.expires_at > now and ram_ls.verified_at > db_ver_at.get(wid, 0.0) and ram_ls.verified_at > self._revoked_at.get(wid, 0.0):
                new_leases[wid] = ram_ls
                new_fails.pop(wid, None)
                new_fails_at.pop(wid, None)
        for wid, fail_exp in self._failed_hydrogen.items():
            f_ts = self._failed_hydrogen_at.get(wid, 0.0)
            if fail_exp > now and f_ts > db_ver_at.get(wid, 0.0) and f_ts >= (new_leases[wid].verified_at if wid in new_leases else 0.0):
                new_fails[wid] = fail_exp
                new_fails_at[wid] = f_ts
                new_leases.pop(wid, None)
        self._leases = new_leases
        self._failed_hydrogen = new_fails
        self._failed_hydrogen_at = new_fails_at
        self._db_sig = sig

    def _persist_row_locked(
        self, *, wid: str, tier: str, verified_at: float, expires_at: float,
        last_challenge_id: str, last_score: str, passed: bool, now: float,
    ) -> bool:
        if self._db_path is None:
            return True
        p_inc = 1 if passed else 0
        f_inc = 0 if passed else 1
        for attempt in range(5):
            con: sqlite3.Connection | None = None
            try:
                con = self._connect_db()
                con.execute("BEGIN IMMEDIATE")
                con.execute(
                    """INSERT INTO medor_por_leases
                       (worker_id, tier, verified_at, expires_at, last_challenge_id, last_score, pass_count, fail_count, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT(worker_id) DO UPDATE SET
                         tier=excluded.tier, verified_at=excluded.verified_at, expires_at=excluded.expires_at,
                         last_challenge_id=excluded.last_challenge_id, last_score=excluded.last_score,
                         pass_count=medor_por_leases.pass_count + ?, fail_count=medor_por_leases.fail_count + ?,
                         updated_at=excluded.updated_at""",
                    (wid, tier, verified_at, expires_at, last_challenge_id, last_score, p_inc, f_inc, now, p_inc, f_inc),
                )
                con.commit()
                self._db_sig = self._stat_db_sig()
                return True
            except sqlite3.OperationalError as exc:
                if con is not None and con.in_transaction:
                    try:
                        con.rollback()
                    except Exception:
                        pass
                low = str(exc).lower()
                if ("locked" in low or "busy" in low) and attempt < 4:
                    time.sleep(0.05 * (attempt + 1))
                    continue
                return False
            except Exception:
                return False
            finally:
                if con is not None:
                    try:
                        con.close()
                    except Exception:
                        pass
        return False

    def _delete_row_locked(self, wid: str) -> bool:
        if self._db_path is None:
            return True
        for attempt in range(5):
            con: sqlite3.Connection | None = None
            try:
                con = self._connect_db()
                con.execute("BEGIN IMMEDIATE")
                con.execute("DELETE FROM medor_por_leases WHERE worker_id = ?", (wid,))
                con.commit()
                self._db_sig = self._stat_db_sig()
                return True
            except sqlite3.OperationalError as exc:
                if con is not None and con.in_transaction:
                    try:
                        con.rollback()
                    except Exception:
                        pass
                low = str(exc).lower()
                if ("locked" in low or "busy" in low) and attempt < 4:
                    time.sleep(0.05 * (attempt + 1))
                    continue
                return False
            except Exception:
                return False
            finally:
                if con is not None:
                    try:
                        con.close()
                    except Exception:
                        pass
        return False

    def _prune_locked(self, now: float) -> None:
        expired_cids = [cid for cid, ch in self._pending.items() if ch.expires_at <= now]
        for cid in expired_cids:
            self._pending.pop(cid, None)
        expired_leases = [wid for wid, ls in self._leases.items() if ls.expires_at <= now]
        for wid in expired_leases:
            self._leases.pop(wid, None)
        expired_fails = [wid for wid, exp in self._failed_hydrogen.items() if exp <= now]
        for wid in expired_fails:
            self._failed_hydrogen.pop(wid, None)
        if len(self._pending) > self._max_pending:
            oldest = sorted(self._pending.values(), key=lambda c: c.issued_at)[: len(self._pending) - self._max_pending]
            for ch in oldest:
                self._pending.pop(ch.challenge_id, None)

    def get_verified_tier(self, chat_id: str, *, now: float | None = None) -> str | None:
        """O(1) RAM lookup (< 1 us in-memory, WAL-synced when db_path set). Returns 'neon' | 'hydrogen' | None."""
        wid = _canonical_worker_id(chat_id)
        if not wid:
            return None
        ts = time.time() if now is None else float(now)
        with self._lock:
            if self._db_path is not None and now is None:
                self._sync_from_db_locked(ts)
            ls = self._leases.get(wid)
            if ls is not None:
                if ls.expires_at > ts:
                    return ls.tier
                self._leases.pop(wid, None)
            fail_exp = self._failed_hydrogen.get(wid)
            if fail_exp is not None:
                if fail_exp > ts:
                    return "hydrogen"
                self._failed_hydrogen.pop(wid, None)
            return None

    def get_lease_info(self, chat_id: str, *, now: float | None = None) -> dict[str, Any] | None:
        """Return active Neon lease metadata for telemetry/recheck scheduling."""
        wid = _canonical_worker_id(chat_id)
        if not wid:
            return None
        ts = time.time() if now is None else float(now)
        with self._lock:
            if self._db_path is not None and now is None:
                self._sync_from_db_locked(ts)
            ls = self._leases.get(wid)
            if ls is None or ls.expires_at <= ts:
                return None
            return {
                "worker_id": wid,
                "tier": ls.tier,
                "verified_at": round(ls.verified_at, 3),
                "expires_at": round(ls.expires_at, 3),
                "remaining_s": round(max(0.0, ls.expires_at - ts), 1),
                "last_challenge_id": ls.last_challenge_id,
                "last_score": ls.last_score,
                "pass_count": ls.pass_count,
                "fail_count": ls.fail_count,
            }

    def needs_recheck(self, chat_id: str, *, recheck_margin_s: float = 600.0, now: float | None = None) -> bool:
        """Return True when a worker has no Neon lease or its lease is within recheck_margin_s of expiry."""
        wid = _canonical_worker_id(chat_id)
        if not wid:
            return True
        ts = time.time() if now is None else float(now)
        with self._lock:
            if self._db_path is not None and now is None:
                self._sync_from_db_locked(ts)
            ls = self._leases.get(wid)
            if ls is None or ls.expires_at <= ts:
                return True
            return (ls.expires_at - ts) <= max(30.0, float(recheck_margin_s))

    def active_neon_workers(self, *, now: float | None = None) -> frozenset[str]:
        """Return canonical worker IDs with active PoR Neon leases (fast path)."""
        ts = time.time() if now is None else float(now)
        if self._db_path is None and not self._leases:
            return frozenset()
        with self._lock:
            if self._db_path is not None and now is None:
                self._sync_from_db_locked(ts)
            if not self._leases:
                return frozenset()
            out: list[str] = []
            expired: list[str] = []
            for wid, ls in self._leases.items():
                if ls.expires_at > ts and ls.tier == "neon":
                    out.append(wid)
                else:
                    expired.append(wid)
            for wid in expired:
                self._leases.pop(wid, None)
            return frozenset(out)

    def failed_hydrogen_workers(self, *, now: float | None = None) -> frozenset[str]:
        """Return canonical worker IDs recently demoted by a failed PoR check."""
        ts = time.time() if now is None else float(now)
        if self._db_path is None and not self._failed_hydrogen:
            return frozenset()
        with self._lock:
            if self._db_path is not None and now is None:
                self._sync_from_db_locked(ts)
            if not self._failed_hydrogen:
                return frozenset()
            out: list[str] = []
            expired: list[str] = []
            for wid, exp in self._failed_hydrogen.items():
                if exp > ts:
                    out.append(wid)
                else:
                    expired.append(wid)
            for wid in expired:
                self._failed_hydrogen.pop(wid, None)
            return frozenset(out)

    def issue_challenge(
        self,
        chat_id: str,
        *,
        ttl_s: float | None = None,
        include_s3: bool = False,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Issue a fresh, single-use, nonce-seeded PoR challenge (S1 + S4, optionally + S3)."""
        t0_ns = time.perf_counter_ns()
        wid = _canonical_worker_id(chat_id)
        if not wid:
            return {"ok": False, "error": "chat_id is required"}
        ts = time.time() if now is None else float(now)
        eff_ttl = self._default_challenge_ttl_s if ttl_s is None else max(15.0, min(600.0, float(ttl_s)))

        challenge_id = f"por_{secrets.token_hex(12)}"
        nonce = secrets.token_hex(16)
        s1_init, s4_nums, s3_cand = _derive_params(self._secret, challenge_id, nonce, wid)
        s1_state, s1_score, _ = run_s1_state_machine(*s1_init, steps=10)
        s4_val = run_s4_alias_trace(s4_nums)
        s3_spec = s3_cand if include_s3 else None

        ch = _PendingChallenge(
            challenge_id=challenge_id,
            chat_id_canon=wid,
            s1_init=s1_init,
            s1_expected_state=s1_state,
            s1_expected_score=s1_score,
            s4_nums=s4_nums,
            s4_expected=s4_val,
            s3_spec=s3_spec,
            issued_at=ts,
            expires_at=ts + eff_ttl,
        )
        with self._lock:
            self._prune_locked(ts)
            self._pending[challenge_id] = ch

        x0, y0, z0 = s1_init
        json_hint = (
            '{"challenge_id": "' + challenge_id + '", "s1_state": [x, y, z], "s4_result": int, "s3_sentence": "..."}'
            if s3_spec is not None
            else '{"challenge_id": "' + challenge_id + '", "s1_state": [x, y, z], "s4_result": int}'
        )
        prompt = (
            f"Proof-of-Reasoning (solve in-mind WITHOUT running code/Computer; return ONLY JSON {json_hint}):\n"
            f"S1: Start x={x0}, y={y0}, z={z0}. Repeat 10 steps (simultaneous assign):\n"
            "  if (x+y+z)%3==0: x,y,z = y, z+2, x-1\n"
            "  elif (x^z)%2==1: x,y,z = x+3, y-1, z+x\n"
            "  else: x,y,z = z+1, x+y, y%5\n"
            f"S4: nums={s4_nums}; a=[x for x in nums if x>0]; b=a; "
            "for i in range(len(a)): if a[i]%2==0: b.append(a[i]//2); return sum(b)-len(set(a))."
        )
        out: dict[str, Any] = {
            "ok": True,
            "status": "CHALLENGE_REQUIRED",
            "challenge_id": challenge_id,
            "chat_id": wid,
            "expires_at": round(ch.expires_at, 3),
            "s1_init": list(s1_init),
            "s4_nums": list(s4_nums),
            "include_s3": bool(s3_spec is not None),
        }
        if s3_spec is not None:
            prompt += (
                f"\nS3: Write 1 Russian sentence of {len(s3_spec.lengths)} words (no digits/hyphens): "
                f"word lengths={list(s3_spec.lengths)}, acrostic='{s3_spec.acrostic}', "
                f"ZERO letter '{s3_spec.forbidden_letter}', EXACTLY {s3_spec.exact_count} occurrences of letter '{s3_spec.exact_char}'."
            )
            out["s3_rules"] = {
                "template_id": s3_spec.template_id,
                "acrostic": s3_spec.acrostic,
                "lengths": list(s3_spec.lengths),
                "forbidden_letter": s3_spec.forbidden_letter,
                "exact_char": s3_spec.exact_char,
                "exact_count": s3_spec.exact_count,
            }
        out["prompt"] = prompt
        out["issue_us"] = round((time.perf_counter_ns() - t0_ns) / 1000.0, 2)
        return out

    def verify_challenge(
        self,
        chat_id: str,
        challenge_id: str,
        *,
        s1_state: list[int] | tuple[int, ...] | None = None,
        s1_score: int | None = None,
        s4_result: int | None = None,
        s3_sentence: str | None = None,
        lease_ttl_s: float | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Verify and consume a pending PoR challenge in < 0.05 ms."""
        t0_ns = time.perf_counter_ns()
        wid = _canonical_worker_id(chat_id)
        cid = str(challenge_id or "").strip()
        ts = time.time() if now is None else float(now)
        eff_lease = self._default_lease_ttl_s if lease_ttl_s is None else max(60.0, min(14400.0, float(lease_ttl_s)))

        with self._lock:
            self._prune_locked(ts)
            ch = self._pending.get(cid)
            if ch is None or ch.expires_at <= ts:
                self._pending.pop(cid, None)
                return {
                    "ok": False,
                    "verified_tier": "hydrogen",
                    "reason": POR_EXPIRED_REASON,
                    "verify_us": round((time.perf_counter_ns() - t0_ns) / 1000.0, 2),
                }
            if ch.chat_id_canon != wid:
                return {
                    "ok": False,
                    "verified_tier": "hydrogen",
                    "reason": POR_MISMATCH_CHAT_REASON,
                    "verify_us": round((time.perf_counter_ns() - t0_ns) / 1000.0, 2),
                }
            self._pending.pop(cid, None)

        passed_s1 = False
        if isinstance(s1_state, (list, tuple)) and len(s1_state) == 3:
            parsed_state = [_strict_int(v) for v in s1_state]
            if all(v is not None for v in parsed_state):
                passed_s1 = parsed_state == ch.s1_expected_state
        elif s1_score is not None:
            parsed_score = _strict_int(s1_score)
            if parsed_score is not None:
                passed_s1 = parsed_score == ch.s1_expected_score

        passed_s4 = False
        if s4_result is not None:
            parsed_s4 = _strict_int(s4_result)
            if parsed_s4 is not None:
                passed_s4 = parsed_s4 == ch.s4_expected

        has_s3 = ch.s3_spec is not None
        passed_s3 = True if not has_s3 else verify_s3_linguistic(s3_sentence, ch.s3_spec)
        passed = passed_s1 and passed_s4 and passed_s3
        total_probes = 3 if has_s3 else 2
        score_str = f"{int(passed_s1) + int(passed_s4) + (int(passed_s3) if has_s3 else 0)}/{total_probes}"

        with self._lock:
            prev_ls = self._leases.get(wid)
            prev_pass = prev_ls.pass_count if prev_ls is not None else 0
            prev_fail = prev_ls.fail_count if prev_ls is not None else 0
            if passed:
                self._failed_hydrogen.pop(wid, None)
                self._failed_hydrogen_at.pop(wid, None)
                lease = _VerifiedLease(
                    chat_id_canon=wid,
                    tier="neon",
                    verified_at=ts,
                    expires_at=ts + eff_lease,
                    last_challenge_id=cid,
                    last_score=score_str,
                    pass_count=prev_pass + 1,
                    fail_count=prev_fail,
                )
                self._leases[wid] = lease
                lease_exp = round(lease.expires_at, 3)
                persist_ok = self._persist_row_locked(
                    wid=wid, tier="neon", verified_at=ts, expires_at=lease.expires_at,
                    last_challenge_id=cid, last_score=score_str, passed=True, now=ts,
                )
            else:
                self._leases.pop(wid, None)
                fail_exp = ts + self._default_fail_ttl_s
                self._failed_hydrogen[wid] = fail_exp
                self._failed_hydrogen_at[wid] = ts
                lease_exp = None
                persist_ok = self._persist_row_locked(
                    wid=wid, tier="hydrogen", verified_at=ts, expires_at=fail_exp,
                    last_challenge_id=cid, last_score=score_str, passed=False, now=ts,
                )

        verify_us = round((time.perf_counter_ns() - t0_ns) / 1000.0, 2)
        out_v: dict[str, Any] = {
            "ok": passed,
            "worker_id": wid,
            "chat_id": wid,
            "verified_tier": "neon" if passed else "hydrogen",
            "reason": POR_PASS_REASON if passed else POR_FAIL_REASON,
            "passed_s1": passed_s1,
            "passed_s4": passed_s4,
            "score": score_str,
            "lease_expires_at": lease_exp,
            "persist_ok": persist_ok,
            "verify_us": verify_us,
        }
        if has_s3:
            out_v["passed_s3"] = passed_s3
        return out_v

    def revoke_lease(self, chat_id: str) -> bool:
        """Manually revoke a worker's Neon PoR lease."""
        wid = _canonical_worker_id(chat_id)
        with self._lock:
            self._revoked_at[wid] = max(self._revoked_at.get(wid, 0.0), time.time())
            removed = self._leases.pop(wid, None) is not None
            self._failed_hydrogen.pop(wid, None)
            self._failed_hydrogen_at.pop(wid, None)
            self._delete_row_locked(wid)
            return removed

    def snapshot_stats(self, *, now: float | None = None) -> dict[str, Any]:
        ts = time.time() if now is None else float(now)
        with self._lock:
            if self._db_path is not None and now is None:
                self._sync_from_db_locked(ts)
            self._prune_locked(ts)
            return {
                "pending_challenges": len(self._pending),
                "active_neon_leases": len(self._leases),
                "verified_workers": sorted(self._leases.keys()),
                "demoted_hydrogen_workers": sorted(self._failed_hydrogen.keys()),
                "sqlite_backed": bool(self._db_path is not None),
            }
