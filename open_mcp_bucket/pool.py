"""Durable SQLite WAL worker-pool orchestrator ("Infinite Bucket").

Implements:
- Task dispatch, time-bounded lease claim, heartbeat renewal, stale-lease reclamation
- Shift handoff lifecycle (ONLINE -> SHIFT_HANDOFF -> ONLINE)
- Hash-chained append-only audit ledger with contiguous sequence & hash verification
- Atomic, ownership-first SHA-256 verified Pointer-Reply contract
- Constant-time Proof-of-Read (PoR) challenge issuance and bounded verification store
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .security import constant_time_eq, is_safe_path_within, sha256_text

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_MAX_POR_CHALLENGES = 1024


def _validate_id(value: str, label: str) -> str:
    s = str(value or "").strip()
    if not _SAFE_ID_RE.fullmatch(s):
        raise ValueError(f"Invalid {label} identifier.")
    return s


@dataclass(frozen=True)
class PorChallenge:
    challenge_id: str
    worker_id: str
    nonce: str
    expected_sha256: str
    expires_at: float


class WorkerPool:
    """Thread-safe and multi-process-safe durable SQLite WAL queue & lease coordinator."""

    def __init__(self, db_path: str | Path, reply_dir: str | Path | None = None) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.reply_dir = Path(reply_dir) if reply_dir else self.db_path.parent / "replies"
        self.reply_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._task_cond = threading.Condition()
        self._por_challenges: dict[str, PorChallenge] = {}
        self._init_schema()

    @contextlib.contextmanager
    def _connect(self, immediate: bool = False) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000")
        try:
            if immediate:
                conn.execute("BEGIN IMMEDIATE")
            yield conn
            if conn.in_transaction:
                conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._lock, self._connect(immediate=False) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS workers (
                    worker_id TEXT PRIMARY KEY,
                    vendor TEXT NOT NULL,
                    state TEXT NOT NULL DEFAULT 'ONLINE',
                    tasks_completed INTEGER NOT NULL DEFAULT 0,
                    last_seen_at REAL NOT NULL,
                    shift_id TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS tasks (
                    task_id TEXT PRIMARY KEY,
                    topic TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    owner_worker TEXT,
                    lease_expires_at REAL,
                    reply_path TEXT,
                    reply_sha256 TEXT,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    max_attempts INTEGER NOT NULL DEFAULT 3,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ledger (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    actor TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );
                """
            )

    def _append_ledger(self, conn: sqlite3.Connection, actor: str, event_type: str, summary: str) -> int:
        row = conn.execute("SELECT entry_hash FROM ledger ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = row["entry_hash"] if row else "GENESIS"
        ts = time.time()
        raw = f"{prev_hash}|{ts:.6f}|{actor}|{event_type}|{summary}"
        entry_hash = sha256_text(raw)
        cur = conn.execute(
            "INSERT INTO ledger (ts, actor, event_type, summary, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?)",
            (ts, actor, event_type, summary, prev_hash, entry_hash),
        )
        return int(cur.lastrowid)

    def verify_ledger_chain(self) -> tuple[bool, int, str | None]:
        """Verify entire hash chain and contiguous sequence numbering in ledger table."""
        with self._lock, self._connect(immediate=False) as conn:
            rows = conn.execute("SELECT * FROM ledger ORDER BY seq ASC").fetchall()
        expected_prev = "GENESIS"
        expected_seq = 1
        for r in rows:
            if int(r["seq"]) != expected_seq:
                return False, int(r["seq"]), "seq_gap_detected"
            if r["prev_hash"] != expected_prev:
                return False, int(r["seq"]), "prev_hash_mismatch"
            raw = f"{r['prev_hash']}|{r['ts']:.6f}|{r['actor']}|{r['event_type']}|{r['summary']}"
            if not constant_time_eq(sha256_text(raw), str(r["entry_hash"])):
                return False, int(r["seq"]), "entry_hash_mismatch"
            expected_prev = str(r["entry_hash"])
            expected_seq += 1
        return True, len(rows), None

    def register_worker(self, worker_id: str, vendor: str = "generic") -> dict[str, Any]:
        wid = _validate_id(worker_id, "worker_id")
        vname = _validate_id(vendor, "vendor")
        now = time.time()
        shift_id = f"sh_{secrets.token_hex(6)}"
        with self._lock, self._connect(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO workers (worker_id, vendor, state, tasks_completed, last_seen_at, shift_id)
                VALUES (?, ?, 'ONLINE', 0, ?, ?)
                ON CONFLICT(worker_id) DO UPDATE SET
                    vendor = excluded.vendor,
                    state = 'ONLINE',
                    last_seen_at = excluded.last_seen_at
                """,
                (wid, vname, now, shift_id),
            )
            seq = self._append_ledger(conn, wid, "worker.register", f"vendor={vname}")
        return {"ok": True, "worker_id": wid, "state": "ONLINE", "state_epoch": seq}

    def mark_shift_handoff(self, worker_id: str, reason: str = "turn_budget_reached") -> dict[str, Any]:
        wid = _validate_id(worker_id, "worker_id")
        clean_reason = str(reason or "turn_budget_reached")[:128]
        with self._lock, self._connect(immediate=True) as conn:
            conn.execute(
                "UPDATE workers SET state = 'SHIFT_HANDOFF', last_seen_at = ? WHERE worker_id = ?",
                (time.time(), wid),
            )
            seq = self._append_ledger(conn, wid, "worker.handoff", clean_reason)
        return {"ok": True, "worker_id": wid, "state": "SHIFT_HANDOFF", "state_epoch": seq}

    def dispatch_task(
        self,
        topic: str,
        payload: dict[str, Any],
        actor: str = "arbiter",
        task_id: str | None = None,
        max_attempts: int = 3,
    ) -> dict[str, Any]:
        tid = _validate_id(task_id, "task_id") if task_id else f"tsk_{secrets.token_hex(8)}"
        tname = _validate_id(topic, "topic")
        act = _validate_id(actor, "actor")
        now = time.time()
        body = json.dumps(payload, ensure_ascii=False, sort_keys=True)
        with self._lock, self._connect(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO tasks (task_id, topic, payload_json, status, max_attempts, created_at, updated_at)
                VALUES (?, ?, ?, 'pending', ?, ?, ?)
                """,
                (tid, tname, body, max(1, int(max_attempts)), now, now),
            )
            seq = self._append_ledger(conn, act, "task.dispatch", f"task_id={tid} topic={tname}")
        with self._task_cond:
            self._task_cond.notify_all()
        return {"ok": True, "task_id": tid, "topic": tname, "state_epoch": seq}

    def reclaim_expired_leases(self) -> int:
        """Atomically release tasks whose worker lease expired without completion."""
        now = time.time()
        with self._lock, self._connect(immediate=True) as conn:
            rows = conn.execute(
                "SELECT task_id, attempts, max_attempts FROM tasks WHERE status = 'claimed' AND lease_expires_at < ?",
                (now,),
            ).fetchall()
            reclaimed = 0
            for r in rows:
                next_status = "failed" if int(r["attempts"]) >= int(r["max_attempts"]) else "pending"
                cur = conn.execute(
                    "UPDATE tasks SET status = ?, owner_worker = NULL, lease_expires_at = NULL, updated_at = ? WHERE task_id = ? AND status = 'claimed'",
                    (next_status, now, r["task_id"]),
                )
                if cur.rowcount == 1:
                    self._append_ledger(conn, "scheduler", "task.reclaim", f"task_id={r['task_id']} status={next_status}")
                    reclaimed += 1
        return reclaimed

    def claim_next_task(self, worker_id: str, lease_s: int = 120, topic: str | None = None) -> dict[str, Any] | None:
        """Atomically claim the oldest pending task (FIFO) with a time-bounded lease."""
        wid = _validate_id(worker_id, "worker_id")
        tname = _validate_id(topic, "topic") if topic else None
        self.reclaim_expired_leases()
        now = time.time()
        exp = now + min(3600, max(10, int(lease_s)))
        with self._lock, self._connect(immediate=True) as conn:
            conn.execute(
                "UPDATE workers SET state = 'ONLINE', last_seen_at = ? WHERE worker_id = ?",
                (now, wid),
            )
            if tname:
                row = conn.execute(
                    "SELECT * FROM tasks WHERE status = 'pending' AND topic = ? ORDER BY created_at ASC LIMIT 1",
                    (tname,),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM tasks WHERE status = 'pending' ORDER BY created_at ASC LIMIT 1"
                ).fetchone()
            if row is None:
                return None
            cur = conn.execute(
                """
                UPDATE tasks
                SET status = 'claimed', owner_worker = ?, lease_expires_at = ?, attempts = attempts + 1, updated_at = ?
                WHERE task_id = ? AND status = 'pending'
                """,
                (wid, exp, now, row["task_id"]),
            )
            if cur.rowcount != 1:
                return None
            seq = self._append_ledger(conn, wid, "task.claim", f"task_id={row['task_id']}")
        return {
            "task_id": row["task_id"],
            "topic": row["topic"],
            "payload": json.loads(row["payload_json"]),
            "lease_expires_at": exp,
            "attempts": int(row["attempts"]) + 1,
            "state_epoch": seq,
        }

    def heartbeat(self, task_id: str, worker_id: str, extend_s: int = 120) -> bool:
        tid = _validate_id(task_id, "task_id")
        wid = _validate_id(worker_id, "worker_id")
        now = time.time()
        new_exp = now + min(3600, max(10, int(extend_s)))
        with self._lock, self._connect(immediate=True) as conn:
            cur = conn.execute(
                "UPDATE tasks SET lease_expires_at = ?, updated_at = ? WHERE task_id = ? AND owner_worker = ? AND status = 'claimed' AND lease_expires_at >= ?",
                (new_exp, now, tid, wid, now),
            )
            conn.execute("UPDATE workers SET last_seen_at = ? WHERE worker_id = ?", (now, wid))
            return cur.rowcount == 1

    def submit_pointer_reply(self, task_id: str, worker_id: str, content: str) -> dict[str, Any]:
        """Verify active ownership first, then atomically persist SHA-256 verified Pointer-Reply."""
        tid = _validate_id(task_id, "task_id")
        wid = _validate_id(worker_id, "worker_id")
        target = self.reply_dir / f"{tid}_{wid}.md"
        if not is_safe_path_within(self.reply_dir, target):
            raise ValueError("Unsafe reply path rejected.")
        digest = sha256_text(content)
        tmp_path = self.reply_dir / f".{tid}_{wid}_{secrets.token_hex(4)}.tmp"
        now = time.time()

        with self._lock, self._connect(immediate=True) as conn:
            cur = conn.execute(
                """
                UPDATE tasks
                SET status = 'done', reply_path = ?, reply_sha256 = ?, lease_expires_at = NULL, updated_at = ?
                WHERE task_id = ? AND owner_worker = ? AND status = 'claimed' AND lease_expires_at >= ?
                """,
                (str(target), digest, now, tid, wid, now),
            )
            if cur.rowcount != 1:
                raise ValueError("Task is not actively claimed by this worker.")
            try:
                tmp_path.write_text(content, encoding="utf-8")
                actual = sha256_text(tmp_path.read_text(encoding="utf-8"))
                if not constant_time_eq(actual, digest):
                    raise RuntimeError("Pointer-Reply SHA-256 verification failed.")
                os.replace(tmp_path, target)
            except Exception:
                if tmp_path.exists():
                    tmp_path.unlink(missing_ok=True)
                raise
            conn.execute(
                "UPDATE workers SET tasks_completed = tasks_completed + 1, last_seen_at = ? WHERE worker_id = ?",
                (now, wid),
            )
            seq = self._append_ledger(conn, wid, "task.done", f"task_id={tid} sha256={digest[:12]}")
        return {
            "ok": True,
            "task_id": tid,
            "reply_path": str(target),
            "reply_sha256": digest,
            "state_epoch": seq,
        }

    def _prune_por_locked(self, now: float) -> None:
        expired = [k for k, v in self._por_challenges.items() if now > v.expires_at]
        for k in expired:
            self._por_challenges.pop(k, None)
        if len(self._por_challenges) >= _MAX_POR_CHALLENGES:
            oldest = sorted(self._por_challenges.items(), key=lambda kv: kv[1].expires_at)
            for k, _ in oldest[: len(self._por_challenges) - _MAX_POR_CHALLENGES + 1]:
                self._por_challenges.pop(k, None)

    def issue_por_challenge(self, worker_id: str, reference_text: str, ttl_s: int = 120) -> PorChallenge:
        """Issue a Proof-of-Read challenge binding a random nonce to reference content."""
        wid = _validate_id(worker_id, "worker_id")
        cid = f"por_{secrets.token_hex(6)}"
        nonce = secrets.token_hex(4)
        expected = sha256_text(f"{nonce}:{reference_text.strip()}")
        now = time.time()
        ch = PorChallenge(
            challenge_id=cid,
            worker_id=wid,
            nonce=nonce,
            expected_sha256=expected,
            expires_at=now + min(3600, max(10, int(ttl_s))),
        )
        with self._lock:
            self._prune_por_locked(now)
            self._por_challenges[cid] = ch
        return ch

    def verify_por_response(self, challenge_id: str, worker_id: str, response_sha256: str) -> dict[str, Any]:
        if not isinstance(challenge_id, str) or not challenge_id.strip():
            return {"ok": False, "reason": "invalid_challenge_id"}
        wid = _validate_id(worker_id, "worker_id")
        now = time.time()
        with self._lock:
            ch = self._por_challenges.get(challenge_id)
            if ch is None:
                self._prune_por_locked(now)
                return {"ok": False, "reason": "challenge_not_found"}
            if ch.worker_id != wid:
                return {"ok": False, "reason": "worker_mismatch"}
            self._por_challenges.pop(challenge_id, None)
            self._prune_por_locked(now)
        if now > ch.expires_at:
            return {"ok": False, "reason": "challenge_expired"}
        ok = constant_time_eq(str(response_sha256 or "").strip().lower(), ch.expected_sha256.lower())
        return {"ok": ok, "reason": "verified" if ok else "digest_mismatch"}

    def status(self) -> dict[str, Any]:
        with self._lock, self._connect(immediate=False) as conn:
            workers = [dict(r) for r in conn.execute("SELECT * FROM workers ORDER BY tasks_completed ASC, worker_id ASC").fetchall()]
            counts = {
                r["status"]: int(r["cnt"])
                for r in conn.execute("SELECT status, COUNT(*) AS cnt FROM tasks GROUP BY status").fetchall()
            }
            epoch_row = conn.execute("SELECT MAX(seq) AS max_seq FROM ledger").fetchone()
        return {
            "state_epoch": int(epoch_row["max_seq"] or 0),
            "workers_online": sum(1 for w in workers if w["state"] == "ONLINE"),
            "workers_handoff": sum(1 for w in workers if w["state"] == "SHIFT_HANDOFF"),
            "tasks": counts,
            "workers": workers,
        }

    def wait_for_task(
        self,
        worker_id: str,
        timeout_s: float = 25.0,
        topic: str | None = None,
        lease_s: int = 120,
    ) -> dict[str, Any]:
        """Blocking long-poll (medor_wait parity) that wakes immediately on dispatch."""
        wid = _validate_id(worker_id, "worker_id")
        wait_budget = min(55.0, max(0.05, float(timeout_s)))
        deadline = time.monotonic() + wait_budget
        started = time.monotonic()
        while True:
            claimed = self.claim_next_task(worker_id=wid, lease_s=lease_s, topic=topic)
            if claimed is not None:
                return {
                    "ok": True,
                    "woke": True,
                    "waited_s": round(time.monotonic() - started, 4),
                    "task": claimed,
                }
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                return {
                    "ok": True,
                    "woke": False,
                    "waited_s": round(time.monotonic() - started, 4),
                    "task": None,
                }
            with self._task_cond:
                self._task_cond.wait(timeout=min(remaining, 1.0))

