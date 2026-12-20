"""Secure job and event bus for RSI Stage B (Hardened Spec v4, Wave B1)."""
from __future__ import annotations

import base64, errno, hashlib, json, os, random, re, threading, time, uuid
from pathlib import Path
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .win_file_lock import DEFAULT_LOCK_PATH, WinFileLock
from .v5_security_ratchet import (
    RSI_DOMAIN_SEP_PREFIX,
    RSI_PROTO_VERSION_V5,
    TaintLevel,
    UntrustedTaintError,
    compute_ndjson_merkle_root,
    win32_replace_write_through,
)

DEFAULT_BUS_DIR = Path("./.open-mcp-bucket/rsi_bus")
ED25519_BACKEND = "cryptography.hazmat.primitives.asymmetric.ed25519"
_SERVICE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_WIN_RETRY = frozenset({5, 32})
_NL = chr(10)


class RsiBusError(Exception): pass
class InvalidJobError(RsiBusError): pass
class InvalidSignatureError(RsiBusError): pass
class JobExpiredError(RsiBusError): pass
class SequenceReplayError(RsiBusError): pass
class StaleLeaseEpochError(RsiBusError): pass
class ProtocolDowngradeError(RsiBusError): pass


def _is_retryable(exc: OSError) -> bool:
    return (
        getattr(exc, "winerror", None) in _WIN_RETRY
        or isinstance(exc, PermissionError)
        or exc.errno in (errno.EACCES, errno.EPERM)
    )


def atomic_write_bytes(
    path: str | Path,
    data: bytes,
    *,
    max_retries: int = 8,
    base_delay_s: float = 0.015,
    max_delay_s: float = 0.4,
    replace_fn: Callable[[str | Path, str | Path], None] | None = None,
) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    replacer = replace_fn or win32_replace_write_through
    tmp = target.parent / f".{target.name}.tmp.{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex[:8]}"
    try:
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        attempt = 0
        while True:
            try:
                replacer(tmp, target)
                return
            except OSError as exc:
                if not _is_retryable(exc) or attempt >= max_retries:
                    raise
                time.sleep(min(max_delay_s, base_delay_s * (2 ** attempt)) * (0.5 + random.random() * 0.5))
                attempt += 1
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def atomic_write_json(path: str | Path, payload: Any, **kwargs: Any) -> None:
    raw = (json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + _NL).encode("utf-8")
    atomic_write_bytes(path, raw, **kwargs)


def canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    clean = {k: v for k, v in obj.items() if k != "signature"}
    return json.dumps(clean, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _signing_bytes(obj: dict[str, Any]) -> bytes:
    body = canonical_json_bytes(obj)
    if int(obj.get("proto_ver", 4)) >= RSI_PROTO_VERSION_V5:
        domain = f"{RSI_DOMAIN_SEP_PREFIX}|job|rsi_bus|".encode("ascii")
        return domain + body
    return body


def generate_ed25519_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    priv = Ed25519PrivateKey.generate()
    return priv, priv.public_key()


def public_key_id(pub: Ed25519PublicKey) -> str:
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def sign_job(job: dict[str, Any], priv: Ed25519PrivateKey, *, proto_ver: int = RSI_PROTO_VERSION_V5) -> dict[str, Any]:
    env = dict(job)
    env.setdefault("proto_ver", int(proto_ver))
    env["sig_alg"] = "ed25519"
    env["key_id"] = public_key_id(priv.public_key())
    env.pop("signature", None)
    env["signature"] = base64.b64encode(priv.sign(_signing_bytes(env))).decode("ascii")
    return env


def verify_job(
    job: dict[str, Any],
    pub: Ed25519PublicKey,
    *,
    now: float | None = None,
    min_seq: int | None = None,
    current_lease_epoch: int | None = None,
    min_proto_ver: int = 4,
) -> dict[str, Any]:
    if not isinstance(job, dict):
        raise InvalidJobError("job must be dict")
    for k in ("job_id", "seq", "exp", "commit_sha", "lease_epoch", "signature"):
        if k not in job:
            raise InvalidJobError(f"missing field: {k}")
    if job.get("sig_alg") != "ed25519":
        raise InvalidSignatureError("unsupported sig_alg")
    pver = job.get("proto_ver", 4)
    if not isinstance(pver, int) or isinstance(pver, bool) or pver < int(min_proto_ver):
        raise ProtocolDowngradeError(f"proto_ver {pver} < required {min_proto_ver}")
    seq, exp, ep = job["seq"], job["exp"], job["lease_epoch"]
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
        raise InvalidJobError("seq must be positive int")
    if not isinstance(exp, (int, float)) or isinstance(exp, bool):
        raise InvalidJobError("exp must be numeric")
    if not isinstance(job["commit_sha"], str) or not job["commit_sha"].strip():
        raise InvalidJobError("commit_sha must be non-empty str")
    if not isinstance(ep, int) or isinstance(ep, bool) or ep < 1:
        raise InvalidJobError("lease_epoch must be positive int")
    try:
        sig = base64.b64decode(str(job["signature"]).encode("ascii"), validate=True)
        pub.verify(sig, _signing_bytes(job))
    except (InvalidSignature, ValueError) as exc:
        raise InvalidSignatureError("Ed25519 verification failed") from exc
    ts = time.time() if now is None else float(now)
    if ts > float(exp):
        raise JobExpiredError(f"job {job['job_id']} expired")
    if min_seq is not None and seq <= min_seq:
        raise SequenceReplayError(f"seq {seq} <= {min_seq}")
    if current_lease_epoch is not None and ep < current_lease_epoch:
        raise StaleLeaseEpochError(f"lease_epoch {ep} < {current_lease_epoch}")
    return job


class RsiBus:
    """Protected file-backed job queue and append-only NDJSON event bus."""

    def __init__(self, bus_dir: str | Path = DEFAULT_BUS_DIR, *, lock_path: str | Path = DEFAULT_LOCK_PATH, lock_timeout_s: float = 10.0) -> None:
        self.bus_dir = Path(bus_dir)
        self.jobs_dir = self.bus_dir / "jobs"
        self.results_dir = self.bus_dir / "results"
        self.meta_path = self.bus_dir / "bus_meta.json"
        self.lock_path = Path(lock_path)
        self.lock_timeout_s = float(lock_timeout_s)
        self.jobs_dir.mkdir(parents=True, exist_ok=True)
        self.results_dir.mkdir(parents=True, exist_ok=True)

    def _lock(self) -> WinFileLock:
        return WinFileLock(self.lock_path, timeout_s=self.lock_timeout_s)

    def _read_meta(self) -> dict[str, Any]:
        if not self.meta_path.exists():
            return {"schema_version": "1.0", "last_published_seq": 0, "last_consumed_seq": 0, "current_lease_epoch": 1, "updated_at": time.time()}
        return json.loads(self.meta_path.read_text(encoding="utf-8"))

    def _write_meta(self, meta: dict[str, Any]) -> None:
        meta["updated_at"] = time.time()
        atomic_write_json(self.meta_path, meta)

    def get_meta(self) -> dict[str, Any]:
        with self._lock():
            return self._read_meta()

    def advance_lease_epoch(self, new_epoch: int | None = None) -> int:
        with self._lock():
            meta = self._read_meta()
            cur = int(meta.get("current_lease_epoch", 1))
            target = cur + 1 if new_epoch is None else int(new_epoch)
            if target <= cur:
                raise StaleLeaseEpochError(f"new_epoch {target} <= {cur}")
            meta["current_lease_epoch"] = target
            self._write_meta(meta)
            self._append_ndjson_unlocked("rsi_bus", {"event": "lease_epoch_advanced", "ts_utc": time.time(), "previous_epoch": cur, "current_lease_epoch": target})
            return target

    def _events_path(self, service: str) -> Path:
        if not _SERVICE_RE.match(service):
            raise ValueError(f"invalid service: {service!r}")
        return self.bus_dir / f"events.{service}.ndjson"

    def _append_ndjson_unlocked(self, service: str, record: dict[str, Any], *, max_retries: int = 8) -> Path:
        path = self._events_path(service)
        path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + _NL
        attempt = 0
        while True:
            try:
                with open(path, "a", encoding="utf-8", newline=_NL) as fh:
                    fh.write(line)
                    fh.flush()
                    os.fsync(fh.fileno())
                return path
            except OSError as exc:
                if not _is_retryable(exc) or attempt >= max_retries:
                    raise
                time.sleep(min(0.4, 0.015 * (2 ** attempt)) * (0.5 + random.random() * 0.5))
                attempt += 1

    def append_ndjson(self, service: str, record: dict[str, Any]) -> Path:
        with self._lock():
            return self._append_ndjson_unlocked(service, record)

    def read_events(self, service: str) -> list[dict[str, Any]]:
        path = self._events_path(service)
        if not path.exists():
            return []
        return [json.loads(s) for s in path.read_text(encoding="utf-8").splitlines() if s.strip()]

    def publish_job(self, *, signing_key: Ed25519PrivateKey, commit_sha: str, payload: dict[str, Any], ttl_s: float = 900.0, job_id: str | None = None, seq: int | None = None, lease_epoch: int | None = None, now: float | None = None) -> tuple[Path, dict[str, Any]]:
        ts = time.time() if now is None else float(now)
        with self._lock():
            meta = self._read_meta()
            last_seq = int(meta.get("last_published_seq", 0))
            eff_seq = last_seq + 1 if seq is None else int(seq)
            if eff_seq <= last_seq:
                raise SequenceReplayError(f"publish seq {eff_seq} <= {last_seq}")
            cur_ep = int(meta.get("current_lease_epoch", 1))
            eff_ep = cur_ep if lease_epoch is None else int(lease_epoch)
            if eff_ep < cur_ep:
                raise StaleLeaseEpochError(f"publish lease_epoch {eff_ep} < {cur_ep}")
            if eff_ep > cur_ep:
                meta["current_lease_epoch"] = eff_ep
            jid = job_id or f"job-{uuid.uuid4().hex[:12]}"
            signed = sign_job({"job_id": jid, "seq": eff_seq, "created_at": ts, "exp": ts + float(ttl_s), "commit_sha": commit_sha, "lease_epoch": eff_ep, "payload": payload}, signing_key)
            jp = self.jobs_dir / f"{eff_seq:08d}_{jid}.json"
            atomic_write_json(jp, signed)
            meta["last_published_seq"] = eff_seq
            self._write_meta(meta)
            self._append_ndjson_unlocked("rsi_bus", {"event": "job_published", "ts_utc": ts, "job_id": jid, "seq": eff_seq, "exp": signed["exp"], "commit_sha": commit_sha, "lease_epoch": eff_ep, "key_id": signed["key_id"]})
            return jp, signed

    def assert_lease_epoch(self, lease_epoch: int, *, context: str = "rw_call") -> int:
        """Spec v5 end-to-end fencing: verify monotonic lease_epoch on every intermediate RW call."""
        with self._lock():
            meta = self._read_meta()
            cur_ep = int(meta.get("current_lease_epoch", 1))
            if int(lease_epoch) < cur_ep:
                self._append_ndjson_unlocked("rsi_bus", {"event": "rw_fencing_rejected", "ts_utc": time.time(), "context": context, "lease_epoch": int(lease_epoch), "current_lease_epoch": cur_ep})
                raise StaleLeaseEpochError(f"stale lease_epoch in {context}: {lease_epoch} < {cur_ep}")
            return cur_ep

    def compute_events_merkle_root(self, service: str) -> tuple[str, int]:
        """Spec v5 Merkle root over NDJSON shard for external anchoring into :8765."""
        return compute_ndjson_merkle_root(self._events_path(service))

    def consume_job(
        self,
        job_path: str | Path,
        verify_key: Ed25519PublicKey,
        *,
        now: float | None = None,
        min_proto_ver: int = 4,
        reject_untrusted_for_rw: bool = False,
    ) -> dict[str, Any]:
        ts = time.time() if now is None else float(now)
        with self._lock():
            meta = self._read_meta()
            raw = json.loads(Path(job_path).read_text(encoding="utf-8"))
            verified = verify_job(
                raw,
                verify_key,
                now=ts,
                min_seq=int(meta.get("last_consumed_seq", 0)),
                current_lease_epoch=int(meta.get("current_lease_epoch", 1)),
                min_proto_ver=min_proto_ver,
            )
            taint = str(verified.get("payload", {}).get("taint_level", TaintLevel.CLEAN.value)).upper()
            if reject_untrusted_for_rw and taint == TaintLevel.UNTRUSTED.value:
                self._append_ndjson_unlocked("rsi_bus", {"event": "job_rejected_untrusted_taint", "ts_utc": ts, "job_id": verified["job_id"], "seq": verified["seq"]})
                raise UntrustedTaintError(f"job {verified['job_id']} carries taint_level=UNTRUSTED; RW execution blocked")
            meta["last_consumed_seq"] = int(verified["seq"])
            self._write_meta(meta)
            self._append_ndjson_unlocked("rsi_bus", {"event": "job_consumed", "ts_utc": ts, "job_id": verified["job_id"], "seq": verified["seq"], "lease_epoch": verified["lease_epoch"]})
            return verified

    def commit_result(self, *, job_id: str, lease_epoch: int, commit_sha: str, result: dict[str, Any], now: float | None = None) -> Path:
        ts = time.time() if now is None else float(now)
        with self._lock():
            meta = self._read_meta()
            cur_ep = int(meta.get("current_lease_epoch", 1))
            if int(lease_epoch) < cur_ep:
                self._append_ndjson_unlocked("rsi_bus", {"event": "result_rejected_stale_lease", "ts_utc": ts, "job_id": job_id, "lease_epoch": int(lease_epoch), "current_lease_epoch": cur_ep})
                raise StaleLeaseEpochError(f"stale commit for {job_id}: {lease_epoch} < {cur_ep}")
            if int(lease_epoch) > cur_ep:
                meta["current_lease_epoch"] = int(lease_epoch)
                self._write_meta(meta)
            rp = self.results_dir / f"{job_id}.json"
            atomic_write_json(rp, {"job_id": job_id, "lease_epoch": int(lease_epoch), "commit_sha": commit_sha, "committed_at": ts, "result": result})
            self._append_ndjson_unlocked("rsi_bus", {"event": "result_committed", "ts_utc": ts, "job_id": job_id, "lease_epoch": int(lease_epoch), "commit_sha": commit_sha})
            return rp
