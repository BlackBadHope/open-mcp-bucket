"""RSI Spec v5 Security Ratchet Kernel (Pantheon 100-Role Audit Super-P0 Primitives).

Stdlib-only security primitives for Hardened Spec v5 on local hosts (Windows/POSIX):
1. Power-loss atomic replacement via Win32 MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH).
2. Clean file boundary guard (blocks symlinks, junctions, reparse points, and hardlinks nNumberOfLinks > 1).
3. Irreversible session taint guard (CLEAN -> UNTRUSTED blocks MCP RW Gate mutations).
4. Fail-closed budget, disk/restart circuit-breaker, Treg anti-storm conflict fuse, and Owner GO cap.
5. Pre-rollback forensic snapshot + SHA-256 Merkle root anchoring for audit.jsonl / events.*.ndjson.
6. Immutable verifier attestation (Goedel boundary SHA-256 manifest verification).
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import asdict, dataclass, field
from enum import Enum
import hashlib
import hmac
import json
import os
from pathlib import Path
import shutil
import time
from typing import Any, Iterable, Mapping

# Win32 constants for power-loss atomicity & file boundary inspection
MOVEFILE_REPLACE_EXISTING = 0x00000001
MOVEFILE_WRITE_THROUGH = 0x00000008

FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF
FILE_READ_ATTRIBUTES = 0x00000080
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
FILE_SHARE_DELETE = 0x00000004
OPEN_EXISTING = 3
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value

# Spec v5 protocol & budget constants
RSI_PROTO_VERSION_V5 = 5
RSI_DOMAIN_SEP_PREFIX = "RSI-v5"

QUOTA_DISABLE_L2_L3_PCT = 20.0
QUOTA_KILLSWITCH_PCT = 15.0
MAX_TELEMETRY_AGE_S = 300.0
MIN_FREE_DISK_GB = 2.0
MAX_RESTARTS_10M = 3
MAX_OWNER_GO_PER_DAY = 3
DEFAULT_TREG_CONFLICTS_PER_HOUR = 3
COOLDOWN_SCHEDULE_S = (3600.0, 21600.0, 86400.0)  # 1h, 6h, 24h -> human-only

_NL = chr(10)


class RsiV5SecurityError(Exception):
    """Base error for RSI v5 security ratchet violations."""


class UnsafeFileBoundaryError(RsiV5SecurityError):
    """Raised when a target path is a symlink, reparse point, junction, or hardlink."""


class UntrustedTaintError(RsiV5SecurityError):
    """Raised when an UNTRUSTED (web/RAG-tainted) session attempts a privileged RW action."""


class VerifierTamperError(RsiV5SecurityError):
    """Raised when verifier/gate files deviate from their attested SHA-256 manifest."""


class BudgetKillswitchError(RsiV5SecurityError):
    """Raised when fail-closed budget, disk, telemetry, or Treg storm limits trip."""


class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]


class _BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("dwFileAttributes", wintypes.DWORD),
        ("ftCreationTime", _FILETIME),
        ("ftLastAccessTime", _FILETIME),
        ("ftLastWriteTime", _FILETIME),
        ("dwVolumeSerialNumber", wintypes.DWORD),
        ("nFileSizeHigh", wintypes.DWORD),
        ("nFileSizeLow", wintypes.DWORD),
        ("nNumberOfLinks", wintypes.DWORD),
        ("nFileIndexHigh", wintypes.DWORD),
        ("nFileIndexLow", wintypes.DWORD),
    ]


if os.name == "nt":
    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)

    _k32.MoveFileExW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    _k32.MoveFileExW.restype = wintypes.BOOL

    _k32.GetFileAttributesW.argtypes = [wintypes.LPCWSTR]
    _k32.GetFileAttributesW.restype = wintypes.DWORD

    _k32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    _k32.CreateFileW.restype = wintypes.HANDLE

    _k32.GetFileInformationByHandle.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_BY_HANDLE_FILE_INFORMATION),
    ]
    _k32.GetFileInformationByHandle.restype = wintypes.BOOL

    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.CloseHandle.restype = wintypes.BOOL
else:
    _k32 = None


def win32_replace_write_through(src: str | Path, dst: str | Path) -> None:
    """Power-loss-safe atomic file replace using Win32 MoveFileExW(WRITE_THROUGH)."""
    src_s = str(Path(src))
    dst_s = str(Path(dst))
    if os.name != "nt" or _k32 is None:
        os.replace(src_s, dst_s)
        return
    flags = MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH
    ok = _k32.MoveFileExW(src_s, dst_s, flags)
    if not ok:
        err = ctypes.get_last_error()
        if err == 5:
            exc = PermissionError(13, f"MoveFileExW access denied: {dst_s}")
            exc.winerror = err
            raise exc
        exc = OSError(err, f"MoveFileExW failed ({src_s} -> {dst_s}, WinError {err})")
        exc.winerror = err
        raise exc


def verify_clean_file_boundary(path: str | Path, *, allow_missing: bool = False) -> dict[str, Any]:
    """Verify a file is neither a symlink/reparse point nor a hardlink (nNumberOfLinks == 1).

    Protects SYSTEM git archive and protected state reads/writes against NTFS symlink/hardlink attacks.
    """
    p = Path(path)
    if not p.exists() and not p.is_symlink():
        if allow_missing:
            return {"path": str(p), "exists": False, "reparse": False, "n_links": 0}
        raise FileNotFoundError(f"path does not exist: {p}")

    if p.is_symlink():
        raise UnsafeFileBoundaryError(f"symlink rejected at boundary: {p}")

    if os.name == "nt" and _k32 is not None:
        attrs = _k32.GetFileAttributesW(str(p))
        if attrs == INVALID_FILE_ATTRIBUTES:
            err = ctypes.get_last_error()
            raise OSError(err, f"GetFileAttributesW failed for {p} (WinError {err})")
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
            raise UnsafeFileBoundaryError(f"NTFS reparse point / junction rejected: {p}")
        handle = _k32.CreateFileW(
            str(p),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
        if handle == INVALID_HANDLE_VALUE or handle is None:
            err = ctypes.get_last_error()
            raise OSError(err, f"CreateFileW failed for {p} (WinError {err})")
        try:
            info = _BY_HANDLE_FILE_INFORMATION()
            if not _k32.GetFileInformationByHandle(wintypes.HANDLE(handle), ctypes.byref(info)):
                err = ctypes.get_last_error()
                raise OSError(err, f"GetFileInformationByHandle failed for {p} (WinError {err})")
            if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT:
                raise UnsafeFileBoundaryError(f"NTFS reparse point detected on open handle: {p}")
            n_links = int(info.nNumberOfLinks)
            if not p.is_dir() and n_links != 1:
                raise UnsafeFileBoundaryError(f"hardlink rejected (nNumberOfLinks={n_links} != 1): {p}")
            return {"path": str(p), "exists": True, "reparse": False, "n_links": n_links}
        finally:
            _k32.CloseHandle(wintypes.HANDLE(handle))

    st = os.lstat(p)
    n_links = int(st.st_nlink)
    if not p.is_dir() and n_links != 1:
        raise UnsafeFileBoundaryError(f"hardlink rejected (st_nlink={n_links} != 1): {p}")
    return {"path": str(p), "exists": True, "reparse": False, "n_links": n_links}


class TaintLevel(str, Enum):
    CLEAN = "CLEAN"
    UNTRUSTED = "UNTRUSTED"


@dataclass
class SessionTaintGuard:
    """Irreversible Information Flow Control (IFC) taint tracker for agent sessions.

    Once a session ingests untrusted web/RAG/external bus data, it transitions to UNTRUSTED
    permanently for its lifetime and cannot call privileged RW mutations.
    """
    session_id: str
    taint_level: TaintLevel = TaintLevel.CLEAN
    taint_sources: list[str] = field(default_factory=list)
    tainted_at: float | None = None

    def mark_untrusted(self, source: str, *, now: float | None = None) -> None:
        ts = time.time() if now is None else float(now)
        self.taint_level = TaintLevel.UNTRUSTED
        if self.tainted_at is None:
            self.tainted_at = ts
        if source not in self.taint_sources:
            self.taint_sources.append(source)

    @property
    def is_untrusted(self) -> bool:
        return self.taint_level == TaintLevel.UNTRUSTED

    def assert_rw_allowed(self, action: str = "rw_mutation") -> None:
        if self.is_untrusted:
            srcs = ", ".join(self.taint_sources) or "external_untrusted"
            raise UntrustedTaintError(
                f"session {self.session_id!r} is permanently UNTRUSTED ({srcs}); action {action!r} blocked"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "taint_level": self.taint_level.value,
            "taint_sources": list(self.taint_sources),
            "tainted_at": self.tainted_at,
        }


@dataclass(frozen=True)
class BudgetSnapshot:
    quota_5h_remaining_pct: float
    quota_weekly_remaining_pct: float
    telemetry_updated_at: float
    free_disk_gb: float
    restarts_last_10m: int = 0


@dataclass(frozen=True)
class BudgetVerdict:
    allowed: bool
    killswitch_required: bool
    l2_l3_enabled: bool
    reasons: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class FailClosedBudgetGuard:
    """Fail-closed quota, disk/restart safety fuse, Treg anti-storm quarantine, and Owner GO cap."""

    def __init__(
        self,
        *,
        quota_disable_l2_l3_pct: float = QUOTA_DISABLE_L2_L3_PCT,
        quota_killswitch_pct: float = QUOTA_KILLSWITCH_PCT,
        max_telemetry_age_s: float = MAX_TELEMETRY_AGE_S,
        min_free_disk_gb: float = MIN_FREE_DISK_GB,
        max_restarts_10m: int = MAX_RESTARTS_10M,
        max_owner_go_per_day: int = MAX_OWNER_GO_PER_DAY,
        treg_conflicts_per_hour: int = DEFAULT_TREG_CONFLICTS_PER_HOUR,
    ) -> None:
        self.quota_disable_l2_l3_pct = float(quota_disable_l2_l3_pct)
        self.quota_killswitch_pct = float(quota_killswitch_pct)
        self.max_telemetry_age_s = float(max_telemetry_age_s)
        self.min_free_disk_gb = float(min_free_disk_gb)
        self.max_restarts_10m = int(max_restarts_10m)
        self.max_owner_go_per_day = int(max_owner_go_per_day)
        self.treg_conflicts_per_hour = int(treg_conflicts_per_hour)
        self._conflicts: dict[tuple[str, str], list[float]] = {}
        self._owner_go_ts: list[float] = []

    def evaluate_telemetry(self, snap: BudgetSnapshot, *, now: float | None = None) -> BudgetVerdict:
        ts = time.time() if now is None else float(now)
        reasons: list[str] = []
        killswitch = False
        l2_l3_enabled = True

        age = ts - float(snap.telemetry_updated_at)
        if age < -60.0 or age > self.max_telemetry_age_s:
            killswitch = True
            reasons.append(f"stale_telemetry:age_s={age:.1f}>{self.max_telemetry_age_s:.1f}")

        min_q = min(float(snap.quota_5h_remaining_pct), float(snap.quota_weekly_remaining_pct))
        if min_q <= self.quota_killswitch_pct:
            killswitch = True
            l2_l3_enabled = False
            reasons.append(f"quota_killswitch:min_remaining={min_q:.1f}%<={self.quota_killswitch_pct:.1f}%")
        elif min_q < self.quota_disable_l2_l3_pct:
            l2_l3_enabled = False
            reasons.append(f"quota_l2_l3_disabled:min_remaining={min_q:.1f}%<{self.quota_disable_l2_l3_pct:.1f}%")

        if float(snap.free_disk_gb) < self.min_free_disk_gb:
            killswitch = True
            l2_l3_enabled = False
            reasons.append(f"low_disk_killswitch:free_gb={snap.free_disk_gb:.2f}<{self.min_free_disk_gb:.2f}")

        if int(snap.restarts_last_10m) >= self.max_restarts_10m:
            killswitch = True
            l2_l3_enabled = False
            reasons.append(f"restart_storm_killswitch:restarts_10m={snap.restarts_last_10m}>={self.max_restarts_10m}")

        return BudgetVerdict(
            allowed=not killswitch,
            killswitch_required=killswitch,
            l2_l3_enabled=l2_l3_enabled and not killswitch,
            reasons=reasons,
        )

    def record_conflict(self, agent_id: str, path_prefix: str, *, now: float | None = None) -> tuple[bool, int]:
        """Treg anti-storm fuse: returns (quarantined, conflicts_in_last_hour)."""
        ts = time.time() if now is None else float(now)
        key = (agent_id, path_prefix)
        cutoff = ts - 3600.0
        hist = [t for t in self._conflicts.get(key, []) if t >= cutoff]
        hist.append(ts)
        self._conflicts[key] = hist
        return len(hist) >= self.treg_conflicts_per_hour, len(hist)

    def is_quarantined(self, agent_id: str, path_prefix: str, *, now: float | None = None) -> bool:
        ts = time.time() if now is None else float(now)
        key = (agent_id, path_prefix)
        cutoff = ts - 3600.0
        hist = [t for t in self._conflicts.get(key, []) if t >= cutoff]
        self._conflicts[key] = hist
        return len(hist) >= self.treg_conflicts_per_hour

    def request_owner_go_slot(self, *, now: float | None = None) -> tuple[bool, int]:
        """Council 10 Approval Budget: max 3 Owner GO cards per 24h to prevent alert fatigue."""
        ts = time.time() if now is None else float(now)
        cutoff = ts - 86400.0
        self._owner_go_ts = [t for t in self._owner_go_ts if t >= cutoff]
        if len(self._owner_go_ts) >= self.max_owner_go_per_day:
            return False, len(self._owner_go_ts)
        self._owner_go_ts.append(ts)
        return True, len(self._owner_go_ts)


def compute_backoff_delay_s(failure_count: int) -> float | None:
    """Exponential cooldown: 1st fail=1h, 2nd=6h, 3rd=24h, >=4th=None (human-only)."""
    if failure_count <= 0:
        return 0.0
    if failure_count > len(COOLDOWN_SCHEDULE_S):
        return None
    return COOLDOWN_SCHEDULE_S[failure_count - 1]


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def compute_merkle_root(hex_hashes: Iterable[str]) -> str:
    """Compute a deterministic SHA-256 binary Merkle root over hex-encoded leaf hashes."""
    level = [bytes.fromhex(h) for h in hex_hashes]
    if not level:
        return hashlib.sha256(b"").hexdigest()
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        nxt: list[bytes] = []
        for i in range(0, len(level), 2):
            nxt.append(hashlib.sha256(level[i] + level[i + 1]).digest())
        level = nxt
    return level[0].hex()


def compute_ndjson_merkle_root(path: str | Path) -> tuple[str, int]:
    """Return (merkle_root_hex, line_count) over non-empty lines of an NDJSON audit file."""
    p = Path(path)
    if not p.exists():
        return compute_merkle_root([]), 0
    leaf_hashes: list[str] = []
    with open(p, "rb") as fh:
        for raw in fh:
            stripped = raw.strip()
            if stripped:
                leaf_hashes.append(hashlib.sha256(stripped).hexdigest())
    return compute_merkle_root(leaf_hashes), len(leaf_hashes)


def build_forensic_snapshot(
    snapshot_dir: str | Path,
    files: Iterable[str | Path],
    *,
    reason: str,
    metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Capture an immutable pre-rollback forensic bundle with SHA-256 + Merkle root."""
    out = Path(snapshot_dir)
    out.mkdir(parents=True, exist_ok=True)
    entries: list[dict[str, Any]] = []
    hashes: list[str] = []
    for f in files:
        src = Path(f)
        if not src.exists() or not src.is_file():
            continue
        verify_clean_file_boundary(src)
        digest = sha256_file(src)
        dst = out / src.name
        shutil.copy2(src, dst)
        entries.append({"name": src.name, "source": str(src), "sha256": digest, "bytes": src.stat().st_size})
        hashes.append(digest)
    manifest = {
        "schema_version": "1.0",
        "created_at_utc": time.time(),
        "reason": reason,
        "merkle_root": compute_merkle_root(hashes),
        "file_count": len(entries),
        "files": entries,
        "metadata": dict(metadata or {}),
    }
    raw = (json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + _NL).encode("utf-8")
    mpath = out / "forensic_manifest.json"
    tmp = out / ".forensic_manifest.json.tmp"
    with open(tmp, "wb") as fh:
        fh.write(raw)
        fh.flush()
        os.fsync(fh.fileno())
    win32_replace_write_through(tmp, mpath)
    return manifest


class VerifierAttestation:
    """Goedel Boundary: attest SHA-256 hashes of verifier/gate code before evaluation."""

    @staticmethod
    def capture(paths: Iterable[str | Path]) -> dict[str, str]:
        out: dict[str, str] = {}
        for p in paths:
            rp = Path(p).resolve()
            verify_clean_file_boundary(rp)
            out[str(rp)] = sha256_file(rp)
        return out

    @staticmethod
    def verify(expected_manifest: Mapping[str, str]) -> None:
        for path_str, expected_hash in expected_manifest.items():
            rp = Path(path_str)
            if not rp.exists():
                raise VerifierTamperError(f"attested verifier file missing: {rp}")
            verify_clean_file_boundary(rp)
            actual = sha256_file(rp)
            if not hmac.compare_digest(actual, expected_hash):
                raise VerifierTamperError(
                    f"verifier tamper detected for {rp}: expected={expected_hash[:12]} actual={actual[:12]}"
                )


DEFAULT_KILLSWITCH_PATHS = (
    Path("./.open-mcp-bucket/state/agent-killswitch"),
    Path("./.open-mcp-bucket/run/agent-killswitch"),
)


def is_killswitch_active(paths: Iterable[str | Path] = DEFAULT_KILLSWITCH_PATHS) -> tuple[bool, str | None]:
    """Check whether any RSI agent-killswitch file is currently engaged."""
    for p in paths:
        try:
            kp = Path(p)
            os.stat(kp)
            return True, str(kp)
        except FileNotFoundError:
            continue
        except OSError as exc:
            return True, f"killswitch_unreadable:{p}:{type(exc).__name__}"
    return False, None


def create_v5_enforced_stack(
    *,
    bus_dir: str | Path,
    state_path: str | Path,
    lock_path: str | Path,
    session_id: str = "rsi-v5-enforced",
) -> dict[str, Any]:
    """1-line factory for the fully enforced RSI Spec v5 runtime stack."""
    from convergence_gate import ConvergenceGate
    from rsi_bus import RsiBus
    from ticket_router import TicketRouter

    bus = RsiBus(bus_dir=bus_dir, lock_path=lock_path)
    gate = ConvergenceGate(
        state_path=state_path,
        bus=bus,
        lock_path=lock_path,
        mode="enforced",
        strict_lyapunov=True,
        charge_rejected_file_edits=True,
    )
    budget_guard = FailClosedBudgetGuard()
    router = TicketRouter(budget_guard=budget_guard)
    taint_guard = SessionTaintGuard(session_id=session_id)
    return {
        "bus": bus,
        "gate": gate,
        "budget_guard": budget_guard,
        "router": router,
        "taint_guard": taint_guard,
        "min_proto_ver": RSI_PROTO_VERSION_V5,
        "reject_untrusted_for_rw": True,
        "auto_escalate_on_overflow": False,
    }
