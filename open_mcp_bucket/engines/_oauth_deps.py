"""Real stdlib security/config primitives required by engines/oauth.py."""
from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

_FORBIDDEN_ROOTS: list[Path] = []
_FORBIDDEN_LOCK = threading.Lock()


def register_forbidden_root(path: str | Path) -> None:
    p = Path(path).resolve()
    with _FORBIDDEN_LOCK:
        if p not in _FORBIDDEN_ROOTS:
            _FORBIDDEN_ROOTS.append(p)


def sha256_token(raw: str) -> str:
    return hashlib.sha256(str(raw).encode("utf-8")).hexdigest()


def hash_secret_salted(secret: str, *, iterations: int = 120_000) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt.encode("ascii"), iterations)
    return f"pbkdf2_sha256${iterations}${salt}${dk.hex()}"


def verify_secret_salted(secret: str, stored: str) -> bool:
    try:
        alg, it_s, salt, expected = str(stored).split("$", 3)
        if alg != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt.encode("ascii"), int(it_s))
        return hmac.compare_digest(dk.hex(), expected)
    except Exception:
        return False


class TokenBucketRateLimiter:
    """Thread-safe per-key token bucket rate limiter."""

    def __init__(self, rate_per_s: float = 10.0, capacity: int = 20) -> None:
        self._rate = max(0.01, float(rate_per_s))
        self._cap = max(1.0, float(capacity))
        self._buckets: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, cost: float = 1.0) -> bool:
        now = time.monotonic()
        with self._lock:
            tokens, last = self._buckets.get(key, (self._cap, now))
            tokens = min(self._cap, tokens + max(0.0, now - last) * self._rate)
            if tokens >= cost:
                self._buckets[key] = (tokens - cost, now)
                return True
            self._buckets[key] = (tokens, now)
            return False


class PinLockoutTracker:
    """Thread-safe exponential failure lockout tracker."""

    def __init__(self, max_failures: int = 5, lockout_s: float = 300.0) -> None:
        self._max = max(1, int(max_failures))
        self._lockout_s = max(1.0, float(lockout_s))
        self._state: dict[str, tuple[int, float]] = {}
        self._lock = threading.Lock()

    def is_locked(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            fails, until = self._state.get(key, (0, 0.0))
            if until > now:
                return True
            if fails and until and until <= now:
                self._state.pop(key, None)
            return False

    def record_failure(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            fails, _ = self._state.get(key, (0, 0.0))
            fails += 1
            until = now + self._lockout_s if fails >= self._max else 0.0
            self._state[key] = (fails, until)
            return fails >= self._max

    def reset(self, key: str) -> None:
        with self._lock:
            self._state.pop(key, None)


@dataclass
class ServerConfig:
    """Minimal compatible configuration container for OAuthStore."""

    oauth_db_path: Path = field(default_factory=lambda: Path("./.open-mcp-bucket/oauth.sqlite3"))
    issuer: str = "http://127.0.0.1:8765"
    resource: str = "http://127.0.0.1:8765/mcp"
    allow_loopback_redirect: bool = True
    access_token_ttl_s: int = 3600
    refresh_token_ttl_s: int = 86400 * 14
    auth_code_ttl_s: int = 120
    owner_pin_hash: str = ""
    owner_email: str = ""
    allowed_redirect_hosts: tuple[str, ...] = ("127.0.0.1", "localhost")