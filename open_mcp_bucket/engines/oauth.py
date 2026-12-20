"""OAuth 2.1 + RFC 9728 + RFC 8414 + RFC 7591 DCR + PKCE S256 + SQLite state."""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import re
import secrets
import sqlite3
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from ._oauth_deps import ServerConfig
from ._oauth_deps import (
    PinLockoutTracker,
    TokenBucketRateLimiter,
    hash_secret_salted,
    register_forbidden_root,
    sha256_token,
    verify_secret_salted,
)

SUPPORTED_SCOPES = frozenset({"mcp:read"})
ALL_ISSUABLE_SCOPES = frozenset({"mcp:read", "mcp:demo"})
SUPPORTED_AUTH_METHODS = frozenset({"client_secret_post", "client_secret_basic", "none"})
PKCE_CHALLENGE_RE = re.compile(r"^[A-Za-z0-9\-_]{43,128}$")
PKCE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")
MAX_DCR_CLIENTS = 200
MAX_DCR_REDIRECT_URIS = 10
MAX_STATE_LENGTH = 4096


def compute_s256_challenge(code_verifier: str) -> str:
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def is_allowed_redirect_uri(
    uri: str,
    *,
    allow_loopback_redirect: bool = False,
    allow_native_loopback_callback: bool = False,
) -> bool:
    """Strict RFC 7591 / OAuth 2.1 redirect URI allowlist."""
    if not isinstance(uri, str) or not uri or len(uri) > 512:
        return False
    if "\\" in uri or any(ch.isspace() or ord(ch) < 32 for ch in uri):
        return False
    parsed = urlparse(uri)
    if parsed.fragment or parsed.username is not None or parsed.password is not None:
        return False
    try:
        port = parsed.port
    except ValueError:
        return False
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if scheme == "https" and (
        host in (
            "gemini.google.com",
            "assistant.google.com",
            "vertexaisearch.cloud.google.com",
            "claude.ai",
            "claude.com",
            "chatgpt.com",
            "chat.openai.com",
            "platform.openai.com",
            "codex.openai.com",
            "grok.com",
            "opencode.ai",
        )
        or re.match(r"^oauth-redirect([a-z0-9-]*)\.googleusercontent\.com$", host)
    ):
        if port not in (None, 443):
            return False
        return True
    if allow_loopback_redirect and scheme == "http" and host in ("127.0.0.1", "localhost", "::1"):
        if port is None or port < 1 or port > 65535:
            return False
        return True
    if allow_native_loopback_callback and scheme == "http" and host in ("127.0.0.1", "localhost", "::1"):
        if port is None or port < 1024 or port > 65535:
            return False
        if parsed.path in ("/callback", "/oauth/callback", "/auth/callback"):
            return True
    return False


def normalize_scope(raw_scope: str | None) -> tuple[bool, str]:
    """Validate requested scope is a non-empty subset of mcp:read."""
    if not raw_scope or not raw_scope.strip():
        return True, "mcp:read"
    tokens = [tok for tok in raw_scope.strip().split() if tok]
    if not tokens:
        return True, "mcp:read"
    for tok in tokens:
        if tok not in SUPPORTED_SCOPES:
            return False, ""
    return True, " ".join(sorted(set(tokens)))


def append_query_params(url: str, params: dict[str, str]) -> str:
    parsed = urlparse(url)
    existing = parse_qs(parsed.query, keep_blank_values=True)
    merged: list[tuple[str, str]] = []
    for k, vals in existing.items():
        for v in vals:
            merged.append((k, v))
    for k, v in params.items():
        if v is not None and v != "":
            merged.append((k, v))
    new_query = urlencode(merged)
    return urlunparse(
        (parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, "")
    )


class OAuthManager:
    """Thread-safe OAuth 2.1 Authorization Server backed by SQLite."""

    def __init__(self, config: ServerConfig) -> None:
        self.config = config
        self.config.artifacts_dir.mkdir(parents=True, exist_ok=True)
        register_forbidden_root(self.config.artifacts_dir, workspace_root=self.config.workspace_root)
        self._lock = threading.RLock()
        self._cache_lock = threading.Lock()
        self._token_cache: dict[str, tuple[dict[str, Any], float]] = {}
        self._token_cache_ttl = max(0.0, float(getattr(config, "oauth_token_cache_ttl_seconds", 30.0)))
        self._last_prune = 0.0
        self._authorize_limiter = TokenBucketRateLimiter(rate_per_second=30.0 / 60.0, capacity=10.0)
        self._authorize_post_limiter = TokenBucketRateLimiter(rate_per_second=60.0 / 60.0, capacity=30.0)
        self._pin_lockout = PinLockoutTracker(
            max_failures=config.pin_max_failures,
            lockout_seconds=config.pin_lockout_seconds,
        )
        self._conn = sqlite3.connect(
            str(self.config.oauth_db_path),
            timeout=5.0,
            check_same_thread=False,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def get_client_vendor_hint(self, client_id: str) -> str:
        """Infer vendor family (openai/claude/grok/gemini) for opaque DCR client_ids from metadata."""
        cid = str(client_id or "").strip()
        low = cid.lower()
        for tok, vendor in (
            ("chatgpt", "openai"),
            ("openai", "openai"),
            ("codex", "openai"),
            ("claude", "claude"),
            ("anthropic", "claude"),
            ("grok", "grok"),
            ("gemini", "gemini"),
        ):
            if tok in low:
                return vendor
        try:
            with self._lock:
                row = self._conn.execute(
                    "SELECT client_name, redirect_uris_json FROM clients WHERE client_id = ?",
                    (cid,),
                ).fetchone()
            if row is not None:
                blob = f"{row['client_name'] or ''} {row['redirect_uris_json'] or ''}".lower()
                if any(k in blob for k in ("chatgpt.com", "openai.com", "chatgpt", "codex")):
                    return "openai"
                if any(k in blob for k in ("claude.ai", "claude.com", "claude", "anthropic")):
                    return "claude"
                if "grok.com" in blob or "grok" in blob:
                    return "grok"
                if any(k in blob for k in ("gemini.google.com", "googleusercontent.com", "google.com")):
                    return "gemini"
        except Exception:
            pass
        return ""

    def close(self) -> None:
        self._invalidate_token_cache()
        with self._lock:
            try:
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            except Exception:
                pass
            try:
                self._conn.close()
            except Exception:
                pass

    def _invalidate_token_cache(
        self,
        *,
        token_hash: str | None = None,
        family_id: str | None = None,
        client_id: str | None = None,
    ) -> None:
        with self._cache_lock:
            if token_hash is None and family_id is None and client_id is None:
                self._token_cache.clear()
                return
            if token_hash is not None:
                self._token_cache.pop(token_hash, None)
            if family_id is not None or client_id is not None:
                to_drop = [
                    th
                    for th, (claims, _exp) in self._token_cache.items()
                    if (family_id is not None and claims.get("family_id") == family_id)
                    or (client_id is not None and claims.get("client_id") == client_id)
                ]
                for th in to_drop:
                    self._token_cache.pop(th, None)

    def _ensure_column_locked(self, table: str, column: str, ddl_fragment: str) -> None:
        cols = {
            str(r["name"])
            for r in self._conn.execute(f"PRAGMA table_info({table})").fetchall()
        }
        if column not in cols:
            self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl_fragment}")

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.execute("PRAGMA wal_autocheckpoint=200;")
            self._conn.execute("PRAGMA journal_size_limit=1048576;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            try:
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            except Exception:
                pass
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS clients (
                    client_id TEXT PRIMARY KEY,
                    client_name TEXT NOT NULL,
                    client_secret_hash TEXT,
                    redirect_uris_json TEXT NOT NULL,
                    token_endpoint_auth_method TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    is_manual INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS csrf_nonces (
                    nonce_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS auth_codes (
                    code_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    redirect_uri TEXT NOT NULL,
                    code_challenge TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS access_tokens (
                    token_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    family_id TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS refresh_tokens (
                    token_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    family_id TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    revoked_at INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS pin_lockouts (
                    key TEXT PRIMARY KEY,
                    failures_json TEXT NOT NULL,
                    locked_until INTEGER NOT NULL DEFAULT 0
                );
                """
            )
            # Additive-only backwards-compatible migrations (100% safe on live oauth_state.sqlite3)
            self._ensure_column_locked("refresh_tokens", "revoked_at", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column_locked("refresh_tokens", "resource", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column_locked("access_tokens", "resource", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column_locked("auth_codes", "resource", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column_locked("auth_codes", "family_id", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column_locked("csrf_nonces", "binding_hash", "TEXT NOT NULL DEFAULT ''")

            self._conn.executescript(
                """
                CREATE INDEX IF NOT EXISTS idx_access_tokens_expires_at ON access_tokens(expires_at);
                CREATE INDEX IF NOT EXISTS idx_access_tokens_family_id ON access_tokens(family_id);
                CREATE INDEX IF NOT EXISTS idx_refresh_tokens_expires_at ON refresh_tokens(expires_at);
                CREATE INDEX IF NOT EXISTS idx_refresh_tokens_family_id ON refresh_tokens(family_id);
                CREATE INDEX IF NOT EXISTS idx_auth_codes_expires_at ON auth_codes(expires_at);
                CREATE INDEX IF NOT EXISTS idx_csrf_nonces_expires_at ON csrf_nonces(expires_at);
                """
            )

    def _maybe_prune_expired_locked(self, now: int) -> None:
        if (now - self._last_prune) < 60.0:
            return
        self._last_prune = float(now)
        try:
            self._conn.execute("DELETE FROM csrf_nonces WHERE expires_at <= ?", (now - 60,))
            self._conn.execute("DELETE FROM auth_codes WHERE expires_at <= ?", (now - 300,))
            self._conn.execute(
                "DELETE FROM access_tokens WHERE expires_at <= ? AND client_id NOT LIKE 'apikey:%'",
                (now - 3600,),
            )
            self._conn.execute(
                "DELETE FROM refresh_tokens WHERE expires_at <= ?",
                (now - 86400,),
            )
        except sqlite3.Error:
            pass

    def _allowed_resources(self) -> frozenset[str]:
        base = self.config.public_base_url.rstrip("/")
        return frozenset({base, f"{base}/mcp", f"{base}/mcp-gw", f"{base}/mcp-gw2"})

    def _validate_resource(self, raw_resource: str | None) -> tuple[bool, str]:
        if raw_resource is None or not str(raw_resource).strip():
            return True, ""
        norm = str(raw_resource).strip().rstrip("/")
        if norm in self._allowed_resources():
            return True, norm
        return False, ""

    def _check_pin_lockout_persisted(self, key: str, now: int) -> tuple[bool, int]:
        locked, retry = self._pin_lockout.check_locked(key)
        if locked:
            return True, retry
        with self._lock:
            for ck in (key, "__global_pin_lockout__"):
                row = self._conn.execute(
                    "SELECT locked_until FROM pin_lockouts WHERE key = ?", (ck,)
                ).fetchone()
                if row is not None and int(row["locked_until"]) > now:
                    return True, max(1, int(row["locked_until"]) - now)
        return False, 0

    def _record_pin_failure_persisted(self, key: str, now: int) -> tuple[bool, int]:
        mem_locked, mem_s = self._pin_lockout.record_failure(key)
        cutoff = now - self.config.pin_lockout_seconds
        global_cap = max(self.config.pin_max_failures, 15)
        tripped = mem_locked
        lock_s = mem_s
        with self._lock:
            for ck, cap in ((key, self.config.pin_max_failures), ("__global_pin_lockout__", global_cap)):
                row = self._conn.execute(
                    "SELECT failures_json, locked_until FROM pin_lockouts WHERE key = ?", (ck,)
                ).fetchone()
                fails: list[int] = []
                if row is not None:
                    try:
                        fails = [int(x) for x in json.loads(row["failures_json"]) if int(x) >= cutoff]
                    except Exception:
                        fails = []
                fails.append(now)
                locked_until = 0
                if len(fails) >= cap:
                    locked_until = now + self.config.pin_lockout_seconds
                    fails = []
                    tripped = True
                    lock_s = max(lock_s, self.config.pin_lockout_seconds)
                self._conn.execute(
                    """
                    INSERT INTO pin_lockouts (key, failures_json, locked_until)
                    VALUES (?, ?, ?)
                    ON CONFLICT(key) DO UPDATE SET failures_json = excluded.failures_json, locked_until = excluded.locked_until
                    """,
                    (ck, json.dumps(fails), locked_until),
                )
        return tripped, lock_s

    def _record_pin_success_persisted(self, key: str) -> None:
        self._pin_lockout.record_success(key)
        with self._lock:
            self._conn.execute(
                "DELETE FROM pin_lockouts WHERE key IN (?, '__global_pin_lockout__')",
                (key,),
            )

    # ------------------------------------------------------------------ Owner PIN

    def set_owner_pin(self, pin: str) -> None:
        if not pin or len(pin) < 6:
            raise ValueError("Owner approval PIN/passphrase must be at least 6 characters.")
        hashed = hash_secret_salted(pin)
        self.config.owner_pin_hash_path.parent.mkdir(parents=True, exist_ok=True)
        self.config.owner_pin_hash_path.write_text(hashed + "\n", encoding="utf-8")

    def verify_owner_pin(self, pin: str) -> bool:
        if not self.config.owner_pin_hash_path.is_file():
            return False
        try:
            stored = self.config.owner_pin_hash_path.read_text(encoding="utf-8").strip()
        except OSError:
            return False
        return verify_secret_salted(pin, stored)

    def set_demo_pin(self, pin: str) -> None:
        if not pin or len(pin) < 8:
            raise ValueError("Demo sandbox passphrase must be at least 8 characters.")
        if self.verify_owner_pin(pin):
            raise ValueError("Demo sandbox passphrase MUST differ from the owner PIN.")
        hashed = hash_secret_salted(pin)
        self.config.demo_pin_hash_path.parent.mkdir(parents=True, exist_ok=True)
        self.config.demo_pin_hash_path.write_text(hashed + "\n", encoding="utf-8")

    def verify_demo_pin(self, pin: str) -> bool:
        if not pin or not self.config.demo_pin_hash_path.is_file():
            return False
        try:
            stored = self.config.demo_pin_hash_path.read_text(encoding="utf-8").strip()
        except OSError:
            return False
        return verify_secret_salted(pin, stored)

    # ------------------------------------------------------------------ Discovery

    def protected_resource_metadata(self, resource_path: str = "/mcp") -> dict[str, Any]:
        base = self.config.public_base_url.rstrip("/")
        norm_path = "/" + str(resource_path or "/mcp").lstrip("/")
        if norm_path not in ("/mcp", "/mcp-gw", "/mcp-gw2"):
            norm_path = "/mcp"
        return {
            "resource": f"{base}{norm_path}",
            "authorization_servers": [base],
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["mcp:read"],
        }

    def authorization_server_metadata(self) -> dict[str, Any]:
        base = self.config.public_base_url
        return {
            "issuer": base,
            "authorization_endpoint": f"{base}/oauth/authorize",
            "token_endpoint": f"{base}/oauth/token",
            "revocation_endpoint": f"{base}/oauth/revoke",
            "registration_endpoint": f"{base}/oauth/register",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_methods_supported": [
                "client_secret_post",
                "client_secret_basic",
                "none",
            ],
            "code_challenge_methods_supported": ["S256"],
            "scopes_supported": ["mcp:read"],
        }

    def www_authenticate_header(
        self,
        error: str | None = None,
        *,
        resource_path: str = "/mcp",
    ) -> str:
        base = self.config.public_base_url.rstrip("/")
        norm_path = "/" + str(resource_path or "/mcp").lstrip("/")
        if norm_path in ("/mcp-gw", "/mcp-gw2"):
            meta_url = f"{base}/.well-known/oauth-protected-resource{norm_path}"
        else:
            meta_url = f"{base}/.well-known/oauth-protected-resource"
        parts = [
            f'resource_metadata="{meta_url}"',
            'scope="mcp:read"',
        ]
        if error:
            parts.append(f'error="{error}"')
        return "Bearer " + ", ".join(parts)

    # ------------------------------------------------------------------ Clients (DCR + Manual)

    def register_client_dcr(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if not isinstance(payload, dict):
            return 400, {"error": "invalid_client_metadata", "error_description": "JSON object required"}

        redirect_uris = payload.get("redirect_uris")
        if not isinstance(redirect_uris, list) or not redirect_uris or len(redirect_uris) > MAX_DCR_REDIRECT_URIS:
            return 400, {
                "error": "invalid_redirect_uri",
                "error_description": f"redirect_uris must be a non-empty array of at most {MAX_DCR_REDIRECT_URIS} URIs",
            }
        for uri in redirect_uris:
            if not is_allowed_redirect_uri(
                uri,
                allow_loopback_redirect=self.config.allow_loopback_redirect,
                allow_native_loopback_callback=bool(getattr(self.config, "allow_native_loopback_callback", False)),
            ):
                bad_host = ""
                try:
                    bad_host = (urlparse(str(uri)).hostname or "").lower()
                except Exception:
                    bad_host = "invalid"
                return 400, {
                    "error": "invalid_redirect_uri",
                    "error_description": "redirect_uri is not in the strict allowlist",
                    "rejected_hosts": [bad_host or "empty"],
                }

        auth_method = str(payload.get("token_endpoint_auth_method") or "client_secret_post").strip().lower()
        if auth_method not in SUPPORTED_AUTH_METHODS:
            return 400, {
                "error": "invalid_client_metadata",
                "error_description": f"Unsupported token_endpoint_auth_method: {auth_method}",
                "rejected_hosts": [auth_method[:40]],
            }

        client_name = str(payload.get("client_name") or "gemini-custom-app").strip()[:120]
        client_id = f"dcr_{secrets.token_hex(12)}"
        raw_secret: str | None = None
        secret_hash: str | None = None
        if auth_method != "none":
            raw_secret = secrets.token_urlsafe(32)
            secret_hash = hash_secret_salted(raw_secret)

        now = int(time.time())
        with self._lock:
            self._maybe_prune_expired_locked(now)
            dcr_count = int(
                self._conn.execute("SELECT COUNT(*) FROM clients WHERE is_manual = 0").fetchone()[0]
            )
            if dcr_count >= MAX_DCR_CLIENTS:
                # Reclaim oldest unused DCR client without active tokens before rejecting
                stale_row = self._conn.execute(
                    """
                    SELECT c.client_id FROM clients c
                    WHERE c.is_manual = 0
                      AND NOT EXISTS (
                          SELECT 1 FROM access_tokens a
                          WHERE a.client_id = c.client_id AND a.revoked = 0 AND a.expires_at > ?
                      )
                      AND NOT EXISTS (
                          SELECT 1 FROM refresh_tokens r
                          WHERE r.client_id = c.client_id AND r.revoked = 0 AND r.expires_at > ?
                      )
                    ORDER BY c.created_at ASC LIMIT 1
                    """,
                    (now, now),
                ).fetchone()
                if stale_row is not None:
                    self._conn.execute("DELETE FROM clients WHERE client_id = ?", (stale_row["client_id"],))
                else:
                    return 429, {
                        "error": "too_many_requests",
                        "error_description": "Dynamic client registration cap reached",
                    }
            self._conn.execute(
                """
                INSERT INTO clients (
                    client_id, client_name, client_secret_hash,
                    redirect_uris_json, token_endpoint_auth_method, created_at, is_manual
                ) VALUES (?, ?, ?, ?, ?, ?, 0)
                """,
                (client_id, client_name, secret_hash, json.dumps(redirect_uris), auth_method, now),
            )

        resp: dict[str, Any] = {
            "client_id": client_id,
            "client_id_issued_at": now,
            "client_name": client_name,
            "redirect_uris": redirect_uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": auth_method,
            "scope": "mcp:read",
        }
        if raw_secret is not None:
            resp["client_secret"] = raw_secret
            resp["client_secret_expires_at"] = 0
        return 201, resp

    def provision_manual_client(
        self,
        *,
        client_name: str = "gemini-manual-client",
        redirect_uris: list[str] | None = None,
        auth_method: str = "client_secret_basic",
    ) -> dict[str, Any]:
        if auth_method not in ("client_secret_basic", "client_secret_post"):
            raise ValueError(f"Manual client requires confidential auth method, got: {auth_method}")
        uris = redirect_uris or [
            "https://oauth-redirect.googleusercontent.com/r/gemini",
            "https://gemini.google.com/oauth/callback",
        ]
        for uri in uris:
            if not is_allowed_redirect_uri(
                uri,
                allow_loopback_redirect=self.config.allow_loopback_redirect,
                allow_native_loopback_callback=bool(getattr(self.config, "allow_native_loopback_callback", False)),
            ):
                raise ValueError(f"Redirect URI not in allowlist: {uri}")

        client_id = f"manual_{secrets.token_hex(12)}"
        raw_secret = secrets.token_urlsafe(32)
        secret_hash = hash_secret_salted(raw_secret)
        now = int(time.time())
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO clients (
                    client_id, client_name, client_secret_hash,
                    redirect_uris_json, token_endpoint_auth_method, created_at, is_manual
                ) VALUES (?, ?, ?, ?, ?, ?, 1)
                """,
                (client_id, client_name[:120], secret_hash, json.dumps(uris), auth_method, now),
            )
        resp: dict[str, Any] = {
            "client_id": client_id,
            "client_name": client_name[:120],
            "redirect_uris": uris,
            "token_endpoint_auth_method": auth_method,
            "scope": "mcp:read",
        }
        resp["client_secret"] = raw_secret
        return resp

    def _get_client(self, client_id: str) -> dict[str, Any] | None:
        if not client_id:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM clients WHERE client_id = ?", (client_id,)
            ).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["redirect_uris"] = json.loads(d["redirect_uris_json"])
        return d

    # ------------------------------------------------------------------ Authorization

    def _validate_authorize_params(
        self, params: dict[str, str]
    ) -> tuple[bool, dict[str, Any] | str, dict[str, Any] | None]:
        response_type = params.get("response_type", "")
        if response_type != "code":
            return False, "response_type must be 'code'", None

        client_id = params.get("client_id", "").strip()
        client = self._get_client(client_id)
        if client is None:
            return False, "Unknown client_id", None

        redirect_uri = params.get("redirect_uri", "").strip()
        if redirect_uri not in client["redirect_uris"]:
            return False, "redirect_uri does not match registered client redirect_uris", None

        code_challenge = params.get("code_challenge", "").strip()
        code_challenge_method = params.get("code_challenge_method", "").strip()
        if code_challenge_method != "S256":
            return False, "PKCE code_challenge_method must be 'S256' (plain/missing rejected)", None
        if not PKCE_CHALLENGE_RE.match(code_challenge):
            return False, "Invalid or missing PKCE code_challenge", None

        scope_ok, normalized_scope = normalize_scope(params.get("scope"))
        if not scope_ok:
            return False, "Unsupported scope requested; only 'mcp:read' is allowed", None

        state = params.get("state", "")
        if len(state) > MAX_STATE_LENGTH or any(ord(ch) < 32 for ch in state):
            return False, "Invalid state parameter", None

        res_ok, norm_resource = self._validate_resource(params.get("resource"))
        if not res_ok:
            return False, "invalid_target:Requested resource is not valid for this server", None

        return (
            True,
            {
                "client_id": client_id,
                "client_name": client["client_name"],
                "redirect_uri": redirect_uri,
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
                "scope": normalized_scope,
                "state": state,
                "resource": norm_resource,
            },
            client,
        )

    @staticmethod
    def _csrf_binding_hash(info: dict[str, Any]) -> str:
        raw = "|".join([
            str(info.get("client_id", "")),
            str(info.get("redirect_uri", "")),
            str(info.get("code_challenge", "")),
            str(info.get("scope", "")),
            str(info.get("state", "")),
            str(info.get("resource", "")),
        ])
        return sha256_token(raw)

    def render_authorize_get(
        self, params: dict[str, str], *, client_ip: str = ""
    ) -> tuple[int, dict[str, str], str]:
        if client_ip:
            allowed, retry_after = self._authorize_limiter.allow(client_ip)
            if not allowed:
                return (
                    429,
                    {
                        "Content-Type": "application/json; charset=utf-8",
                        "Cache-Control": "no-store",
                        "Retry-After": str(retry_after),
                    },
                    json.dumps({"error": "too_many_requests", "error_description": "Rate limit exceeded"}),
                )
        ok, info_or_err, _client = self._validate_authorize_params(params)
        if not ok:
            err_str = str(info_or_err)
            err_code = "invalid_target" if err_str.startswith("invalid_target:") else "invalid_request"
            err_desc = err_str.split(":", 1)[1] if err_str.startswith("invalid_target:") else err_str
            return (
                400,
                {"Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store"},
                json.dumps({"error": err_code, "error_description": err_desc}),
            )
        assert isinstance(info_or_err, dict)
        nonce = secrets.token_urlsafe(32)
        nonce_hash = sha256_token(nonce)
        binding_hash = self._csrf_binding_hash(info_or_err)
        now = int(time.time())
        expires_at = now + self.config.csrf_nonce_ttl_seconds
        with self._lock:
            self._maybe_prune_expired_locked(now)
            self._conn.execute(
                "INSERT INTO csrf_nonces (nonce_hash, client_id, expires_at, used, binding_hash) VALUES (?, ?, ?, 0, ?)",
                (nonce_hash, info_or_err["client_id"], expires_at, binding_hash),
            )

        esc = html.escape
        resource_input = (
            f'    <input type="hidden" name="resource" value="{esc(info_or_err["resource"])}">\n'
            if info_or_err.get("resource")
            else ""
        )
        body = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Integrity Harness MCP — Access Approval</title>
<style>
body {{ font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; margin: 2rem; }}
.card {{ max-width: 480px; margin: 0 auto; padding: 1.5rem; background: #1e293b; border-radius: 8px; border: 1px solid #334155; }}
label {{ display: block; margin-top: 1rem; font-weight: 600; }}
input[type=password] {{ width: 100%; padding: 0.5rem; margin-top: 0.25rem; box-sizing: border-box; }}
.actions {{ margin-top: 1.25rem; display: flex; gap: 0.75rem; }}
button {{ padding: 0.5rem 1rem; cursor: pointer; }}
</style>
</head>
<body>
<div class="card">
  <h2>Approve MCP Connector Access</h2>
  <p><strong>Client:</strong> {esc(info_or_err['client_name'])} (<code>{esc(info_or_err['client_id'])}</code>)</p>
  <p><strong>Scope:</strong> <code>{esc(info_or_err['scope'])}</code> (Strictly Read-Only)</p>
  <p><strong>Redirect:</strong> <code>{esc(info_or_err['redirect_uri'])}</code></p>
  <form method="POST" action="/oauth/authorize">
    <input type="hidden" name="response_type" value="code">
    <input type="hidden" name="client_id" value="{esc(info_or_err['client_id'])}">
    <input type="hidden" name="redirect_uri" value="{esc(info_or_err['redirect_uri'])}">
    <input type="hidden" name="code_challenge" value="{esc(info_or_err['code_challenge'])}">
    <input type="hidden" name="code_challenge_method" value="S256">
    <input type="hidden" name="scope" value="{esc(info_or_err['scope'])}">
    <input type="hidden" name="state" value="{esc(info_or_err['state'])}">
{resource_input}    <input type="hidden" name="csrf_nonce" value="{esc(nonce)}">
    <label for="owner_pin">Access Approval Passphrase (Owner PIN or Demo Sandbox Passphrase)</label>
    <input id="owner_pin" name="owner_pin" type="password" autocomplete="off" required>
    <div class="actions">
      <button type="submit" name="decision" value="approve">Approve</button>
      <button type="submit" name="decision" value="deny">Deny</button>
    </div>
  </form>
</div>
</body>
</html>"""
        headers = {
            "Content-Type": "text/html; charset=utf-8",
            "Cache-Control": "no-store",
            "Content-Security-Policy": (
                "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'"
            ),
            "Set-Cookie": (
                f"__Host-mcp_csrf={nonce}; Path=/; HttpOnly; Secure; SameSite=Strict; "
                f"Max-Age={int(self.config.csrf_nonce_ttl_seconds)}"
            ),
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "same-origin",
        }
        return 200, headers, body

    @staticmethod
    def _extract_csrf_cookie(cookie_header: str | None) -> str | None:
        if not cookie_header:
            return None
        for part in cookie_header.split(";"):
            seg = part.strip()
            if "=" not in seg:
                continue
            k, v = seg.split("=", 1)
            if k.strip() == "__Host-mcp_csrf":
                return v.strip()
        return None

    def handle_authorize_post(
        self,
        form_params: dict[str, str],
        *,
        client_ip: str,
        cookie_header: str | None = None,
        acl: Any = None,
    ) -> tuple[int, dict[str, str], str]:
        if client_ip:
            allowed, retry_after = self._authorize_post_limiter.allow(client_ip)
            if not allowed:
                return (
                    429,
                    {
                        "Content-Type": "application/json; charset=utf-8",
                        "Cache-Control": "no-store",
                        "Retry-After": str(retry_after),
                    },
                    json.dumps({"error": "too_many_requests", "error_description": "Rate limit exceeded"}),
                )
        ok, info_or_err, _client = self._validate_authorize_params(form_params)
        if not ok:
            err_str = str(info_or_err)
            err_code = "invalid_target" if err_str.startswith("invalid_target:") else "invalid_request"
            err_desc = err_str.split(":", 1)[1] if err_str.startswith("invalid_target:") else err_str
            return (
                400,
                {"Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store"},
                json.dumps({"error": err_code, "error_description": err_desc}),
            )
        assert isinstance(info_or_err, dict)

        # Verify & atomically consume CSRF nonce (with parameter binding & optional __Host-mcp_csrf cookie check)
        csrf_nonce = form_params.get("csrf_nonce", "").strip()
        if not csrf_nonce:
            return (
                403,
                {"Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store"},
                json.dumps({"error": "invalid_csrf", "error_description": "Missing CSRF nonce"}),
            )
        cookie_csrf = self._extract_csrf_cookie(cookie_header)
        if cookie_csrf is not None and not hmac.compare_digest(cookie_csrf, csrf_nonce):
            return (
                403,
                {"Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store"},
                json.dumps({"error": "invalid_csrf", "error_description": "CSRF cookie mismatch"}),
            )
        nonce_hash = sha256_token(csrf_nonce)
        expected_binding = self._csrf_binding_hash(info_or_err)
        now = int(time.time())
        with self._lock:
            self._maybe_prune_expired_locked(now)
            cur = self._conn.execute(
                """
                UPDATE csrf_nonces
                SET used = 1
                WHERE nonce_hash = ? AND client_id = ? AND used = 0 AND expires_at > ?
                  AND (binding_hash = '' OR binding_hash = ?)
                """,
                (nonce_hash, info_or_err["client_id"], now, expected_binding),
            )
            if cur.rowcount != 1:
                return (
                    403,
                    {"Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store"},
                    json.dumps({"error": "invalid_csrf", "error_description": "Invalid, expired, or replayed CSRF nonce"}),
                )

        decision = form_params.get("decision", "approve").strip().lower()
        if decision == "deny":
            loc = append_query_params(
                info_or_err["redirect_uri"],
                {"error": "access_denied", "state": info_or_err["state"]},
            )
            return 302, {"Location": loc, "Cache-Control": "no-store"}, ""

        locked, retry_after = self._check_pin_lockout_persisted(client_ip, now)
        if locked:
            return (
                429,
                {
                    "Content-Type": "application/json; charset=utf-8",
                    "Cache-Control": "no-store",
                    "Retry-After": str(retry_after),
                },
                json.dumps({"error": "too_many_requests", "error_description": "PIN lockout active"}),
            )

        owner_pin = form_params.get("owner_pin", "")
        is_owner_pin = self.verify_owner_pin(owner_pin)
        _demo_ok = self.verify_demo_pin(owner_pin)
        is_demo_pin = (not is_owner_pin) and _demo_ok
        if not is_owner_pin and not is_demo_pin:
            now_locked, lock_s = self._record_pin_failure_persisted(client_ip, now)
            if now_locked:
                return (
                    429,
                    {
                        "Content-Type": "application/json; charset=utf-8",
                        "Cache-Control": "no-store",
                        "Retry-After": str(lock_s),
                    },
                    json.dumps({"error": "too_many_requests", "error_description": "Too many failed PIN attempts"}),
                )
            return (
                403,
                {"Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store"},
                json.dumps({"error": "access_denied", "error_description": "Invalid owner approval PIN"}),
            )

        self._record_pin_success_persisted(client_ip)
        cid = info_or_err["client_id"]
        granted_scope = info_or_err["scope"]
        explicit_role = acl.get_explicit_client_role(cid) if (acl is not None and hasattr(acl, "get_explicit_client_role")) else (acl.get_client_role(cid) if acl is not None else None)
        if explicit_role == "revoked":
            return (
                403,
                {"Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store"},
                json.dumps({"error": "access_denied", "error_description": "Client has been revoked"}),
            )
        if is_demo_pin:
            if explicit_role == "owner":
                return (
                    403,
                    {"Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store"},
                    json.dumps({"error": "access_denied", "error_description": "Owner client cannot authorize with demo passphrase"}),
                )
            granted_scope = "mcp:demo"
            if acl is not None:
                acl.set_client_role(cid, "demo_sandbox", label="demo-oauth")
        else:
            if explicit_role == "demo_sandbox":
                return (
                    403,
                    {"Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store"},
                    json.dumps({"error": "access_denied", "error_description": "Demo sandbox client cannot escalate to owner tier"}),
                )

        raw_code = secrets.token_urlsafe(32)
        code_hash = sha256_token(raw_code)
        expires_at = now + self.config.auth_code_ttl_seconds
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO auth_codes (
                    code_hash, client_id, redirect_uri, code_challenge, scope, expires_at, used, resource, family_id
                ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, '')
                """,
                (
                    code_hash,
                    info_or_err["client_id"],
                    info_or_err["redirect_uri"],
                    info_or_err["code_challenge"],
                    granted_scope,
                    expires_at,
                    info_or_err["resource"],
                ),
            )

        location = append_query_params(
            info_or_err["redirect_uri"],
            {"code": raw_code, "state": info_or_err["state"]},
        )
        return 302, {"Location": location, "Cache-Control": "no-store"}, ""

    # ------------------------------------------------------------------ Token Endpoint

    def _authenticate_client(
        self, params: dict[str, str], authorization_header: str | None
    ) -> tuple[bool, dict[str, Any] | None, str]:
        basic_id: str | None = None
        basic_secret: str | None = None
        if authorization_header and authorization_header.strip().lower().startswith("basic "):
            b64_part = authorization_header.strip()[6:].strip()
            try:
                decoded = base64.b64decode(b64_part, validate=True).decode("utf-8")
                if ":" not in decoded:
                    return False, None, "Malformed Basic authorization header"
                basic_id, basic_secret = decoded.split(":", 1)
            except Exception:
                return False, None, "Invalid Basic authorization encoding"

        body_id = (params.get("client_id") or "").strip() or None
        body_secret = params.get("client_secret")

        if basic_secret is not None and body_secret is not None:
            return False, None, "invalid_request:Multiple client authentication methods provided"

        if basic_id and body_id and basic_id != body_id:
            return False, None, "invalid_request:Mismatched client_id between Basic header and body"

        client_id = basic_id or body_id
        if not client_id:
            return False, None, "Missing client_id"

        client = self._get_client(client_id)
        if client is None:
            return False, None, "Unknown client_id"

        auth_method = client["token_endpoint_auth_method"]
        stored_hash = client["client_secret_hash"]
        if auth_method == "none":
            if basic_secret is not None or body_secret is not None:
                return False, None, "Public client must not supply a client_secret"
            return True, client, ""

        if auth_method == "client_secret_basic":
            if basic_secret is None or body_secret is not None:
                return False, None, "Client must authenticate via HTTP Basic"
            supplied_val = basic_secret
        elif auth_method == "client_secret_post":
            if body_secret is None or basic_secret is not None:
                return False, None, "Client must authenticate via POST body client_secret"
            supplied_val = body_secret
        else:
            supplied_val = basic_secret if basic_secret is not None else body_secret

        if not supplied_val or not stored_hash:
            return False, None, "Client authentication required"
        if not verify_secret_salted(supplied_val, stored_hash):
            return False, None, "Invalid client_secret"
        return True, client, ""

    def _mint_token_pair(
        self,
        *,
        client_id: str,
        scope: str,
        family_id: str,
        resource: str = "",
    ) -> dict[str, Any]:
        now = int(time.time())
        access_token = secrets.token_urlsafe(32)
        refresh_token = secrets.token_urlsafe(32)
        access_hash = sha256_token(access_token)
        refresh_hash = sha256_token(refresh_token)
        with self._lock:
            self._maybe_prune_expired_locked(now)
            self._conn.execute(
                """
                INSERT INTO access_tokens (token_hash, client_id, scope, family_id, expires_at, revoked, resource)
                VALUES (?, ?, ?, ?, ?, 0, ?)
                """,
                (access_hash, client_id, scope, family_id, now + self.config.access_token_ttl_seconds, resource),
            )
            self._conn.execute(
                """
                INSERT INTO refresh_tokens (token_hash, client_id, scope, family_id, expires_at, revoked, revoked_at, resource)
                VALUES (?, ?, ?, ?, ?, 0, 0, ?)
                """,
                (refresh_hash, client_id, scope, family_id, now + self.config.refresh_token_ttl_seconds, resource),
            )
        resp: dict[str, Any] = {
            "token_type": "Bearer",
            "expires_in": self.config.access_token_ttl_seconds,
            "scope": scope,
        }
        resp["access_token"] = access_token
        resp["refresh_token"] = refresh_token
        return resp

    def _revoke_family_locked(self, family_id: str, now: int) -> None:
        if not family_id:
            return
        self._conn.execute(
            "UPDATE refresh_tokens SET revoked = 1, revoked_at = CASE WHEN revoked_at = 0 THEN ? ELSE revoked_at END WHERE family_id = ?",
            (now, family_id),
        )
        self._conn.execute(
            "UPDATE access_tokens SET revoked = 1 WHERE family_id = ?",
            (family_id,),
        )
        self._invalidate_token_cache(family_id=family_id)

    def handle_token_post(
        self, params: dict[str, str], *, authorization_header: str | None
    ) -> tuple[int, dict[str, Any]]:
        auth_ok, client, err_msg = self._authenticate_client(params, authorization_header)
        if not auth_ok or client is None:
            if err_msg.startswith("invalid_request:"):
                return 400, {"error": "invalid_request", "error_description": err_msg.split(":", 1)[1]}
            return 401, {"error": "invalid_client", "error_description": err_msg}

        res_ok, req_resource = self._validate_resource(params.get("resource"))
        if not res_ok:
            return 400, {
                "error": "invalid_target",
                "error_description": "Requested resource is not valid for this server",
            }

        grant_type = (params.get("grant_type") or "").strip()
        now = int(time.time())

        if grant_type == "authorization_code":
            code = (params.get("code") or "").strip()
            redirect_uri = (params.get("redirect_uri") or "").strip()
            code_verifier = (params.get("code_verifier") or "").strip()
            if not code or not redirect_uri or not code_verifier:
                return 400, {
                    "error": "invalid_request",
                    "error_description": "code, redirect_uri, and code_verifier are required",
                }
            code_hash = sha256_token(code)
            verifier_format_ok = bool(PKCE_VERIFIER_RE.match(code_verifier))
            computed_challenge = compute_s256_challenge(code_verifier) if verifier_format_ok else ""
            family_id = secrets.token_hex(16)
            eff_resource = req_resource

            with self._lock:
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    row = self._conn.execute(
                        "SELECT * FROM auth_codes WHERE code_hash = ?", (code_hash,)
                    ).fetchone()
                    if row is None:
                        self._conn.execute("ROLLBACK")
                        return 400, {"error": "invalid_grant", "error_description": "Unknown authorization code"}
                    if int(row["used"]) != 0:
                        # Replay detected: revoke minted token family if present (SEC-07)
                        replayed_family = str(row["family_id"] or "")
                        if replayed_family:
                            self._revoke_family_locked(replayed_family, now)
                        self._conn.execute("COMMIT")
                        return 400, {
                            "error": "invalid_grant",
                            "error_description": "Authorization code already used",
                        }
                    if int(row["expires_at"]) <= now:
                        self._conn.execute("ROLLBACK")
                        return 400, {"error": "invalid_grant", "error_description": "Authorization code expired"}
                    if row["client_id"] != client["client_id"]:
                        self._conn.execute("ROLLBACK")
                        return 400, {"error": "invalid_grant", "error_description": "Authorization code client mismatch"}
                    if row["redirect_uri"] != redirect_uri:
                        self._conn.execute("ROLLBACK")
                        return 400, {"error": "invalid_grant", "error_description": "redirect_uri mismatch"}

                    code_resource = str(row["resource"] or "")
                    if code_resource and req_resource and req_resource != code_resource:
                        self._conn.execute("ROLLBACK")
                        return 400, {
                            "error": "invalid_target",
                            "error_description": "resource mismatch with authorization request",
                        }
                    eff_resource = req_resource or code_resource

                    # Single-use auth_code: burn used=1 immediately on wrong PKCE verifier (DEF-01 / OAuth 2.1)
                    if not verifier_format_ok or not hmac.compare_digest(computed_challenge, row["code_challenge"]):
                        self._conn.execute(
                            "UPDATE auth_codes SET used = 1 WHERE code_hash = ? AND used = 0",
                            (code_hash,),
                        )
                        self._conn.execute("COMMIT")
                        err_desc = (
                            "Invalid PKCE code_verifier format"
                            if not verifier_format_ok
                            else "PKCE S256 verification failed"
                        )
                        return 400, {"error": "invalid_grant", "error_description": err_desc}

                    cur = self._conn.execute(
                        "UPDATE auth_codes SET used = 1, family_id = ? WHERE code_hash = ? AND used = 0",
                        (family_id, code_hash),
                    )
                    if cur.rowcount != 1:
                        self._conn.execute("ROLLBACK")
                        return 400, {
                            "error": "invalid_grant",
                            "error_description": "Authorization code already used",
                        }
                    self._conn.execute("COMMIT")
                except Exception:
                    try:
                        self._conn.execute("ROLLBACK")
                    except Exception:
                        pass
                    raise

            tokens = self._mint_token_pair(
                client_id=client["client_id"],
                scope=row["scope"],
                family_id=family_id,
                resource=eff_resource,
            )
            return 200, tokens

        if grant_type == "refresh_token":
            refresh_token = (params.get("refresh_token") or "").strip()
            if not refresh_token:
                return 400, {"error": "invalid_request", "error_description": "refresh_token required"}
            rt_hash = sha256_token(refresh_token)
            with self._lock:
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    row = self._conn.execute(
                        "SELECT * FROM refresh_tokens WHERE token_hash = ?", (rt_hash,)
                    ).fetchone()
                    if row is None:
                        self._conn.execute("ROLLBACK")
                        return 400, {"error": "invalid_grant", "error_description": "Invalid refresh_token"}
                    if row["client_id"] != client["client_id"]:
                        self._conn.execute("ROLLBACK")
                        return 400, {"error": "invalid_grant", "error_description": "Refresh token client mismatch"}
                    row_resource = str(row["resource"] or "")
                    if row_resource and req_resource and req_resource != row_resource:
                        self._conn.execute("ROLLBACK")
                        return 400, {
                            "error": "invalid_target",
                            "error_description": "resource mismatch with refresh token",
                        }
                    if int(row["revoked"]) != 0:
                        grace_s = int(getattr(self.config, "refresh_grace_seconds", 0) or 0)
                        revoked_at = int(row["revoked_at"] or 0)
                        within_grace = (
                            grace_s > 0
                            and revoked_at > 0
                            and (now - revoked_at) <= grace_s
                            and int(row["expires_at"]) > now
                        )
                        if within_grace:
                            active_sibling = self._conn.execute(
                                "SELECT 1 FROM refresh_tokens WHERE family_id = ? AND revoked = 0 AND expires_at > ? LIMIT 1",
                                (row["family_id"], now),
                            ).fetchone()
                            if active_sibling is not None:
                                self._conn.execute("ROLLBACK")
                                return 400, {
                                    "error": "invalid_grant",
                                    "error_description": "Refresh token recently rotated within grace window; retry with latest token",
                                }
                        self._revoke_family_locked(str(row["family_id"]), now)
                        self._conn.execute("COMMIT")
                        return 400, {
                            "error": "invalid_grant",
                            "error_description": "Refresh token replay detected; token family revoked",
                        }
                    if int(row["expires_at"]) <= now:
                        self._conn.execute("ROLLBACK")
                        return 400, {"error": "invalid_grant", "error_description": "Refresh token expired"}
                    req_scope = (params.get("scope") or "").strip()
                    if str(row["scope"]) == "mcp:demo" and req_scope and req_scope != "mcp:demo":
                        self._conn.execute("ROLLBACK")
                        return 400, {"error": "invalid_scope", "error_description": "Demo refresh token cannot escalate scope"}

                    cur = self._conn.execute(
                        "UPDATE refresh_tokens SET revoked = 1, revoked_at = ? WHERE token_hash = ? AND revoked = 0",
                        (now, rt_hash),
                    )
                    if cur.rowcount != 1:
                        self._conn.execute("ROLLBACK")
                        return 400, {
                            "error": "invalid_grant",
                            "error_description": "Refresh token already rotated",
                        }
                    self._conn.execute("COMMIT")
                except Exception:
                    try:
                        self._conn.execute("ROLLBACK")
                    except Exception:
                        pass
                    raise

            tokens = self._mint_token_pair(
                client_id=client["client_id"],
                scope=row["scope"],
                family_id=row["family_id"],
                resource=req_resource or row_resource,
            )
            return 200, tokens

        return 400, {"error": "unsupported_grant_type", "error_description": "Unsupported grant_type"}

    # ------------------------------------------------------------------ RFC 7009 Token Revocation

    def handle_revoke_post(
        self,
        params: dict[str, str],
        *,
        authorization_header: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """RFC 7009 token revocation endpoint (revokes access or refresh token + family, always 200 on unknown)."""
        caller_client_id: str | None = None
        if authorization_header and authorization_header.strip().lower().startswith("bearer "):
            claims = self.verify_bearer(authorization_header)
            if claims is not None:
                caller_client_id = str(claims["client_id"])
        if caller_client_id is None:
            auth_ok, client, err_msg = self._authenticate_client(params, authorization_header)
            if not auth_ok or client is None:
                if err_msg.startswith("invalid_request:"):
                    return 400, {"error": "invalid_request", "error_description": err_msg.split(":", 1)[1]}
                return 401, {"error": "invalid_client", "error_description": err_msg}
            caller_client_id = str(client["client_id"])

        raw_token = (params.get("token") or "").strip()
        if not raw_token:
            return 400, {"error": "invalid_request", "error_description": "token parameter is required"}

        tok_hash = sha256_token(raw_token)
        now = int(time.time())
        with self._lock:
            self._maybe_prune_expired_locked(now)
            r_row = self._conn.execute(
                "SELECT client_id, family_id FROM refresh_tokens WHERE token_hash = ?",
                (tok_hash,),
            ).fetchone()
            if r_row is not None and str(r_row["client_id"]) == caller_client_id:
                self._revoke_family_locked(str(r_row["family_id"]), now)
                return 200, {"revoked": True}

            a_row = self._conn.execute(
                "SELECT client_id FROM access_tokens WHERE token_hash = ?",
                (tok_hash,),
            ).fetchone()
            if a_row is not None and str(a_row["client_id"]) == caller_client_id:
                self._conn.execute(
                    "UPDATE access_tokens SET revoked = 1 WHERE token_hash = ?",
                    (tok_hash,),
                )
                self._invalidate_token_cache(token_hash=tok_hash)
                return 200, {"revoked": True}

        # RFC 7009 §2.2: unknown or already-revoked tokens still return 200 OK (zero-leak)
        return 200, {"revoked": True}

    # ------------------------------------------------------------------ Authorization Header Verification

    def verify_bearer(self, authorization_header: str | None) -> dict[str, Any] | None:
        if not authorization_header:
            return None
        parts = authorization_header.strip().split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None
        raw_token = parts[1].strip()
        if not raw_token:
            return None
        token_hash = sha256_token(raw_token)
        now_f = time.time()

        if self._token_cache_ttl > 0.0:
            with self._cache_lock:
                cached = self._token_cache.get(token_hash)
                if cached is not None:
                    claims, cache_exp = cached
                    if cache_exp > now_f:
                        return dict(claims)
                    self._token_cache.pop(token_hash, None)

        now = int(now_f)
        with self._lock:
            row = self._conn.execute(
                """
                SELECT client_id, scope, family_id, expires_at, revoked, resource
                FROM access_tokens
                WHERE token_hash = ?
                """,
                (token_hash,),
            ).fetchone()
        if row is None:
            return None
        if int(row["revoked"]) != 0 or int(row["expires_at"]) <= now:
            return None
        scopes = set(str(row["scope"]).split())
        if scopes not in ({"mcp:read"}, {"mcp:demo"}):
            return None
        row_resource = str(row["resource"] or "")
        if row_resource and row_resource not in self._allowed_resources():
            return None

        cid_str = str(row["client_id"])
        claims = {
            "client_id": cid_str,
            "scope": str(row["scope"]),
            "family_id": str(row["family_id"]),
            "vendor_hint": self.get_client_vendor_hint(cid_str),
            "is_demo": (scopes == {"mcp:demo"}),
        }
        if self._token_cache_ttl > 0.0:
            cache_exp = min(float(row["expires_at"]), now_f + self._token_cache_ttl)
            with self._cache_lock:
                if len(self._token_cache) >= 4096:
                    self._token_cache.clear()
                self._token_cache[token_hash] = (dict(claims), cache_exp)
        return claims

    # ------------------------------------------------------------------ Revocable RO API Keys (e.g., Grok)

    def provision_api_key(
        self,
        *,
        name: str,
        ttl_days: int = 90,
        scope: str = "mcp:read",
    ) -> dict[str, Any]:
        """Mint a revocable, read-only hashed Bearer key for external MCP connectors (prints raw key once)."""
        clean_name = (name or "").strip()
        if not re.match(r"^[A-Za-z0-9._-]{2,64}$", clean_name):
            raise ValueError("API key name must match ^[A-Za-z0-9._-]{2,64}$.")
        if scope not in ("mcp:read", "mcp:demo"):
            raise ValueError("Only scopes 'mcp:read' or 'mcp:demo' are allowed for API keys.")
        days = int(ttl_days)
        if days < 1 or days > 365:
            raise ValueError("ttl_days must be between 1 and 365.")

        now = int(time.time())
        expires_at = now + days * 86400
        client_id = f"apikey:{clean_name}"
        family_id = f"apikey:{clean_name}:{secrets.token_hex(8)}"
        raw_key = f"mcpk_{secrets.token_urlsafe(32)}"
        digest = sha256_token(raw_key)

        with self._lock:
            self._conn.execute(
                """
                INSERT INTO access_tokens
                    (token_hash, client_id, scope, family_id, expires_at, revoked)
                VALUES (?, ?, ?, ?, ?, 0)
                """,
                (digest, client_id, scope, family_id, expires_at),
            )
        return {
            "name": clean_name,
            "client_id": client_id,
            "scope": scope,
            "ttl_days": days,
            "expires_at": expires_at,
            "bearer_key": raw_key,
        }

    def revoke_api_key(self, *, name: str) -> int:
        """Revoke all active API keys for the given client label. Returns count revoked."""
        clean_name = (name or "").strip()
        if not re.match(r"^[A-Za-z0-9._-]{2,64}$", clean_name):
            raise ValueError("API key name must match ^[A-Za-z0-9._-]{2,64}$.")
        client_id = f"apikey:{clean_name}"
        with self._lock:
            cur = self._conn.execute(
                "UPDATE access_tokens SET revoked = 1 WHERE client_id = ? AND revoked = 0",
                (client_id,),
            )
            self._invalidate_token_cache(client_id=client_id)
            return int(cur.rowcount)

    def list_api_keys(self) -> list[dict[str, Any]]:
        """List metadata (zero hashes/raw values) for provisioned API key records."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT client_id, scope, expires_at, revoked
                FROM access_tokens
                WHERE client_id LIKE 'apikey:%'
                ORDER BY expires_at DESC
                """
            ).fetchall()
        now = int(time.time())
        return [
            {
                "name": str(r["client_id"])[7:],
                "client_id": str(r["client_id"]),
                "scope": str(r["scope"]),
                "expires_at": int(r["expires_at"]),
                "revoked": bool(r["revoked"]),
                "expired": int(r["expires_at"]) <= now,
            }
            for r in rows
        ]
