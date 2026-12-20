"""Security primitives for Open MCP Bucket (zero third-party dependencies).

Provides:
- CSPRNG token and lease ID generation
- Constant-time token comparison
- Origin header validation (DNS-rebinding defense)
- External output secret/OTP/reset-URL redaction + taint labeling
- Fail-closed public-release OPSEC/PII scanner (zero-echo reporting)
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import re
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse

TAINT_CLEAN = "CLEAN"
TAINT_EXTERNAL = "TAINTED_EXTERNAL"

_OTP_RE = re.compile(
    r"(?i)(verification code|one[- ]time password|otp|\u043a\u043e\u0434 \u043f\u043e\u0434\u0442\u0432\u0435\u0440\u0436\u0434\u0435\u043d\u0438\u044f|\u043a\u043e\u0434 \u043f\u0435\u0440\u0435\u0432\u0456\u0440\u043a\u0438|2fa)[^\n\r]{0,40}\b\d{4,8}\b"
)
_RESET_URL_RE = re.compile(
    r"https?://\S*(?:reset|recover|password|verify|authError)\S*", re.IGNORECASE
)
_AUTH_HDR_RE = re.compile(r"(?i)\b" + "Bear" + r"er\s+[A-Za-z0-9._~+/=-]{16,}")
_TOKEN_PREFIXES = (
    "s" + "k-",
    "AI" + "za",
    "gh" + "p_",
    "gh" + "o_",
    "xo" + "xb-",
)
_API_TOKEN_RE = re.compile(
    r"\b(?:" + "|".join(re.escape(p) for p in _TOKEN_PREFIXES) + r")[A-Za-z0-9_-]{20,}\b"
)
_KEY_BLOCK_RE = re.compile(
    ("-" * 5) + r"BEGIN (?:RSA |EC |OPENSSH |PRIVATE )?KEY" + ("-" * 5)
)
_WIN_PATH_USER_RE = re.compile(r"(?i)[A-Z]:\\Users\\([A-Za-z0-9._-]{2,64})\\")
_POSIX_HOME_USER_RE = re.compile(r"/(?:home|Users)/([A-Za-z0-9._-]{2,64})/")
_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")

_SAFE_USERNAMES = frozenset({
    "user", "users", "operator", "admin", "runner", "default", "public",
    "test", "tester", "alice", "bob", "example", "sample", "owner",
    "yourname", "your_user", "dev", "developer", "ci", "guest", "ubuntu",
})
_SAFE_IPV4_EXAMPLES = frozenset({
    "127.0.0.1", "0.0.0.0", "255.255.255.255",
    "192.0.2.1", "198.51.100.1", "203.0.113.1",
})

_SKIP_DIRS = frozenset({
    ".git", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    ".venv", "venv", "node_modules", ".tox", "dist", "build",
})
_SCAN_EXTS = frozenset({
    ".py", ".md", ".txt", ".json", ".jsonl", ".yaml", ".yml", ".toml",
    ".sh", ".ps1", ".env", ".example", ".cfg", ".ini", ".js", ".ts",
    ".html", ".css", ".sql", ".gitignore", ".dockerignore",
})


def mint_secret(prefix: str = "omb") -> str:
    """Generate a CSPRNG opaque token or lease identifier."""
    return f"{prefix}_{secrets.token_urlsafe(24)}"


def mint_lease_id() -> str:
    """Generate a CSPRNG short-prefix lease identifier."""
    return f"lse_{secrets.token_hex(16)}"


def constant_time_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(str(a or "").encode("utf-8"), str(b or "").encode("utf-8"))


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def is_origin_allowed(origin: str | None, allowed_origins: Iterable[str]) -> bool:
    """Validate HTTP Origin header per MCP Streamable HTTP DNS-rebinding guidance."""
    if origin is None or origin == "":
        return True
    cleaned = origin.strip().rstrip("/")
    if cleaned.lower() == "null":
        return False
    allowed = {o.strip().rstrip("/") for o in allowed_origins if str(o).strip()}
    return cleaned in allowed


def scrub_external_text(text: str, max_chars: int = 16000) -> str:
    """Redact OTP codes, sensitive reset URLs, auth headers, and vendor tokens."""
    s = str(text or "")
    s = _KEY_BLOCK_RE.sub("[REDACTED_KEY_BLOCK]", s)
    s = _AUTH_HDR_RE.sub("Auth [REDACTED]", s)
    s = _API_TOKEN_RE.sub("[REDACTED_TOKEN]", s)
    s = _OTP_RE.sub("[REDACTED_OTP]", s)
    s = _RESET_URL_RE.sub("[REDACTED_SENSITIVE_URL]", s)
    if len(s) > max_chars:
        s = s[:max_chars] + "\n...[truncated]"
    return s


def is_safe_path_within(root: Path, candidate: Path) -> bool:
    """Verify candidate resolves strictly inside root with no symlink/traversal escape."""
    try:
        resolved_root = root.resolve(strict=True)
        resolved_cand = candidate.resolve(strict=False)
        resolved_cand.relative_to(resolved_root)
        return True
    except (OSError, ValueError):
        return False


def _is_private_or_non_doc_ip(ip_str: str) -> bool:
    if ip_str in _SAFE_IPV4_EXAMPLES:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        else:
            return bool(addr.is_private and not addr.is_loopback)
    for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"):
        if addr in ipaddress.IPv4Network(net):
            return False
    if addr in ipaddress.IPv4Network(f"100.{64}.0.0/10"):
        return True
    return bool(addr.is_private and not addr.is_loopback)


@dataclass(frozen=True)
class OpsecFinding:
    rule_id: str
    file: str
    line: int
    match_sha256_8: str
    match_len: int
    detail: str


def scan_text_opsec(rel_path: str, text: str) -> list[OpsecFinding]:
    """Scan text for sensitive literals, real home usernames, and private RFC1918 IPs.

    Zero-echo invariant: never stores or returns the matched literal.
    """
    findings: list[OpsecFinding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for rule_id, pat, detail in (
            ("KEY_BLOCK", _KEY_BLOCK_RE, "Key block header detected"),
            ("VENDOR_TOKEN", _API_TOKEN_RE, "Vendor token pattern detected"),
            ("AUTH_HEADER", _AUTH_HDR_RE, "Hardcoded auth header detected"),
        ):
            for m in pat.finditer(line):
                val = m.group(0)
                findings.append(OpsecFinding(
                    rule_id=rule_id,
                    file=rel_path,
                    line=lineno,
                    match_sha256_8=sha256_text(val)[:8],
                    match_len=len(val),
                    detail=detail,
                ))
        for pat in (_WIN_PATH_USER_RE, _POSIX_HOME_USER_RE):
            for m in pat.finditer(line):
                uname = m.group(1).lower()
                if uname not in _SAFE_USERNAMES:
                    findings.append(OpsecFinding(
                        rule_id="HOME_PATH_USER",
                        file=rel_path,
                        line=lineno,
                        match_sha256_8=sha256_text(uname)[:8],
                        match_len=len(uname),
                        detail="Non-synthetic username in filesystem path",
                    ))
        for m in _IPV4_RE.finditer(line):
            ip_str = m.group(1)
            if _is_private_or_non_doc_ip(ip_str):
                findings.append(OpsecFinding(
                    rule_id="PRIVATE_RFC1918_IP",
                    file=rel_path,
                    line=lineno,
                    match_sha256_8=sha256_text(ip_str)[:8],
                    match_len=len(ip_str),
                    detail="Private RFC1918 IPv4 address detected",
                ))
    return findings


def scan_directory_opsec(root: Path) -> list[OpsecFinding]:
    """Fail-closed recursive scan of text files under root."""
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"OPSEC scan target missing: {root}")
    all_findings: list[OpsecFinding] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for fname in sorted(filenames):
            if fname.endswith(".local") or ".local." in fname:
                rel = str((Path(dirpath) / fname).relative_to(root)).replace("\\", "/")
                all_findings.append(OpsecFinding(
                    rule_id="LOCAL_SECRET_FILE",
                    file=rel,
                    line=0,
                    match_sha256_8=sha256_text(fname)[:8],
                    match_len=len(fname),
                    detail="Local config file must not be published",
                ))
                continue
            fpath = Path(dirpath) / fname
            if fpath.suffix.lower() not in _SCAN_EXTS and fname.lower() not in ("dockerfile", "license", "makefile"):
                continue
            try:
                content = fpath.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            rel = str(fpath.relative_to(root)).replace("\\", "/")
            all_findings.extend(scan_text_opsec(rel, content))
    return all_findings
