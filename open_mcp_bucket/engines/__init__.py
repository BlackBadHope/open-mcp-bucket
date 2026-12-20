"""Real production-extracted generic engines (sanitized of private paths/ISP data).

Modules ported from the operator-tools runtime:
- `blind_verify`: Real blind verification runner & digest attestation.
- `convergence_gate`: Real AST/convergence gate for Dual-Wave RSI.
- `rsi_bus`: Ed25519-signed job/event bus with replay & taint guards.
- `v5_security_ratchet`: Win32 write-through atomic replace, symlink/hardlink guards,
  irreversible session taint, Merkle root anchoring, and killswitch checks.
- `win_file_lock`: Cross-session Win32 LockFileEx kernel lock.
- `oauth`: OAuth 2.1 + PKCE + SQLite token store (reference module; plug in config/security).
"""
from __future__ import annotations

__all__ = [
    "blind_verify",
    "convergence_gate",
    "oauth",
    "rsi_bus",
    "v5_security_ratchet",
    "win_file_lock",
]