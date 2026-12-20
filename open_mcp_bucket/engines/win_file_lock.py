r"""Cross-session Windows file lock built on Win32 LockFileEx (stdlib-only).

Spec: RSI v1.0 Hardened Spec v4/v5 (Stage A, Wave A1).
Target lock file: ./.open-mcp-bucket/locks/convergence.lock

Key guarantees:
- Works across Session 0 (NT SERVICE\*) and interactive user sessions via shared NTFS DACL.
- Uses CreateFileW(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE, OPEN_ALWAYS)
  + LockFileEx(LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY) on byte range [0..1).
- OS kernel automatically releases the lock if the holding process terminates or crashes.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
from contextlib import contextmanager
import os
from pathlib import Path
import time
from typing import Iterator

DEFAULT_LOCK_PATH = Path(r"./.open-mcp-bucket/locks/convergence.lock")

# Win32 constants
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
FILE_SHARE_DELETE = 0x00000004
OPEN_ALWAYS = 4
FILE_ATTRIBUTE_NORMAL = 0x00000080

LOCKFILE_FAIL_IMMEDIATELY = 0x00000001
LOCKFILE_EXCLUSIVE_LOCK = 0x00000002

ERROR_LOCK_VIOLATION = 33
ERROR_SHARING_VIOLATION = 32
ERROR_IO_PENDING = 997
ERROR_ACCESS_DENIED = 5

INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value


class WinFileLockError(OSError):
    """Base error for WinFileLock failures."""


class WinFileLockTimeout(TimeoutError, WinFileLockError):
    """Raised when a lock cannot be acquired within the requested timeout."""


class _OVERLAPPED(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.c_size_t),
        ("InternalHigh", ctypes.c_size_t),
        ("Offset", wintypes.DWORD),
        ("OffsetHigh", wintypes.DWORD),
        ("hEvent", wintypes.HANDLE),
    ]


if os.name == "nt":
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    _kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    _kernel32.CreateFileW.restype = wintypes.HANDLE

    _kernel32.LockFileEx.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(_OVERLAPPED),
    ]
    _kernel32.LockFileEx.restype = wintypes.BOOL

    _kernel32.UnlockFileEx.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(_OVERLAPPED),
    ]
    _kernel32.UnlockFileEx.restype = wintypes.BOOL

    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL
else:
    _kernel32 = None


def _close_handle_silent(handle: int | None) -> None:
    if handle is None or handle == INVALID_HANDLE_VALUE or _kernel32 is None:
        return
    _kernel32.CloseHandle(wintypes.HANDLE(handle))


class WinFileLock:
    """Cross-process / cross-session Windows file lock using LockFileEx."""

    def __init__(
        self,
        path: str | Path = DEFAULT_LOCK_PATH,
        *,
        timeout_s: float = 10.0,
        poll_interval_s: float = 0.025,
        exclusive: bool = True,
        create_parents: bool = True,
    ) -> None:
        if os.name != "nt":
            raise NotImplementedError("WinFileLock requires Windows (os.name == 'nt')")
        if timeout_s < 0:
            raise ValueError("timeout_s must be >= 0")
        if poll_interval_s <= 0:
            raise ValueError("poll_interval_s must be > 0")
        self.path = Path(path)
        self.timeout_s = float(timeout_s)
        self.poll_interval_s = float(poll_interval_s)
        self.exclusive = bool(exclusive)
        self.create_parents = bool(create_parents)
        self._handle: int | None = None

    @property
    def is_locked(self) -> bool:
        return self._handle is not None

    def _open_handle(self) -> int:
        if self.create_parents:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        access = GENERIC_READ | GENERIC_WRITE if self.exclusive else GENERIC_READ
        share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
        handle = _kernel32.CreateFileW(
            str(self.path),
            access,
            share,
            None,
            OPEN_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        if handle == INVALID_HANDLE_VALUE or handle is None:
            err = ctypes.get_last_error()
            raise WinFileLockError(err, f"CreateFileW failed for {self.path} (WinError {err})")
        return int(handle)

    def acquire(self, *, timeout_s: float | None = None, blocking: bool = True) -> bool:
        """Acquire the LockFileEx byte-range lock.

        Returns True if acquired. If blocking=False and lock is held, returns False.
        If blocking=True and timeout expires, raises WinFileLockTimeout.
        """
        if self._handle is not None:
            return True

        effective_timeout = self.timeout_s if timeout_s is None else float(timeout_s)
        if effective_timeout < 0:
            raise ValueError("timeout_s must be >= 0")

        deadline = time.monotonic() + effective_timeout
        flags = LOCKFILE_FAIL_IMMEDIATELY | (LOCKFILE_EXCLUSIVE_LOCK if self.exclusive else 0)

        handle: int | None = None
        try:
            while True:
                try:
                    handle = self._open_handle()
                    break
                except WinFileLockError as exc:
                    if exc.errno in (ERROR_SHARING_VIOLATION, ERROR_ACCESS_DENIED):
                        if not blocking:
                            return False
                        if time.monotonic() >= deadline:
                            raise WinFileLockTimeout(
                                f"Timed out opening lock file {self.path} after {effective_timeout:.3f}s"
                            ) from exc
                        time.sleep(min(self.poll_interval_s, max(0.005, deadline - time.monotonic())))
                        continue
                    raise

            overlapped = _OVERLAPPED()
            while True:
                ok = _kernel32.LockFileEx(
                    wintypes.HANDLE(handle),
                    flags,
                    0,
                    1,
                    0,
                    ctypes.byref(overlapped),
                )
                if ok:
                    self._handle = handle
                    handle = None
                    return True

                err = ctypes.get_last_error()
                if err in (ERROR_LOCK_VIOLATION, ERROR_IO_PENDING):
                    if not blocking:
                        return False
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise WinFileLockTimeout(
                            f"Timed out acquiring Win32 LockFileEx on {self.path} after {effective_timeout:.3f}s"
                        )
                    time.sleep(min(self.poll_interval_s, remaining))
                    continue

                raise WinFileLockError(err, f"LockFileEx failed on {self.path} (WinError {err})")
        finally:
            if handle is not None:
                _close_handle_silent(handle)

    def release(self) -> None:
        """Release the lock and close the underlying Win32 handle (idempotent)."""
        handle = self._handle
        if handle is None:
            return
        self._handle = None
        try:
            overlapped = _OVERLAPPED()
            _kernel32.UnlockFileEx(
                wintypes.HANDLE(handle),
                0,
                1,
                0,
                ctypes.byref(overlapped),
            )
        finally:
            _close_handle_silent(handle)

    def __enter__(self) -> WinFileLock:
        self.acquire(blocking=True)
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.release()

    def __del__(self) -> None:
        try:
            self.release()
        except Exception:
            pass


@contextmanager
def win_file_lock(
    path: str | Path = DEFAULT_LOCK_PATH,
    *,
    timeout_s: float = 10.0,
    poll_interval_s: float = 0.025,
    exclusive: bool = True,
    create_parents: bool = True,
) -> Iterator[WinFileLock]:
    """Context manager wrapper around WinFileLock."""
    lock = WinFileLock(
        path,
        timeout_s=timeout_s,
        poll_interval_s=poll_interval_s,
        exclusive=exclusive,
        create_parents=create_parents,
    )
    lock.acquire(blocking=True)
    try:
        yield lock
    finally:
        lock.release()
