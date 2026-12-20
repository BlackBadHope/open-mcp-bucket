"""Open MCP Bucket: self-hosted modular MCP gateway, Aegis harness, and durable worker pool."""

from .aegis import AegisHarness
from .arbiter import DualArbiter
from .pantheon import PantheonRouter
from .pool import WorkerPool
from .router import DeterministicRouter
from .rsi_gate import RsiConvergenceGate
from .syzygy import SyzygyMatcher

__all__ = [
    "AegisHarness",
    "DeterministicRouter",
    "DualArbiter",
    "PantheonRouter",
    "RsiConvergenceGate",
    "SyzygyMatcher",
    "WorkerPool",
]
__version__ = "0.4.0"
