"""Deterministic read-only route compiler with fail-closed regex validation and bounded RAM TTL cache."""
from __future__ import annotations

import re
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Callable


@dataclass(frozen=True)
class RouteSpec:
    route_id: str
    description: str
    param_patterns: dict[str, str]
    handler: Callable[[dict[str, Any]], dict[str, Any]]
    cache_ttl_s: float = 0.0


class DeterministicRouter:
    """Executes only pre-registered read-only routes with strict scalar parameter validation."""

    def __init__(self, max_cache_entries: int = 256) -> None:
        self._routes: dict[str, RouteSpec] = {}
        self._compiled: dict[str, dict[str, re.Pattern[str]]] = {}
        self._lock = threading.Lock()
        self._max_cache_entries = max(16, int(max_cache_entries))
        self._cache: OrderedDict[tuple[str, tuple[tuple[str, str], ...]], tuple[float, dict[str, Any]]] = OrderedDict()

    def register(self, spec: RouteSpec) -> None:
        if not spec.route_id or spec.route_id in self._routes:
            raise ValueError(f"Invalid or duplicate route_id: {spec.route_id}")
        compiled = {k: re.compile(pat) for k, pat in spec.param_patterns.items()}
        self._routes[spec.route_id] = spec
        self._compiled[spec.route_id] = compiled

    def list_routes(self) -> list[dict[str, Any]]:
        return [
            {
                "route_id": r.route_id,
                "description": r.description,
                "params": list(r.param_patterns.keys()),
                "cache_ttl_s": r.cache_ttl_s,
            }
            for r in sorted(self._routes.values(), key=lambda x: x.route_id)
        ]

    def invoke(self, route_id: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        if route_id not in self._routes:
            raise KeyError(f"Unknown route_id: {route_id}")
        spec = self._routes[route_id]
        compiled = self._compiled[route_id]
        if params is not None and not isinstance(params, dict):
            raise ValueError("Route params must be a JSON object.")
        raw_params = dict(params or {})
        unexpected = set(raw_params.keys()) - set(spec.param_patterns.keys())
        if unexpected:
            raise ValueError(f"Unexpected parameter(s): {sorted(unexpected)}")
        clean: dict[str, str] = {}
        for key, pat in compiled.items():
            if key not in raw_params:
                raise ValueError(f"Missing required parameter: {key}")
            raw_val = raw_params[key]
            if isinstance(raw_val, (bool, dict, list)) or raw_val is None:
                raise ValueError(f"Parameter '{key}' must be a string or number.")
            val = str(raw_val)
            if not pat.fullmatch(val):
                raise ValueError(f"Unsafe or invalid parameter value for '{key}'.")
            clean[key] = val

        cache_key = (route_id, tuple(sorted(clean.items())))
        if spec.cache_ttl_s > 0:
            now = time.monotonic()
            with self._lock:
                hit = self._cache.get(cache_key)
                if hit and hit[0] > now:
                    self._cache.move_to_end(cache_key)
                    return dict(hit[1])
                if hit:
                    self._cache.pop(cache_key, None)

        result = spec.handler(clean)
        if spec.cache_ttl_s > 0:
            with self._lock:
                self._cache[cache_key] = (time.monotonic() + spec.cache_ttl_s, dict(result))
                self._cache.move_to_end(cache_key)
                while len(self._cache) > self._max_cache_entries:
                    self._cache.popitem(last=False)
        return result
