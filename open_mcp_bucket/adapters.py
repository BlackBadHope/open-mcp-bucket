"""Pluggable, ToS-compliant LLM vendor adapter layer.

Supports official BYO-key APIs, local inference engines (Ollama / vLLM), and
user-authorized local worker protocol bridges. Consumer web-UI scrapers, cookie
extractors, and anti-bot bypass code are intentionally excluded.
"""
from __future__ import annotations

import ipaddress
import json
import os
import socket
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass
from urllib.parse import urlparse


@dataclass(frozen=True)
class AdapterResult:
    vendor: str
    model: str
    text: str
    ok: bool = True
    error: str | None = None


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def _is_loopback_host(hostname: str | None) -> bool:
    if not hostname:
        return False
    h = hostname.strip().lower()
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _unwrap_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _is_blocked_metadata_host(hostname: str | None, is_local: bool = False) -> bool:
    if not hostname:
        return True
    h = hostname.strip().lower()
    if h == "metadata.google.internal":
        return True
    try:
        addr = _unwrap_ip(ipaddress.ip_address(h))
        return bool(addr.is_link_local or addr.is_multicast or addr.is_unspecified)
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(h, None)
    except socket.gaierror:
        return False
    for info in infos:
        raw_ip = info[4][0]
        try:
            addr = _unwrap_ip(ipaddress.ip_address(raw_ip))
        except ValueError:
            continue
        if addr.is_link_local or addr.is_multicast or addr.is_unspecified:
            return True
        if not is_local and addr.is_loopback:
            return True
    return False


class VendorAdapter(ABC):
    """Abstract adapter interface implemented by each authorized vendor backend."""

    vendor_name: str

    @abstractmethod
    def invoke(self, prompt: str, system: str = "", timeout_s: int = 30) -> AdapterResult:
        raise NotImplementedError


class EchoAdapter(VendorAdapter):
    """Deterministic zero-cost local adapter for CI, demos, and smoke tests."""

    vendor_name = "echo"

    def invoke(self, prompt: str, system: str = "", timeout_s: int = 30) -> AdapterResult:
        prefix = f"[system:{len(system)}] " if system else ""
        return AdapterResult(vendor=self.vendor_name, model="echo-v1", text=f"{prefix}ECHO: {prompt}")


class OpenAICompatibleAdapter(VendorAdapter):
    """Official OpenAI-compatible Chat Completions adapter (BYO key or local vLLM/Ollama)."""

    def __init__(
        self,
        vendor_name: str = "openai-compat",
        base_url: str | None = None,
        api_key_env: str = "OPENAI_API_KEY",
        model: str = "gpt-4o-mini",
    ) -> None:
        self.vendor_name = vendor_name
        self.base_url = (base_url or os.environ.get("OMB_OPENAI_BASE_URL") or "https://api.openai.com/v1").rstrip("/")
        self.api_key_env = api_key_env
        self.model = model
        self._opener = urllib.request.build_opener(_NoRedirectHandler())

    def invoke(self, prompt: str, system: str = "", timeout_s: int = 30) -> AdapterResult:
        parsed = urlparse(self.base_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return AdapterResult(vendor=self.vendor_name, model=self.model, text="", ok=False, error="invalid_base_url")
        is_local = _is_loopback_host(parsed.hostname)
        if _is_blocked_metadata_host(parsed.hostname, is_local=is_local):
            return AdapterResult(vendor=self.vendor_name, model=self.model, text="", ok=False, error="blocked_metadata_host")
        if not is_local and parsed.scheme != "https":
            return AdapterResult(vendor=self.vendor_name, model=self.model, text="", ok=False, error="https_required_for_remote_host")
        api_key = os.environ.get(self.api_key_env, "").strip()
        if not api_key and not is_local:
            return AdapterResult(vendor=self.vendor_name, model=self.model, text="", ok=False, error=f"Missing env {self.api_key_env}")
        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        body = json.dumps({"model": self.model, "messages": messages}).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        req = urllib.request.Request(f"{self.base_url}/chat/completions", data=body, headers=headers, method="POST")
        try:
            with self._opener.open(req, timeout=timeout_s) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            text = data["choices"][0]["message"]["content"]
            return AdapterResult(vendor=self.vendor_name, model=self.model, text=text)
        except (urllib.error.URLError, KeyError, ValueError, TimeoutError) as exc:
            return AdapterResult(vendor=self.vendor_name, model=self.model, text="", ok=False, error=str(exc))


class AdapterRegistry:
    """Registry of authorized vendor adapters configured by the host operator."""

    def __init__(self) -> None:
        self._adapters: dict[str, VendorAdapter] = {}

    def register(self, adapter: VendorAdapter) -> None:
        self._adapters[adapter.vendor_name] = adapter

    def get(self, vendor_name: str) -> VendorAdapter:
        if vendor_name not in self._adapters:
            raise KeyError(f"Unknown adapter: {vendor_name}")
        return self._adapters[vendor_name]

    def list_names(self) -> list[str]:
        return sorted(self._adapters.keys())
