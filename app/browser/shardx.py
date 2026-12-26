"""ShardBrowser (ShardX Launcher) Local API client and Patchright CDP backend.

ShardBrowser 负责指纹与登录态，CreatorHub 通过官方本地自动化 API 管理代理、
持久配置与窗口启停，再用 CDP 接管页面。账号首次打开时可按需自动创建代理与
持久配置（持久化绑定到账号，后续复用同一配置）。
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import time
from contextlib import suppress
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx

from .backends import SHARDX_BACKEND, BrowserBackendUnavailableError
from .identity import Identity, resolve_effective_fingerprint_traits

_log = logging.getLogger("creatorhub.browser.shardx")

_SHARDX_FINGERPRINT_PLATFORMS = {
    "windows": "Windows",
    "macos": "macOS",
    "linux": "Linux",
}


class ShardxError(RuntimeError):
    """Raised when ShardBrowser Local API rejects or fails a request."""


class ShardxApiError(ShardxError):
    """HTTP error from ShardBrowser Local API, retaining status code for 404 handling."""

    def __init__(self, message: str, *, status_code: int = 0):
        super().__init__(message)
        self.status_code = int(status_code or 0)


class ShardxUnavailableError(BrowserBackendUnavailableError):
    """Raised when ShardBrowser Local API is unreachable or not configured."""


@dataclass
class ShardxCdpSession:
    browser: Any
    context: Any
    profile_id: str
    profile_name: str
    ws_url: str
    started_by_us: bool = False
    last_used: float = 0.0


def shardx_proxy_signature(proxy: str) -> str:
    """Stable signature for an account proxy string (empty when direct)."""
    raw = str(proxy or "").strip()
    if not raw:
        return ""
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def _shardx_platform_label(identity: Identity) -> str:
    stored = str(getattr(identity, "external_platform", "") or "").strip()
    if stored:
        low = stored.lower()
        if low in _SHARDX_FINGERPRINT_PLATFORMS:
            return _SHARDX_FINGERPRINT_PLATFORMS[low]
        if stored in _SHARDX_FINGERPRINT_PLATFORMS.values():
            return stored
    traits = resolve_effective_fingerprint_traits(identity)
    plat = str(traits.get("platform") or "windows").strip().lower()
    return _SHARDX_FINGERPRINT_PLATFORMS.get(plat, "Windows")


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _mint_jwt(secret: str, *, ttl_seconds: int = 600) -> str:
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {"sub": "shardx-api", "iat": now, "exp": now + max(60, int(ttl_seconds))}
    signing_input = (
        _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        + "."
        + _b64url(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    )
    signature = hmac.new(
        secret.encode("utf-8"), signing_input.encode("ascii"), hashlib.sha256
    ).digest()
    return signing_input + "." + _b64url(signature)


def _extract_entity_id(payload: Any, keys: tuple[str, ...] = ("id",)) -> str:
    if isinstance(payload, list):
        for item in payload:
            found = _extract_entity_id(item, keys)
            if found:
                return found
        return ""
    if not isinstance(payload, dict):
        return ""
    for key in keys:
        value = payload.get(key)
        if value is not None and str(value).strip():
            return str(value).strip()
    meta = payload.get("_meta")
    if isinstance(meta, dict):
        for key in (*keys, "id"):
            value = meta.get(key)
            if value is not None and str(value).strip():
                return str(value).strip()
    for nested_key in ("profile", "proxy", "data", "item", "result"):
        nested = payload.get(nested_key)
        if isinstance(nested, dict):
            found = _extract_entity_id(nested, keys)
            if found:
                return found
    return ""


def _profile_proxy_id(detail: Any) -> str:
    if not isinstance(detail, dict):
        return ""
    meta = detail.get("_meta")
    if isinstance(meta, dict):
        value = str(meta.get("proxy_id") or "").strip()
        if value:
            return value
    value = detail.get("proxy_id")
    return str(value or "").strip()


def _normalize_gateway_payload(payload: Any) -> Any:
    # Some launcher versions wrap responses as {"data": ...}; accept both.
    if isinstance(payload, dict) and set(payload.keys()) == {"data"}:
        return payload.get("data")
    return payload


def _extract_cdp_endpoint(data: Any) -> str:
    if not isinstance(data, dict):
        return ""
    cdp = data.get("cdp")
    if isinstance(cdp, dict):
        ws = str(
            cdp.get("web_socket_debugger_url")
            or cdp.get("webSocketDebuggerUrl")
            or cdp.get("ws")
            or ""
        ).strip()
        if ws:
            return ws
        http_url = str(cdp.get("http_url") or cdp.get("httpUrl") or "").strip()
        if http_url:
            return http_url
    for key in ("web_socket_debugger_url", "webSocketDebuggerUrl", "ws_url", "ws"):
        value = str(data.get(key) or "").strip()
        if value:
            return value
    return ""


def _normalize_profile_list_row(item: dict[str, Any]) -> dict[str, Any]:
    meta = item.get("_meta") if isinstance(item.get("_meta"), dict) else {}
    profile_id = (
        item.get("id") or item.get("profile_id") or meta.get("id") or ""
    )
    return {
        "profile_id": str(profile_id or "").strip(),
        "id": str(profile_id or "").strip(),
        "name": str(item.get("name") or "").strip(),
        "proxy_id": str(item.get("proxy_id") or meta.get("proxy_id") or "").strip(),
        "folder": str(item.get("folder") or meta.get("folder") or "").strip(),
        "notes": str(item.get("notes") or "").strip(),
        "running": bool(item.get("running", False)),
        "pid": item.get("pid"),
        "cdp": item.get("cdp") if isinstance(item.get("cdp"), dict) else None,
        "last_launched_at": str(
            item.get("last_launched_at") or meta.get("last_launched_at") or ""
        ).strip(),
        "created_at": str(item.get("created_at") or meta.get("created_at") or "").strip(),
    }


def _normalize_proxy_row(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(item.get("id") or item.get("proxy_id") or "").strip(),
        "name": str(item.get("name") or "").strip(),
        "kind": str(item.get("kind") or "").strip(),
        "host": str(item.get("host") or "").strip(),
        "port": item.get("port"),
        "country": str(item.get("country") or "").strip(),
    }


def proxy_create_name(identity: Identity, signature: str) -> str:
    platform = str(getattr(identity, "platform", "") or "browser").strip().lower()
    scope = (
        f"acc{identity.account_id}"
        if identity.account_id is not None
        else f"seed{str(getattr(identity, 'fp_seed', '') or '0')[:8]}"
    )
    return f"CreatorHub-{platform}-{scope}-{signature[:6]}"[:100]


def default_profile_name(identity: Identity) -> str:
    platform = str(getattr(identity, "platform", "") or "browser").strip().lower()
    if identity.account_id is not None:
        return f"CreatorHub-{platform}-acc{identity.account_id}"[:100]
    return f"CreatorHub-{platform}-{str(getattr(identity, 'fp_seed', '') or '0')[:8]}"[:100]


class ShardxClient:
    """Async client for ShardX Launcher local automation API (default 127.0.0.1:40325)."""

    def __init__(
        self,
        api_url: str = "http://127.0.0.1:40325",
        *,
        api_token: str = "",
        api_secret: str = "",
        timeout: float = 30.0,
        open_timeout: float = 120.0,
    ):
        self.api_url = str(api_url or "http://127.0.0.1:40325").strip().rstrip("/")
        self.api_token = str(api_token or "").strip()
        self.api_secret = str(api_secret or "").strip()
        self.timeout = max(3.0, float(timeout))
        self.open_timeout = max(self.timeout, float(open_timeout))

    def _headers(self, *, authenticated: bool = True) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        if authenticated:
            token = self.api_token or (
                _mint_jwt(self.api_secret) if self.api_secret else ""
            )
            if not token:
                raise ShardxUnavailableError(
                    "ShardBrowser 自动化 API 尚未配置：请在 ShardBrowser 设置 → 自动化 API 中启用，"
                    "或在 CreatorHub 中填写 API Secret / Token"
                )
            headers["Authorization"] = f"Bearer {token}"
        return headers

    async def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any | None = None,
        authenticated: bool = True,
        timeout: float | None = None,
    ) -> Any:
        url = f"{self.api_url}{path}"
        req_timeout = self.timeout if timeout is None else max(3.0, float(timeout))
        try:
            headers = self._headers(authenticated=authenticated)
            async with httpx.AsyncClient(
                trust_env=False,
                timeout=req_timeout,
            ) as client:
                resp = await client.request(
                    method.upper(),
                    url,
                    json=json_body,
                    headers=headers,
                )
        except (ShardxUnavailableError, ShardxError):
            raise
        except httpx.ConnectError as exc:
            raise ShardxUnavailableError(
                f"无法连接 ShardBrowser 自动化接口（{self.api_url}），"
                "请确认 ShardBrowser / ShardX Launcher 已启动，且设置 → 自动化 API 已启用"
            ) from exc
        except httpx.TimeoutException as exc:
            if "/start" in path:
                raise ShardxUnavailableError(
                    f"ShardBrowser 启动配置超时（已等待 {int(req_timeout)} 秒），"
                    "请确认 ShardBrowser 窗口状态后重试"
                ) from exc
            raise ShardxUnavailableError(
                f"连接 ShardBrowser 自动化接口超时（{self.api_url}）"
            ) from exc
        except httpx.HTTPError as exc:
            raise ShardxUnavailableError(
                f"访问 ShardBrowser 自动化接口失败：{type(exc).__name__}"
            ) from exc

        if resp.status_code == 401 or resp.status_code == 403:
            raise ShardxApiError(
                "ShardBrowser 自动化 API 鉴权失败，请在 ShardBrowser 设置 → 自动化 API 中确认已启用，"
                "并检查 CreatorHub 中的 API Secret / Token 是否与当前设置一致",
                status_code=resp.status_code,
            )
        try:
            data = resp.json() if resp.content else {}
        except ValueError:
            data = None
        if resp.status_code >= 400:
            message = ""
            if isinstance(data, dict):
                message = str(
                    data.get("error")
                    or data.get("message")
                    or data.get("detail")
                    or ""
                ).strip()
            elif isinstance(data, str):
                message = data.strip()
            if resp.status_code == 404 and not message:
                message = "ShardBrowser 配置或资源不存在"
            if not message:
                message = f"ShardBrowser 本地接口返回 HTTP {resp.status_code}"
            raise ShardxApiError(message[:500], status_code=resp.status_code)
        if data is None:
            raise ShardxApiError(
                f"ShardBrowser 接口返回了非 JSON 响应（HTTP {resp.status_code}）",
                status_code=resp.status_code,
            )
        return _normalize_gateway_payload(data)

    async def health(self) -> dict[str, Any]:
        data = await self._request("GET", "/health", authenticated=False, timeout=8.0)
        return data if isinstance(data, dict) else {"ok": True}

    async def status(self) -> dict[str, Any]:
        health = await self.health()
        profiles = await self.list_profiles()
        running = await self.list_running()
        proxies = await self.list_proxies()
        safe_health = {
            key: health.get(key)
            for key in ("ok", "version", "name", "status")
            if key in health
        }
        return {
            "ok": True,
            "api_url": self.api_url,
            "message": "ShardBrowser 自动化 API 已就绪（接口与鉴权验证通过）",
            "profile_count": len(profiles),
            "running_count": len(running),
            "proxy_count": len(proxies),
            "launcher": safe_health,
        }

    async def list_profiles(self) -> list[dict[str, Any]]:
        data = await self._request("GET", "/profiles")
        raw_list = data if isinstance(data, list) else (
            data.get("profiles") if isinstance(data, dict) else []
        ) or []
        rows = []
        for item in raw_list:
            if not isinstance(item, dict):
                continue
            row = _normalize_profile_list_row(item)
            if row["profile_id"]:
                rows.append(row)
        return rows

    async def get_profile(self, profile_id: str) -> dict[str, Any]:
        pid = str(profile_id or "").strip()
        if not pid:
            raise ShardxError("ShardBrowser 配置 ID 不能为空")
        data = await self._request("GET", f"/profiles/{quote(pid, safe='')}")
        if not isinstance(data, dict):
            raise ShardxError("ShardBrowser 配置详情返回格式异常")
        return data

    async def list_running(self) -> list[dict[str, Any]]:
        data = await self._request("GET", "/running")
        raw = data if isinstance(data, list) else (
            data.get("running") if isinstance(data, dict) else []
        ) or []
        rows = []
        for item in raw:
            if not isinstance(item, dict):
                continue
            pid = str(item.get("profile_id") or item.get("id") or "").strip()
            if pid:
                rows.append({**item, "profile_id": pid})
        return rows

    async def find_running(self, profile_id: str) -> dict[str, Any]:
        pid = str(profile_id or "").strip()
        for row in await self.list_running():
            if str(row.get("profile_id") or "").strip() == pid:
                return row
        return {}

    async def start_profile(
        self,
        profile_id: str,
        *,
        headless: bool | str = False,
        lean: bool = False,
    ) -> dict[str, Any]:
        pid = str(profile_id or "").strip()
        if not pid:
            raise ShardxError("ShardBrowser 配置 ID 不能为空")
        body: dict[str, Any] = {"headless": headless}
        if lean:
            body["lean"] = True
        data = await self._request(
            "POST",
            f"/profiles/{quote(pid, safe='')}/start",
            json_body=body,
            timeout=self.open_timeout,
        )
        return data if isinstance(data, dict) else {}

    async def stop_profile(self, profile_id: str) -> None:
        pid = str(profile_id or "").strip()
        if not pid:
            return
        await self._request(
            "POST",
            f"/profiles/{quote(pid, safe='')}/stop",
            json_body={},
            timeout=self.timeout,
        )

    async def delete_profile(self, profile_id: str) -> None:
        pid = str(profile_id or "").strip()
        if not pid:
            return
        await self._request("DELETE", f"/profiles/{quote(pid, safe='')}")

    async def delete_proxy(self, proxy_id: str) -> None:
        pid = str(proxy_id or "").strip()
        if not pid:
            return
        await self._request("DELETE", f"/proxies/{quote(pid, safe='')}")

    async def new_fingerprint(self, platform_label: str = "") -> dict[str, Any]:
        label = str(platform_label or "").strip()
        path = (
            f"/fingerprint/new/{quote(label, safe='')}"
            if label else "/fingerprint/new"
        )
        data = await self._request("GET", path, timeout=20.0)
        fp = data.get("fingerprint") if isinstance(data, dict) else None
        if not isinstance(fp, dict):
            fp = data if isinstance(data, dict) else None
        if not isinstance(fp, dict) or not fp:
            raise ShardxError("ShardBrowser 未返回有效的指纹配置")
        # Keep only fingerprint configuration; launcher metadata is added on create.
        clean = dict(fp)
        clean.pop("_meta", None)
        clean.pop("platform", None)
        return clean

    async def create_profile(
        self,
        *,
        name: str,
        fingerprint: dict[str, Any],
        proxy_id: str = "",
        notes: str = "CreatorHub 自动管理",
        folder: str = "CreatorHub",
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "name": str(name or "").strip()[:120],
            "notes": str(notes or "").strip(),
            "folder": str(folder or "").strip(),
            "fingerprint": fingerprint,
        }
        if str(proxy_id or "").strip():
            payload["proxy_id"] = str(proxy_id).strip()
        data = await self._request("POST", "/profiles", json_body=payload, timeout=30.0)
        return data if isinstance(data, dict) else {}

    async def patch_profile(self, profile_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        pid = str(profile_id or "").strip()
        if not pid:
            raise ShardxError("ShardBrowser 配置 ID 不能为空")
        data = await self._request(
            "PATCH",
            f"/profiles/{quote(pid, safe='')}",
            json_body=patch,
        )
        return data if isinstance(data, dict) else {}

    async def list_proxies(self) -> list[dict[str, Any]]:
        data = await self._request("GET", "/proxies")
        raw = data if isinstance(data, list) else (
            data.get("proxies") if isinstance(data, dict) else []
        ) or []
        rows = []
        for item in raw:
            if not isinstance(item, dict):
                continue
            row = _normalize_proxy_row(item)
            if row["id"]:
                rows.append(row)
        return rows

    async def create_proxy(
        self,
        proxy: str,
        *,
        name: str,
        country: str = "",
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "proxy": str(proxy or "").strip(),
            "name": str(name or "").strip()[:100],
        }
        if str(country or "").strip():
            body["country"] = str(country).strip().upper()
        data = await self._request("POST", "/proxies", json_body=body, timeout=30.0)
        return data if isinstance(data, dict) else {}


def _persist_binding(identity: Identity) -> None:
    """Persist ShardX binding metadata for a durable CreatorHub account."""
    if identity.account_id is None:
        return
    try:
        from app.db import get_session
        from app.models import DouyinAccount

        with get_session() as session:
            account = session.get(DouyinAccount, identity.account_id)
            if account is None:
                return
            updates = {
                "external_profile_id": str(identity.external_profile_id or "").strip(),
                "external_profile_name": str(identity.external_profile_name or "").strip()[:120],
                "external_proxy_id": str(identity.external_proxy_id or "").strip(),
                "external_proxy_signature": str(identity.external_proxy_signature or "").strip(),
                "external_platform": str(identity.external_platform or "").strip(),
                "external_fingerprint_json": str(identity.external_fingerprint_json or ""),
            }
            changed = False
            for field_name, value in updates.items():
                if getattr(account, field_name, "") != value:
                    setattr(account, field_name, value)
                    changed = True
            if changed:
                session.add(account)
                session.commit()
    except Exception as exc:  # pragma: no cover - DB unavailable in isolated runtime
        _log.warning("持久化 ShardBrowser 绑定信息失败(account=%s): %r", identity.account_id, exc)


class ShardxCdpBackend:
    """Manage Patchright CDP connections against ShardBrowser-owned profiles."""

    name = SHARDX_BACKEND
    label = "ShardBrowser"

    def __init__(
        self,
        playwright: Any,
        *,
        api_url: str = "http://127.0.0.1:40325",
        api_token: str = "",
        api_secret: str = "",
        close_on_idle: bool = True,
        auto_provision: bool = True,
    ):
        self.playwright = playwright
        self.close_on_idle = bool(close_on_idle)
        self.auto_provision = bool(auto_provision)
        self.client = ShardxClient(
            api_url=api_url, api_token=api_token, api_secret=api_secret
        )

    def configure(
        self,
        *,
        api_url: str,
        api_token: str = "",
        api_secret: str = "",
        close_on_idle: bool = True,
        auto_provision: bool = True,
    ) -> None:
        self.close_on_idle = bool(close_on_idle)
        self.auto_provision = bool(auto_provision)
        self.client = ShardxClient(
            api_url=api_url, api_token=api_token, api_secret=api_secret
        )

    def _profile_platform(self, identity: Identity) -> str:
        return _shardx_platform_label(identity)

    async def _ensure_proxy_id(self, identity: Identity, platform_label: str) -> tuple[str, str]:
        """Return (proxy_id, action) where action is set / clear / keep.

        ``keep`` 用于 CreatorHub 账号未配置代理、也从未由 CreatorHub 管理过代理时，
        保留用户在 ShardBrowser 中手动绑定的代理，避免接管已有配置时误清除。
        """
        proxy = str(getattr(identity, "proxy", "") or "").strip()
        signature = shardx_proxy_signature(proxy)
        stored_id = str(getattr(identity, "external_proxy_id", "") or "").strip()
        stored_sig = str(getattr(identity, "external_proxy_signature", "") or "").strip()
        if not proxy:
            if stored_id or stored_sig:
                identity.external_proxy_id = ""
                identity.external_proxy_signature = ""
                return "", "clear"
            return "", "keep"
        if stored_id and stored_sig == signature:
            proxies = await self.client.list_proxies()
            if any(row["id"] == stored_id for row in proxies):
                return stored_id, "set"
        name = proxy_create_name(identity, signature)
        _log.info(
            "正在为账号创建 ShardBrowser 代理绑定 platform=%s account=%s",
            platform_label,
            identity.account_id if identity.account_id is not None else "-",
        )
        created = await self.client.create_proxy(proxy, name=name)
        proxy_id = _extract_entity_id(created, ("id", "proxy_id"))
        if not proxy_id:
            rows = await self.client.list_proxies()
            matches = [row for row in rows if row.get("name") == name]
            if matches:
                proxy_id = str(matches[-1].get("id") or "").strip()
        if not proxy_id:
            raise ShardxError("ShardBrowser 已创建代理但未返回代理 ID")
        identity.external_proxy_id = proxy_id
        identity.external_proxy_signature = signature
        return proxy_id, "set"

    async def _ensure_fingerprint_json(self, identity: Identity, platform_label: str) -> dict[str, Any]:
        raw = str(getattr(identity, "external_fingerprint_json", "") or "").strip()
        if raw:
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict) and parsed:
                    return parsed
            except (ValueError, TypeError):
                pass
        fingerprint = await self.client.new_fingerprint(platform_label)
        identity.external_fingerprint_json = json.dumps(
            fingerprint, ensure_ascii=False, separators=(",", ":")
        )
        identity.external_platform = platform_label
        return fingerprint

    async def ensure_profile(self, identity: Identity) -> dict[str, Any]:
        """Ensure a persistent ShardBrowser profile exists and matches CreatorHub proxy."""
        profile_id = str(getattr(identity, "external_profile_id", "") or "").strip()
        profile_name = str(getattr(identity, "external_profile_name", "") or "").strip()
        platform_label = self._profile_platform(identity)
        identity.external_platform = platform_label

        detail: dict[str, Any] = {}
        if profile_id:
            try:
                detail = await self.client.get_profile(profile_id)
            except ShardxApiError as exc:
                if exc.status_code != 404:
                    raise
                _log.warning(
                    "ShardBrowser 绑定的配置 %s 已不存在，准备重新创建 account=%s",
                    profile_id,
                    identity.account_id if identity.account_id is not None else "-",
                )
                profile_id = ""
                detail = {}

        if not profile_id and not self.auto_provision:
            raise ShardxError(
                "该账号尚未绑定 ShardBrowser 配置，且已关闭自动创建配置；"
                "请在 ShardBrowser 中创建配置后绑定，或开启自动创建"
            )

        # 仅确认配置是否需要创建后再准备代理，避免关闭自动创建时留下孤立代理。
        fingerprint: dict[str, Any] = {}
        if not profile_id:
            if not profile_name:
                profile_name = default_profile_name(identity)
            fingerprint = await self._ensure_fingerprint_json(identity, platform_label)
        desired_proxy_id, proxy_action = await self._ensure_proxy_id(identity, platform_label)

        if not profile_id:
            created = await self.client.create_profile(
                name=profile_name,
                fingerprint=fingerprint,
                proxy_id=desired_proxy_id if proxy_action == "set" else "",
            )
            profile_id = _extract_entity_id(created, ("id", "profile_id"))
            if not profile_id:
                rows = await self.client.list_profiles()
                matches = [row for row in rows if row.get("name") == profile_name]
                if matches:
                    profile_id = str(matches[-1].get("profile_id") or "").strip()
            if not profile_id:
                raise ShardxError("ShardBrowser 已创建配置但未返回配置 ID")
            identity.external_profile_id = profile_id
            identity.external_profile_name = profile_name or str(created.get("name") or "").strip()
            identity.external_auto_created = True
            _log.info(
                "已为账号自动创建 ShardBrowser 持久配置 profile_id=%s name=%s auto_created=True",
                profile_id,
                identity.external_profile_name or "-",
            )
            with suppress(ShardxError):
                detail = await self.client.get_profile(profile_id)
        else:
            # 已绑定配置已存在：若代理被外部改动或账号代理变更，按 CreatorHub 侧代理重新对齐。
            identity.external_profile_id = profile_id
            if not profile_name:
                profile_name = str(detail.get("name") or "").strip()
            if profile_name:
                identity.external_profile_name = profile_name
            if detail and not str(getattr(identity, "external_platform", "") or "").strip():
                identity.external_platform = platform_label
            current_proxy_id = _profile_proxy_id(detail) if detail else ""
            if detail and proxy_action == "set" and current_proxy_id != desired_proxy_id:
                await self.client.patch_profile(
                    profile_id, {"proxy_id": desired_proxy_id}
                )
            elif detail and proxy_action == "clear" and current_proxy_id:
                await self.client.patch_profile(profile_id, {"proxy_id": None})
            if detail and not str(getattr(identity, "external_fingerprint_json", "") or "").strip():
                # 保留现有外部配置生成的指纹快照，便于配置被删除后恢复。
                fp_copy = {
                    key: value for key, value in detail.items()
                    if key not in {"_meta", "running", "cdp", "proxy_id", "id", "name"}
                }
                if fp_copy:
                    identity.external_fingerprint_json = json.dumps(
                        fp_copy, ensure_ascii=False, separators=(",", ":")
                    )

        _persist_binding(identity)
        return {
            "profile_id": profile_id,
            "profile_name": identity.external_profile_name or profile_id,
            "detail": detail,
        }

    async def discard_auto_profile(self, identity: Identity, *, delete: bool = True) -> None:
        """Best-effort cleanup for a profile auto-created by a failed fresh login."""
        profile_id = str(getattr(identity, "external_profile_id", "") or "").strip()
        if not profile_id or not getattr(identity, "external_auto_created", False):
            return
        with suppress(Exception):
            await self.client.stop_profile(profile_id)
        if delete:
            with suppress(Exception):
                await self.client.delete_profile(profile_id)
            proxy_id = str(getattr(identity, "external_proxy_id", "") or "").strip()
            if proxy_id:
                with suppress(Exception):
                    await self.client.delete_proxy(proxy_id)
        identity.external_profile_id = ""
        identity.external_proxy_id = ""
        identity.external_proxy_signature = ""
        identity.external_auto_created = False

    async def open(self, identity: Identity) -> ShardxCdpSession:
        if self.playwright is None:
            raise ShardxUnavailableError("浏览器管理器尚未启动")
        ensured = await self.ensure_profile(identity)
        profile_id = str(ensured["profile_id"])
        profile_name = str(ensured["profile_name"])
        detail = ensured.get("detail") if isinstance(ensured.get("detail"), dict) else {}

        running_info = await self.client.find_running(profile_id) if not detail.get("running") else {}
        already_alive = bool(detail.get("running") or running_info)
        ws_url = _extract_cdp_endpoint(detail) or _extract_cdp_endpoint(running_info)
        if not already_alive and not ws_url:
            # 可能刚启动但详情未标记 running；/running 再确认一次。
            running_info = await self.client.find_running(profile_id)
            if running_info:
                already_alive = True
                ws_url = _extract_cdp_endpoint(running_info)

        _log.info(
            "正在接入 ShardBrowser 配置 profile_id=%s name=%s already_alive=%s",
            profile_id,
            profile_name or "-",
            already_alive,
        )
        started_by_us = not already_alive
        if started_by_us:
            opened = await self.client.start_profile(profile_id, headless=False)
            cdp_error = str(opened.get("cdp_error") or "").strip()
            ws_url = _extract_cdp_endpoint(opened)
            if cdp_error and not ws_url:
                with suppress(Exception):
                    await self.client.stop_profile(profile_id)
                raise ShardxError(f"ShardBrowser 启动配置成功但 CDP 不可用：{cdp_error}")
            if not ws_url:
                for _ in range(4):
                    with suppress(ShardxError):
                        fresh = await self.client.get_profile(profile_id)
                        ws_url = _extract_cdp_endpoint(fresh)
                        if ws_url:
                            break
                    with suppress(ShardxError):
                        running_info = await self.client.find_running(profile_id)
                        ws_url = _extract_cdp_endpoint(running_info)
                        if ws_url:
                            break
                    await asyncio.sleep(0.4)
            if not ws_url:
                with suppress(Exception):
                    await self.client.stop_profile(profile_id)
                raise ShardxError(
                    f"ShardBrowser 已启动配置 {profile_name or profile_id}，但未返回有效 CDP 调试地址"
                )
        elif not ws_url:
            # 已在运行但详情未带 CDP；再查 /running 或短暂等待。
            with suppress(ShardxError):
                running_info = await self.client.find_running(profile_id)
                ws_url = _extract_cdp_endpoint(running_info)
            if not ws_url:
                with suppress(ShardxError):
                    fresh = await self.client.get_profile(profile_id)
                    ws_url = _extract_cdp_endpoint(fresh)
            if not ws_url:
                raise ShardxError(
                    f"ShardBrowser 配置 {profile_name or profile_id} 正在运行，但未提供 CDP 调试地址"
                )

        browser = None
        last_cdp_exc: Exception | None = None
        for attempt in range(2):
            try:
                browser = await self.playwright.chromium.connect_over_cdp(
                    ws_url,
                    is_local=True,
                    no_defaults=True,
                )
                break
            except Exception as exc:
                last_cdp_exc = exc
                if attempt == 0:
                    await asyncio.sleep(0.8)
        if browser is None:
            if started_by_us:
                with suppress(Exception):
                    await self.client.stop_profile(profile_id)
            raise ShardxError(
                f"连接 ShardBrowser 配置 {profile_name or profile_id} 的 CDP 端口失败："
                f"{type(last_cdp_exc).__name__ if last_cdp_exc else 'UnknownError'}"
            ) from last_cdp_exc

        contexts = list(getattr(browser, "contexts", ()) or ())
        if not contexts:
            with suppress(Exception):
                await browser.close()
            if started_by_us:
                with suppress(Exception):
                    await self.client.stop_profile(profile_id)
            raise ShardxError(
                f"ShardBrowser 配置 {profile_name or profile_id} 未提供默认浏览器上下文"
            )

        _log.info(
            "已接入 ShardBrowser 配置 profile_id=%s name=%s started_by_us=%s",
            profile_id,
            profile_name or "-",
            started_by_us,
        )
        return ShardxCdpSession(
            browser=browser,
            context=contexts[0],
            profile_id=profile_id,
            profile_name=profile_name,
            ws_url=ws_url,
            started_by_us=started_by_us,
            last_used=time.monotonic(),
        )

    async def close(
        self,
        session: ShardxCdpSession,
        *,
        force_stop: bool = False,
    ) -> None:
        # close() only tears down the CDP client transport; it does not kill the
        # ShardBrowser window. Stop the profile only when we started it and idle
        # reclamation is enabled (or force requested). Never kill the launcher.
        with suppress(Exception):
            await session.browser.close()
        if force_stop or (session.started_by_us and self.close_on_idle):
            with suppress(Exception):
                await self.client.stop_profile(session.profile_id)
