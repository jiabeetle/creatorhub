"""Persistent Local API configuration for ShardBrowser (ShardX Launcher)."""
from __future__ import annotations

import json
import os
from pathlib import Path
from urllib.parse import urlsplit

from ..config import Config
from ..db import get_session
from ..models import AppSetting

SHARDX_SETTINGS_KEY = "browser.shardx.v1"
DEFAULT_SHARDX_API_URL = "http://127.0.0.1:40325"


def normalize_shardx_api_url(value: str) -> str:
    raw = str(value or "").strip().rstrip("/")
    if not raw:
        return DEFAULT_SHARDX_API_URL
    if "://" not in raw:
        raw = "http://" + raw
    parsed = urlsplit(raw)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("ShardBrowser 接口地址格式无效，请填写如 http://127.0.0.1:40325")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("ShardBrowser 接口端口无效") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("ShardBrowser 接口端口必须在 1–65535 之间")
    host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    netloc = f"{host}:{port}" if port is not None else host
    path = parsed.path.rstrip("/")
    return f"{parsed.scheme}://{netloc}{path}"


def _launcher_settings_path() -> Path:
    override = os.environ.get("SHARDX_SETTINGS", "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / ".config" / "shardx-launcher" / "settings.json"


def read_launcher_settings() -> dict:
    """Read the local ShardX Launcher settings without exposing secrets to callers."""
    path = _launcher_settings_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return {}
    return data if isinstance(data, dict) else {}


def _read_raw_shardx_settings() -> dict:
    try:
        with get_session() as session:
            row = session.get(AppSetting, SHARDX_SETTINGS_KEY)
            if row is None or not row.value:
                return {}
            data = json.loads(row.value)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def get_shardx_config(cfg: Config | None = None) -> dict:
    """Resolve effective ShardX Local API config (DB > env > config.yaml > launcher settings)."""
    saved = _read_raw_shardx_settings()
    launcher = read_launcher_settings()
    launcher_api_enabled = bool(launcher.get("api_enabled", True))
    launcher_port = launcher.get("api_port")
    launcher_url = ""
    if launcher and launcher_port:
        try:
            port_num = int(launcher_port)
            if 1 <= port_num <= 65535:
                launcher_url = f"http://127.0.0.1:{port_num}"
        except (TypeError, ValueError):
            launcher_url = ""
    launcher_secret = (
        str(launcher.get("api_secret") or "").strip()
        if (launcher and launcher_api_enabled)
        else ""
    )
    launcher_detected = bool(launcher and launcher_url and launcher.get("api_secret"))

    explicit_url = (
        str(saved.get("api_url") or "").strip()
        or os.environ.get("CREATORHUB_SHARDX_API_URL", "").strip()
        or os.environ.get("SHARDX_API", "").strip()
        or (str(cfg.engine.shardx_api_url or "").strip() if cfg is not None else "")
    )
    if explicit_url:
        try:
            api_url = normalize_shardx_api_url(explicit_url)
        except ValueError:
            api_url = DEFAULT_SHARDX_API_URL
    elif launcher_url:
        api_url = launcher_url
    else:
        api_url = DEFAULT_SHARDX_API_URL

    api_token = (
        str(saved.get("api_token") or "").strip()
        or os.environ.get("CREATORHUB_SHARDX_TOKEN", "").strip()
        or os.environ.get("SHARDX_TOKEN", "").strip()
        or (str(cfg.engine.shardx_api_token or "").strip() if cfg is not None else "")
    )
    api_secret = (
        str(saved.get("api_secret") or "").strip()
        or os.environ.get("CREATORHUB_SHARDX_API_SECRET", "").strip()
        or os.environ.get("SHARDX_API_SECRET", "").strip()
        or (str(cfg.engine.shardx_api_secret or "").strip() if cfg is not None else "")
        or launcher_secret
    )
    if "close_on_idle" in saved:
        close_on_idle = bool(saved.get("close_on_idle"))
    elif cfg is not None:
        close_on_idle = bool(getattr(cfg.engine, "shardx_close_on_idle", True))
    else:
        close_on_idle = True
    if "auto_provision" in saved:
        auto_provision = bool(saved.get("auto_provision"))
    elif cfg is not None:
        auto_provision = bool(getattr(cfg.engine, "shardx_auto_provision", True))
    else:
        auto_provision = True
    configured = bool((api_token or api_secret) and api_url)
    # 不在返回值中携带任何可被日志直接打印的 secret 字段名之外的内容；
    # 调用方只在构造客户端时读取 api_secret / api_token。
    return {
        "api_url": api_url,
        "api_secret": api_secret,
        "api_token": api_token,
        "configured": configured,
        "launcher_detected": launcher_detected,
        "launcher_api_enabled": launcher_api_enabled,
        "launcher_settings_path": str(_launcher_settings_path()),
        "close_on_idle": close_on_idle,
        "auto_provision": auto_provision,
    }


def public_shardx_config(cfg: Config | None = None) -> dict:
    resolved = get_shardx_config(cfg)
    saved = _read_raw_shardx_settings()
    return {
        "api_url": resolved["api_url"],
        "api_token_set": bool(resolved["api_token"]),
        "api_secret_set": bool(resolved["api_secret"]),
        "api_token_saved": bool(str(saved.get("api_token") or "").strip()),
        "api_secret_saved": bool(str(saved.get("api_secret") or "").strip()),
        "configured": bool(resolved["configured"]),
        "launcher_detected": bool(resolved["launcher_detected"]),
        "launcher_api_enabled": bool(resolved["launcher_api_enabled"]),
        "launcher_settings_path": resolved["launcher_settings_path"],
        "close_on_idle": bool(resolved["close_on_idle"]),
        "auto_provision": bool(resolved["auto_provision"]),
    }


def save_shardx_config(
    *,
    api_url: str | None = None,
    api_secret: str | None = None,
    api_token: str | None = None,
    clear_api_secret: bool = False,
    clear_api_token: bool = False,
    close_on_idle: bool | None = None,
    auto_provision: bool | None = None,
    cfg: Config | None = None,
) -> dict:
    current = get_shardx_config(cfg)
    raw_saved = _read_raw_shardx_settings()
    if api_url is not None:
        # 空字符串代表恢复自动探测；非空则规范化后保存。
        if str(api_url).strip():
            next_url = normalize_shardx_api_url(api_url)
        else:
            next_url = ""
    else:
        next_url = str(raw_saved.get("api_url") or "").strip()

    if clear_api_secret:
        next_secret = ""
    elif api_secret is not None and str(api_secret).strip():
        next_secret = str(api_secret).strip()
    else:
        next_secret = str(raw_saved.get("api_secret") or "").strip()
        if not next_secret:
            # 仅当显式来自 config/env 时落库，避免把自动探测到的 Launcher secret 固化成快照。
            env_or_cfg_secret = (
                os.environ.get("CREATORHUB_SHARDX_API_SECRET", "").strip()
                or os.environ.get("SHARDX_API_SECRET", "").strip()
                or (str(cfg.engine.shardx_api_secret or "").strip() if cfg is not None else "")
            )
            next_secret = env_or_cfg_secret

    if clear_api_token:
        next_token = ""
    elif api_token is not None and str(api_token).strip():
        next_token = str(api_token).strip()
    else:
        next_token = str(raw_saved.get("api_token") or "").strip()
        if not next_token:
            env_or_cfg_token = (
                os.environ.get("CREATORHUB_SHARDX_TOKEN", "").strip()
                or os.environ.get("SHARDX_TOKEN", "").strip()
                or (str(cfg.engine.shardx_api_token or "").strip() if cfg is not None else "")
            )
            next_token = env_or_cfg_token

    next_close = (
        bool(close_on_idle)
        if close_on_idle is not None
        else bool(current["close_on_idle"])
    )
    next_auto = (
        bool(auto_provision)
        if auto_provision is not None
        else bool(current["auto_provision"])
    )
    payload = {
        "api_url": next_url,
        "api_secret": next_secret,
        "api_token": next_token,
        "close_on_idle": next_close,
        "auto_provision": next_auto,
    }
    with get_session() as session:
        row = session.get(AppSetting, SHARDX_SETTINGS_KEY)
        if row is None:
            row = AppSetting(key=SHARDX_SETTINGS_KEY)
        row.value = json.dumps(payload, ensure_ascii=False)
        session.add(row)
        session.commit()
    if cfg is not None:
        cfg.engine.shardx_api_url = next_url
        cfg.engine.shardx_api_secret = next_secret
        cfg.engine.shardx_api_token = next_token
        cfg.engine.shardx_close_on_idle = next_close
        cfg.engine.shardx_auto_provision = next_auto
    return payload
