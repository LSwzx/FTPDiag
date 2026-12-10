"""脱敏。

原则：密码永不落盘；用户名只在报告里显示首字；代理 URL 中的凭据要抹掉；
导出前对所有文本和结构化数据再跑一遍，防止某处漏网。
"""

from __future__ import annotations

import os
import re
from typing import Any, Dict, Iterable, List, Optional

from .util import mask_username


_PROXY_CRED = re.compile(r"(?i)\b(https?|ftp|socks5?)://([^/\s:@]+):([^/\s@]+)@")
_GENERIC_PASS = re.compile(
    r"(?i)\b(pass(?:word)?|passwd|秘密|密码)\s*([:=：])\s*([^\s,;，；]+)"
)
_URL_CRED = re.compile(r"(?i)\bftp://([^/\s:@]+):([^/\s@]+)@")
_PROXY_SETTING = re.compile(
    r"(?im)^(\s*(?:ProxyServer|代理服务器|proxy_server)\s*[:：=]\s*)(\S+)")
_PROXY_ENV_VALUE = re.compile(
    r"(?im)^(\s*(?:[A-Za-z_]*PROXY)\s*[:=]\s*)(\S+)")


class Redactor:
    def __init__(self, username: str = "", password: str = "",
                 extra_secrets: Optional[Iterable[str]] = None,
                 hostname: str = "", windows_user: str = ""):
        self.username = username or ""
        self.password = password or ""
        self.username_display = mask_username(self.username)
        self.hostname = hostname or ""
        self.windows_user = windows_user or ""
        self._secrets: List[str] = []
        if self.password:
            self.add_secret(self.password)
        for s in extra_secrets or []:
            self.add_secret(s)

    def add_secret(self, secret: str) -> None:
        if secret and secret not in self._secrets:
            self._secrets.append(secret)

    def redact(self, value: Any) -> Any:
        if value is None:
            return value
        if not isinstance(value, str):
            return value
        text = value
        # 先处理用户名（含 URL 编码/原始两种常见形式），避免它出现在报告里。
        if self.username:
            text = text.replace(self.username, self.username_display)
            try:
                from urllib.parse import quote
                encoded = quote(self.username, safe="")
                if encoded and encoded != self.username:
                    text = text.replace(encoded, self.username_display)
            except Exception:
                pass
        for secret in self._secrets:
            if secret:
                text = text.replace(secret, "******")
        text = _PROXY_CRED.sub(r"\1://***:***@", text)
        text = _URL_CRED.sub(r"ftp://***:***@", text)
        text = _PROXY_SETTING.sub(
            lambda m: m.group(1) + _mask_proxy_server(m.group(2)), text)
        text = _PROXY_ENV_VALUE.sub(
            lambda m: m.group(1) + _mask_proxy_server(m.group(2)), text)
        text = _GENERIC_PASS.sub(lambda m: m.group(1) + m.group(2) + "******", text)
        if self.hostname and len(self.hostname) >= 3:
            text = text.replace(self.hostname, "<主机名>")
        if self.windows_user and len(self.windows_user) >= 2:
            # 仅替换明显的用户名形式，避免破坏普通英文单词。
            text = text.replace("\\" + self.windows_user, "\\<用户>")
            text = text.replace("/" + self.windows_user + "/", "/<用户>/")
        return text

    def deep(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.redact(obj)
        if isinstance(obj, dict):
            # 不改写字典结构键名，避免密码恰好命中字段名（如 id/port/ok）破坏 JSON 结构。
            return {str(k): self.deep(v) for k, v in obj.items()}
        if isinstance(obj, (list, tuple, set)):
            return [self.deep(v) for v in obj]
        return obj

    def describe(self) -> dict:
        return {
            "username_masked": self.username_display,
            "password": "******" if self.password else "（未提供）",
            "notes": "报告与原始日志中密码、用户名均已打码；代理 URL 凭据已抹除。",
        }


def _mask_proxy_server(value: str) -> str:
    if "@" not in value:
        return value
    userinfo, host = value.rsplit("@", 1)
    return "***:***@" + host


def redact_text_simple(text: str) -> str:
    """无已知秘密时，至少抹掉 URL 凭据和 password=... 形式。"""
    if not text:
        return text
    text = _PROXY_CRED.sub(r"\1://***:***@", text)
    text = _URL_CRED.sub(r"ftp://***:***@", text)
    text = _PROXY_SETTING.sub(
        lambda m: m.group(1) + _mask_proxy_server(m.group(2)), text)
    text = _PROXY_ENV_VALUE.sub(
        lambda m: m.group(1) + _mask_proxy_server(m.group(2)), text)
    text = _GENERIC_PASS.sub(lambda m: m.group(1) + m.group(2) + "******", text)
    return text


def scrub_environment(env: Dict[str, Any]) -> Dict[str, Any]:
    """环境变量副本，去掉含凭据的值。"""
    out: Dict[str, Any] = {}
    for k, v in (env or {}).items():
        if isinstance(v, str):
            out[k] = redact_text_simple(v)
        else:
            out[k] = v
    return out
