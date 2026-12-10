"""项目内共用的数据模型。"""

from __future__ import annotations

import dataclasses
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import unquote, urlsplit

from .util import now_iso, mask_username


STATUS_ORDER = {"fail": 0, "warn": 1, "skip": 2, "info": 3, "pass": 4}
STATUS_TEXT = {
    "pass": "通过",
    "warn": "注意",
    "fail": "失败",
    "skip": "跳过",
    "info": "信息",
}


class TargetError(ValueError):
    pass


@dataclass
class Target:
    raw_input: str
    host: str
    port: Optional[int] = None
    username: str = ""
    anonymous: bool = False
    timeout: float = 15.0
    scheme: str = "ftp"
    path: str = ""
    had_url_password: bool = False

    def primary_port(self) -> int:
        return self.port or 21

    def port_candidates(self) -> List[int]:
        ports: List[int] = []
        for p in (self.primary_port(), 2121, 2021):
            if p not in ports:
                ports.append(p)
        return ports

    @property
    def username_display(self) -> str:
        return "anonymous" if self.anonymous else mask_username(self.username)

    @property
    def host_display(self) -> str:
        if ":" in self.host and not self.host.startswith("["):
            return "[{}]".format(self.host)
        return self.host

    def sanitized_url(self, port: Optional[int] = None) -> str:
        p = port if port is not None else self.port
        authority = self.host_display + (":{}".format(p) if p else "")
        return "ftp://{}/".format(authority)

    def to_dict(self) -> dict:
        # 不返回 raw_input：用户可能把 ftp://user:pass@host 粘进来。
        return {
            "sanitized_url": self.sanitized_url(),
            "host": self.host,
            "specified_port": self.port,
            "port_candidates": self.port_candidates(),
            "username_masked": self.username_display,
            "anonymous": self.anonymous,
            "timeout_seconds": self.timeout,
            "scheme": self.scheme,
            "path": self.path,
            "url_contained_password": self.had_url_password,
        }


def parse_target(text: str, username: str = "", timeout: float = 15.0,
                 anonymous: bool = False, url_username: bool = True) -> Target:
    """解析 ftp:// URL、host:port 或 host。

    不把 URL 中的密码用于登录，也不记录它；密码一律由 getpass 获取。
    """
    if not text or not text.strip():
        raise TargetError("目标不能为空。示例：ftp://192.168.1.20:2121 或 192.168.1.20 2121")
    raw = text.strip()
    candidate = raw
    if "://" not in candidate:
        # 支持“主机 端口”两个字段的输入。
        bits = raw.split()
        if len(bits) == 2 and bits[1].isdigit():
            host_part = bits[0]
            if ":" in host_part and not host_part.startswith("["):
                host_part = "[{}]".format(host_part)
            candidate = "//{}:{}".format(host_part, bits[1])
        else:
            candidate = "//" + candidate
    try:
        parts = urlsplit(candidate)
    except ValueError as exc:
        raise TargetError("目标格式无法解析：{}".format(exc))

    if parts.scheme and parts.scheme.lower() != "ftp":
        raise TargetError("只支持 ftp:// 明文 FTP 目标，当前为 {}://".format(parts.scheme))
    host = (parts.hostname or "").strip()
    if not host:
        raise TargetError("没有识别出主机名或 IP。")
    if any(ch.isspace() for ch in host):
        raise TargetError("主机名中不能有空格。")
    try:
        port = parts.port
    except ValueError:
        raise TargetError("端口不是有效数字（1-65535）。")
    if port is not None and not (1 <= port <= 65535):
        raise TargetError("端口超出范围（1-65535）。")

    url_user = ""
    had_password = False
    if parts.username:
        url_user = unquote(parts.username)
    if parts.password is not None:
        had_password = True

    final_user = (username or "").strip()
    if not final_user and url_username:
        final_user = url_user
    if anonymous and not final_user:
        final_user = "anonymous"

    path = unquote(parts.path or "")
    return Target(
        raw_input=raw,
        host=host,
        port=port,
        username=final_user,
        anonymous=anonymous or final_user.lower() == "anonymous",
        timeout=float(timeout),
        scheme="ftp",
        path=path,
        had_url_password=had_password,
    )


@dataclass
class CheckStep:
    id: str
    title: str
    status: str = "info"
    started_at: str = ""
    duration_ms: int = 0
    summary: str = ""
    details: Dict[str, Any] = field(default_factory=dict)
    error: str = ""
    raw: str = ""

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


@dataclass
class RootCause:
    id: str
    title: str
    confidence: float
    evidence: List[str] = field(default_factory=list)
    explanation: str = ""
    suggestions: List[str] = field(default_factory=list)
    level: str = ""
    auto_fixable: bool = False

    def __post_init__(self):
        if not self.level:
            self.level = confidence_label(self.confidence)
        self.confidence = max(0.0, min(1.0, float(self.confidence)))

    def to_dict(self) -> dict:
        d = dataclasses.asdict(self)
        d["confidence_percent"] = int(round(self.confidence * 100))
        return d


def confidence_label(score: float) -> str:
    if score >= 0.75:
        return "高"
    if score >= 0.45:
        return "中"
    return "低"


@dataclass
class RepairRecord:
    level: str
    id: str
    title: str
    command: str = ""
    executed: bool = False
    success: bool = False
    before: str = ""
    after: str = ""
    rollback: str = ""
    detail: str = ""
    started_at: str = field(default_factory=now_iso)
    error: str = ""
    system_changed: bool = False

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


@dataclass
class Snapshot:
    id: str
    created_at: str
    label: str
    note: str
    data: Dict[str, Any]

    def to_dict(self) -> dict:
        return {
            "schema": "ftpdiag.snapshot/1",
            "id": self.id,
            "created_at": self.created_at,
            "label": self.label,
            "note": self.note,
            "data": self.data,
        }


@dataclass
class DiffItem:
    area: str
    before: Any
    after: Any
    changed: bool
    note: str = ""

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


def masked_username_from_url(text: str) -> str:
    """辅助显示，不用于解析。"""
    try:
        p = urlsplit(text if "://" in text else "//" + text)
        if p.username:
            return mask_username(unquote(p.username))
    except Exception:
        pass
    return ""
