"""全局配置。

所有路径都可以通过环境变量 FTPDIAG_HOME 重定向，测试时不会碰真实用户目录。
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

APP_NAME = "FTPDiag"
VERSION = "1.0.0"
BUILD_DATE = "2026-12-10"
AUTHOR = "LSwzx"
AUTHOR_GITHUB = "https://github.com/LSwzx"
SCHEMA_VERSION = "ftpdiag.report/1"

DEFAULT_TIMEOUT = 15.0
FALLBACK_TIMEOUT = 5.0
PORT_FALLBACKS = (2121, 2021)
DEFAULT_FTP_PORT = 21
PUBLIC_DNS_SERVERS = ("223.5.5.5", "119.29.29.29")
DNS_QUERY_TIMEOUT = 3.0
MAX_DOWNLOAD_BYTES = 16 * 1024 * 1024
MAX_LISTING_BYTES = 4 * 1024 * 1024
UPLOAD_BYTES = 2048
MAX_REPAIR_RETRIES = 2

# 这些环境变量出现时，FTP 客户端不会使用它们；仅用于“临时忽略”修复实验。
PROXY_ENV_NAMES = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "FTP_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "ftp_proxy",
    "all_proxy",
    "no_proxy",
)


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def executable_dir() -> Path:
    if is_frozen():
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def app_home() -> Path:
    """可写数据目录：%LOCALAPPDATA%\\FTPDiag，失败则退到临时目录。"""
    override = os.environ.get("FTPDIAG_HOME")
    if override:
        p = Path(override).expanduser()
        try:
            p.mkdir(parents=True, exist_ok=True)
            return p
        except OSError:
            pass
    candidates = []
    local = os.environ.get("LOCALAPPDATA")
    if local:
        candidates.append(Path(local) / APP_NAME)
    candidates.append(Path(tempfile.gettempdir()) / APP_NAME)
    for p in candidates:
        try:
            p.mkdir(parents=True, exist_ok=True)
            probe = p / ".write_probe"
            probe.write_text("ok", encoding="ascii")
            probe.unlink(missing_ok=True)
            return p
        except OSError:
            continue
    # 最后兜底：exe 旁边（可能不可写，但至少路径确定）
    p = executable_dir() / "FTPDiag_data"
    p.mkdir(parents=True, exist_ok=True)
    return p


def sessions_dir() -> Path:
    p = app_home() / "sessions"
    p.mkdir(parents=True, exist_ok=True)
    return p


def snapshots_dir() -> Path:
    p = app_home() / "snapshots"
    p.mkdir(parents=True, exist_ok=True)
    return p


def exports_dir() -> Path:
    p = app_home() / "exports"
    p.mkdir(parents=True, exist_ok=True)
    return p


def log_dir() -> Path:
    p = app_home() / "logs"
    p.mkdir(parents=True, exist_ok=True)
    return p
