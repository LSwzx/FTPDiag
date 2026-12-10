"""通用小工具。"""

from __future__ import annotations

import contextlib
import ctypes
import datetime as _dt
import hashlib
import ipaddress
import json
import os
import re
import socket
import sys
import time
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, Optional

from .config import PROXY_ENV_NAMES


LOCAL_TZ = _dt.datetime.now().astimezone().tzinfo


def now() -> _dt.datetime:
    return _dt.datetime.now().astimezone()


def now_iso() -> str:
    return now().isoformat(timespec="seconds")


def run_id() -> str:
    return now().strftime("%Y%m%d_%H%M%S") + "_" + os.urandom(2).hex()


def stamp_for_file() -> str:
    return now().strftime("%Y%m%d_%H%M%S")


def duration_ms(start: float) -> int:
    return max(0, int((time.monotonic() - start) * 1000))


def ms_text(ms: int) -> str:
    if ms < 1000:
        return "{} ms".format(ms)
    return "{:.2f} s".format(ms / 1000.0)


def human_bytes(n: Optional[int]) -> str:
    if n is None:
        return "未知"
    units = ("B", "KB", "MB", "GB")
    v = float(n)
    for u in units:
        if v < 1024 or u == "GB":
            if u == "B":
                return "{} {}".format(int(v), u)
            return "{:.2f} {}".format(v, u)
        v /= 1024.0
    return "{} B".format(n)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe_decode(data: bytes, encodings: Iterable[str] = ("utf-8", "gbk", "cp1252")) -> str:
    if data is None:
        return ""
    for enc in encodings:
        try:
            return data.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("utf-8", "replace")


def decode_response(data: bytes) -> str:
    """FTP 控制响应可能是 UTF-8、GBK 或 ASCII，按可用顺序探测。"""
    if not data:
        return ""
    for enc in ("utf-8", "gbk", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", "replace")


_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def clean_text(s: str, limit: int = 20000) -> str:
    s = _CONTROL_CHARS.sub("?", s or "")
    if len(s) > limit:
        s = s[:limit] + "\n…（已截断）"
    return s


def short_text(s: str, limit: int = 300) -> str:
    s = re.sub(r"\s+", " ", (s or "").strip())
    if len(s) > limit:
        return s[:limit] + "…"
    return s


def mask_username(username: str) -> str:
    if not username:
        return "（匿名）"
    username = username.strip()
    if len(username) <= 1:
        return "***"
    return username[0] + "***"


def is_private_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return bool(addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_unspecified)


def same_ip(a: str, b: str) -> bool:
    try:
        return ipaddress.ip_address(a) == ipaddress.ip_address(b)
    except ValueError:
        return (a or "").strip() == (b or "").strip()


def parse_ip_list(value: str) -> list:
    out = []
    for part in re.split(r"[,;\s]+", value or ""):
        part = part.strip()
        if not part:
            continue
        try:
            ipaddress.ip_address(part)
        except ValueError:
            continue
        if part not in out:
            out.append(part)
    return out


def json_dumps(obj: Any, indent: int = 2) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=indent, default=_json_default)


def _json_default(obj: Any) -> Any:
    if isinstance(obj, Path):
        return str(obj)
    if isinstance(obj, (_dt.datetime, _dt.date)):
        return obj.isoformat()
    if hasattr(obj, "to_dict"):
        return obj.to_dict()
    if isinstance(obj, set):
        return sorted(obj)
    return str(obj)


@contextlib.contextmanager
def without_proxy_env() -> Iterator[Dict[str, Optional[str]]]:
    saved = {name: os.environ.get(name) for name in PROXY_ENV_NAMES}
    try:
        for name in PROXY_ENV_NAMES:
            os.environ.pop(name, None)
        yield saved
    finally:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


def is_windows() -> bool:
    return os.name == "nt"


def is_admin() -> bool:
    if not is_windows():
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def boot_time_iso() -> str:
    try:
        if is_windows():
            fn = ctypes.windll.kernel32.GetTickCount64
            fn.restype = ctypes.c_ulonglong
            ms = fn()
        else:
            with open("/proc/uptime", "r", encoding="ascii") as f:
                ms = float(f.read().split()[0]) * 1000
        return (now() - _dt.timedelta(milliseconds=ms)).isoformat(timespec="seconds")
    except Exception:
        return ""


def default_gateway_present(routes: Iterable[dict]) -> bool:
    for r in routes or []:
        if str(r.get("destination", "")).strip() in ("0.0.0.0", "0.0.0.0/0", "::/0"):
            return True
    return False


def is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address((host or "").strip("[]"))
        return True
    except ValueError:
        return False


def desktop_dir() -> Path:
    """优先使用 Windows 已知文件夹（可正确处理 OneDrive 重定向）。"""
    if is_windows():
        try:
            buf = ctypes.create_unicode_buffer(260)
            # CSIDL_DESKTOPDIRECTORY = 0x0010
            if ctypes.windll.shell32.SHGetFolderPathW(None, 0x0010, None, 0, buf) == 0:
                p = Path(buf.value)
                if p.is_dir():
                    return p
        except Exception:
            pass
    home = Path.home()
    for name in ("Desktop", "桌面"):
        p = home / name
        if p.is_dir():
            return p
    return home


def list_drives() -> list:
    """返回 [(盘符, 类型名, 卷标)]；仅 Windows 有意义。"""
    if not is_windows():
        return []
    try:
        mask = ctypes.windll.kernel32.GetLogicalDrives()
    except Exception:
        return []
    type_names = {
        0: "未知",
        1: "无效",
        2: "可移动",
        3: "固定",
        4: "网络",
        5: "光驱",
        6: "内存盘",
    }
    labels = []
    for i in range(26):
        if not (mask & (1 << i)):
            continue
        letter = chr(ord("A") + i)
        root = "{}:\\".format(letter)
        try:
            t = ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(root))
        except Exception:
            t = 0
        label = ""
        try:
            vol = ctypes.create_unicode_buffer(261)
            fs = ctypes.create_unicode_buffer(261)
            serial = ctypes.c_ulong()
            maxlen = ctypes.c_ulong()
            flags = ctypes.c_ulong()
            if ctypes.windll.kernel32.GetVolumeInformationW(
                ctypes.c_wchar_p(root), vol, 261, ctypes.byref(serial),
                ctypes.byref(maxlen), ctypes.byref(flags), fs, 261
            ):
                label = vol.value
        except Exception:
            pass
        labels.append((letter + ":", type_names.get(t, "未知"), label))
    return labels


def removable_drives() -> list:
    return [d for d in list_drives() if d[1] == "可移动"]


def ensure_writable_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    probe = path / ".ftpdiag_write_test"
    probe.write_bytes(b"ok")
    probe.unlink()


def format_socket_error(exc: BaseException) -> str:
    """把常见 Windows socket 错误翻译成可读文本，同时保留原始错误。"""
    raw = "{}: {}".format(type(exc).__name__, exc)
    code = None
    if isinstance(exc, socket.timeout):
        return "连接超时（{}）".format(raw)
    if isinstance(exc, OSError):
        code = getattr(exc, "winerror", None) or getattr(exc, "errno", None)
    mapping = {
        10013: "本机策略/防火墙拒绝访问",
        10051: "网络不可达",
        10054: "连接被服务器重置",
        10060: "连接超时",
        10061: "目标端口拒绝连接",
        10065: "主机不可达",
        11001: "DNS 解析失败",
        11004: "没有可用的地址",
    }
    if code in mapping:
        return "{}（WinError {}；{}）".format(mapping[code], code, raw)
    return raw


def console_prepare() -> None:
    """控制台直连时切 UTF-8；被管道/重定向时保持宿主编码，避免二次转码乱码。"""
    try:
        interactive = sys.stdout.isatty()
    except Exception:
        interactive = False
    if interactive and is_windows():
        try:
            ctypes.windll.kernel32.SetConsoleOutputCP(65001)
            ctypes.windll.kernel32.SetConsoleCP(65001)
        except Exception:
            pass
    for stream in (sys.stdout, sys.stderr, sys.stdin):
        try:
            if interactive:
                stream.reconfigure(encoding="utf-8", errors="replace")
            else:
                # 管道交给外层解码：保留 Python 原始编码，仅容错。
                stream.reconfigure(errors="replace")
        except Exception:
            pass
