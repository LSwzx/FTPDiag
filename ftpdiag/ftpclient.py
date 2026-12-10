"""标准库实现的 FTP 客户端。

刻意不直接用 ftplib，因为本工具需要：
- 对 USER 的 UTF-8 / GBK 原始字节做探测；
- 观察 PASV 返回 IP，并在“服务器返回 IP”与“控制连接对端 IP”之间切换；
- 逐条记录命令/响应的耗时与原始文本；
- 对上传测试做额外的“不覆盖已有文件”保护。
"""

from __future__ import annotations

import dataclasses
import ipaddress
import os
import re
import socket
import ssl
import tempfile
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .logbook import ProtocolLog
from .redact import Redactor
from .util import (
    clean_text,
    decode_response,
    format_socket_error,
    mask_username,
    now_iso,
    sha256_bytes,
    short_text,
)


class FTPError(Exception):
    pass


class FTPConnectError(FTPError):
    pass


@dataclass
class FTPResponse:
    code: int
    text: str
    raw: bytes
    elapsed_ms: int
    lines: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "code": self.code,
            "text": clean_text(self.text, 4000),
            "elapsed_ms": self.elapsed_ms,
        }


@dataclass
class LoginAttempt:
    encoding: str
    user_bytes_len: int
    user_code: int = 0
    user_text: str = ""
    pass_code: int = 0
    pass_text: str = ""
    note: str = ""

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


@dataclass
class LoginProbe:
    success: bool = False
    encoding: str = ""
    attempts: List[LoginAttempt] = field(default_factory=list)
    dummy_user_code: int = 0
    dummy_user_text: str = ""
    password_attempted: bool = False
    error_kind: str = ""
    message: str = ""
    user_accepted: bool = False
    lockout_suspected: bool = False
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = dataclasses.asdict(self)
        d["attempts"] = [a.to_dict() for a in self.attempts]
        return d


@dataclass
class PassiveProbe:
    mode: str
    raw: str = ""
    returned_ip: str = ""
    returned_port: int = 0
    peer_ip: str = ""
    target_ip: str = ""
    forced_peer: bool = False
    connected: bool = False
    elapsed_ms: int = 0
    error: str = ""
    private_returned: bool = False
    differs_from_peer: bool = False
    local_port: int = 0

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


@dataclass
class RemoteEntry:
    name: str
    size: Optional[int] = None
    is_dir: bool = False
    permissions: str = ""
    raw: str = ""
    modified: str = ""

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


@dataclass
class ListResult:
    success: bool = False
    command: str = ""
    code: int = 0
    final_code: int = 0
    data_bytes: int = 0
    text: str = ""
    entries: List[RemoteEntry] = field(default_factory=list)
    passive: Optional[PassiveProbe] = None
    error: str = ""
    elapsed_ms: int = 0

    def to_dict(self) -> dict:
        return {
            "success": self.success,
            "command": self.command,
            "code": self.code,
            "final_code": self.final_code,
            "data_bytes": self.data_bytes,
            "text": clean_text(self.text, 12000),
            "entries": [e.to_dict() for e in self.entries],
            "entry_count": len(self.entries),
            "passive": self.passive.to_dict() if self.passive else None,
            "error": self.error,
            "elapsed_ms": self.elapsed_ms,
        }


@dataclass
class TransferResult:
    kind: str
    success: bool = False
    filename: str = ""
    bytes_count: int = 0
    expected_size: Optional[int] = None
    sha256: str = ""
    code: int = 0
    final_code: int = 0
    elapsed_ms: int = 0
    error: str = ""
    permission_denied: bool = False
    integrity: str = ""
    passive: Optional[PassiveProbe] = None
    delete_ok: Optional[bool] = None
    delete_code: int = 0
    delete_error: str = ""
    critical: bool = False
    local_path: str = ""
    data_preview: str = ""
    command: str = ""
    response_text: str = ""
    final_text: str = ""
    delete_text: str = ""

    def status_text(self) -> str:
        if self.success:
            return "成功"
        if self.permission_denied:
            return "权限不足"
        return "失败"

    def to_dict(self) -> dict:
        d = dataclasses.asdict(self)
        d["passive"] = self.passive.to_dict() if self.passive else None
        d["status_text"] = self.status_text()
        if d.get("local_path"):
            # 不把本机临时目录的绝对路径带进外发报告。
            d["local_path"] = os.path.basename(d["local_path"])
        return d


@dataclass
class TLSProbe:
    auth_tls_supported: bool = False
    auth_code: int = 0
    auth_text: str = ""
    handshake_ok: bool = False
    verify_ok: bool = False
    verify_error: str = ""
    protocol: str = ""
    cipher: str = ""
    not_before: str = ""
    not_after: str = ""
    issuer: str = ""
    subject: str = ""
    local_time: str = ""
    time_problem: str = ""
    error: str = ""

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


def parse_pasv(text: str) -> Tuple[str, int]:
    m = re.search(r"(\d{1,3}(?:\s*,\s*\d{1,3}){5})", text or "")
    if not m:
        raise ValueError("227 响应中没有六元组")
    nums = [int(x.strip()) for x in m.group(1).split(",")]
    if any(n < 0 or n > 255 for n in nums):
        raise ValueError("PASV 六元组数值越界")
    ip = ".".join(str(x) for x in nums[:4])
    port = nums[4] * 256 + nums[5]
    if port <= 0:
        raise ValueError("PASV 端口无效")
    return ip, port


def parse_epsv(text: str) -> int:
    m = re.search(r"\((.)(?:\1){2}(\d+)\1\)", text or "")
    if not m:
        # 兼容 (|||6446|)
        m = re.search(r"\(\|\|\|(\d+)\|\)", text or "")
        if m:
            return int(m.group(1))
        raise ValueError("229 响应中没有 EPSV 端口")
    return int(m.group(2))


def parse_list_line(line: str) -> Optional[RemoteEntry]:
    raw = line.rstrip("\r\n")
    if not raw.strip():
        return None
    # MLSD: type=...;size=...;modify=...; name（事实以 "; " 结束）
    if ";" in raw:
        pos = raw.find("; ")
        if pos > 0:
            facts_part = raw[:pos]
            name = raw[pos + 2:]
        else:
            facts_part, _, name = raw.partition(";")
            name = name.lstrip()
        if "=" in facts_part and name:
            facts = {}
            ok = True
            for pair in facts_part.split(";"):
                if "=" in pair:
                    k, v = pair.split("=", 1)
                    facts[k.lower()] = v
                elif pair:
                    ok = False
            if ok and facts:
                is_dir = facts.get("type", "").lower() in ("dir", "cdir", "pdir")
                size = None
                try:
                    size = int(facts.get("size", ""))
                except (ValueError, TypeError):
                    pass
                return RemoteEntry(
                    name=name,
                    size=size,
                    is_dir=is_dir,
                    permissions=facts.get("perm", ""),
                    raw=raw,
                    modified=facts.get("modify", ""),
                )
    # UNIX ls -l
    m = re.match(
        r"^([bcdlps-][rwxstST-]{9})\s+\d+\s+\S+\s+\S+\s+(\d+)\s+"
        r"([A-Za-z]{3}\s+\d{1,2}\s+(?:\d{1,2}:\d{2}|\d{4}))\s+(.+)$",
        raw,
    )
    if m:
        perms, size, modified, name = m.groups()
        if name.startswith(" -> "):
            return None
        return RemoteEntry(
            name=name,
            size=int(size),
            is_dir=perms.startswith("d"),
            permissions=perms,
            raw=raw,
            modified=modified,
        )
    # DOS / Windows FTP 服务
    m = re.match(
        r"^(\d{2,4}[-/]\d{1,2}[-/]\d{1,4})\s+(\d{1,2}:\d{2}\s*(?:AM|PM)?)\s+"
        r"(<DIR>|\d+)\s+(.+)$",
        raw,
        re.I,
    )
    if m:
        date, tm, size, name = m.groups()
        return RemoteEntry(
            name=name,
            size=None if size.upper() == "<DIR>" else int(size),
            is_dir=size.upper() == "<DIR>",
            raw=raw,
            modified="{} {}".format(date, tm),
        )
    return None


def parse_listing(text: str) -> List[RemoteEntry]:
    entries = []
    for line in (text or "").replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if line.startswith("total "):
            continue
        e = parse_list_line(line)
        if e and e.name not in (".", ".."):
            entries.append(e)
    return entries


def choose_download_entry(entries: List[RemoteEntry]) -> Optional[RemoteEntry]:
    candidates = []
    for e in entries:
        if e.is_dir or e.name in (".", ".."):
            continue
        perms = e.permissions or ""
        if perms and perms.startswith("-"):
            # 允许所有者/组/其他人任一可读；不确定时也纳入候选。
            readable = perms[1] == "r" or perms[4] == "r" or perms[7] == "r"
            if not readable:
                continue
        candidates.append(e)
    if not candidates:
        return None
    candidates.sort(key=lambda e: (e.size if e.size is not None else 10 ** 18, e.name))
    return candidates[0]


class FTPClient:
    def __init__(self, host: str, port: int, timeout: float = 15.0,
                 log: Optional[ProtocolLog] = None, redactor: Optional[Redactor] = None,
                 connect_ip: str = "", family: int = socket.AF_UNSPEC):
        self.host = host
        self.port = port
        self.timeout = float(timeout)
        self.log = log
        self.redactor = redactor or Redactor()
        self.connect_ip = connect_ip
        self.family = family
        self.sock: Optional[socket.socket] = None
        self.data_sock: Optional[socket.socket] = None
        self._buf = b""
        self.peer_ip = ""
        self.local_ip = ""
        self.login_encoding = ""
        self.file_encoding = ""
        self.features: List[str] = []
        self.banner = ""
        self.control_dirty = False
        self._session_user = ""
        self._session_pass = ""
        self._session_anonymous = False

    # ------------------------------------------------------------------ 连接
    def _resolve_connect_addresses(self) -> List[tuple]:
        if self.connect_ip:
            af = socket.AF_INET6 if ":" in self.connect_ip else socket.AF_INET
            return [(af, self.connect_ip)]
        infos = socket.getaddrinfo(self.host, self.port, self.family, socket.SOCK_STREAM)
        out = []
        seen = set()
        for info in infos:
            af, _, _, _, sockaddr = info
            key = (af, sockaddr[0])
            if key not in seen:
                seen.add(key)
                out.append((af, sockaddr[0]))
        return out

    def connect(self) -> FTPResponse:
        last_error = ""
        addresses = []
        try:
            addresses = self._resolve_connect_addresses()
        except Exception as exc:
            raise FTPConnectError("解析 {} 失败：{}".format(self.host, format_socket_error(exc)))
        if not addresses:
            raise FTPConnectError("没有可用的连接地址")
        for af, ip in addresses:
            sock = None
            started = time.monotonic()
            try:
                sock = socket.socket(af, socket.SOCK_STREAM)
                sock.settimeout(self.timeout)
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                except OSError:
                    pass
                sock.connect((ip, self.port))
                self.sock = sock
                self.peer_ip = ip
                self._buf = b""
                self.control_dirty = False
                try:
                    self.local_ip = sock.getsockname()[0]
                except Exception:
                    self.local_ip = ""
                if self.log is not None:
                    self.log.info("TCP 已连接 {}:{}（本地 {}）".format(ip, self.port, self.local_ip or "?"))
                # banner 可能先 120 再 220。
                response = self.read_response()
                if response.code == 120:
                    response = self.read_response()
                if response.code != 220:
                    raise FTPConnectError("控制连接未返回 220，而是 {} {}".format(
                        response.code, short_text(response.text)))
                self.banner = response.text
                return response
            except Exception as exc:
                last_error = "{}:{} -> {}".format(ip, self.port, format_socket_error(exc))
                try:
                    if sock:
                        sock.close()
                except Exception:
                    pass
                self.sock = None
                if self.log is not None:
                    self.log.error("连接 {}:{} 失败：{}".format(ip, self.port, format_socket_error(exc)))
                continue
        raise FTPConnectError("所有地址均连接失败：" + (last_error or "未知错误"))

    def _close_socket_only(self) -> None:
        self.close_data()
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
        self.sock = None
        self._buf = b""

    def close(self, quit_server: bool = False) -> None:
        self.close_data()
        if self.sock:
            try:
                if quit_server and not self.control_dirty:
                    try:
                        self.send_command("QUIT", display="QUIT")
                    except Exception:
                        pass
                self.sock.close()
            except Exception:
                pass
        self.sock = None
        self._buf = b""
        self.control_dirty = False
        self._session_user = ""
        self._session_pass = ""
        self._session_anonymous = False

    def close_data(self) -> None:
        if self.data_sock:
            try:
                self.data_sock.close()
            except Exception:
                pass
        self.data_sock = None

    # --------------------------------------------------------------- 响应解析
    def _readline(self) -> bytes:
        while b"\n" not in self._buf:
            if len(self._buf) > 128 * 1024:
                raise FTPError("控制响应过长")
            chunk = self.sock.recv(4096)
            if not chunk:
                raise FTPError("服务器关闭了控制连接")
            self._buf += chunk
        line, self._buf = self._buf.split(b"\n", 1)
        return line.rstrip(b"\r")

    def read_response(self) -> FTPResponse:
        if not self.sock:
            raise FTPError("控制连接未建立")
        started = time.monotonic()
        first = self._readline()
        text = decode_response(first)
        code = 0
        if len(text) >= 3 and text[:3].isdigit():
            code = int(text[:3])
        lines = [text]
        if len(text) >= 4 and text[3] == "-":
            terminator = "{:03d} ".format(code)
            while True:
                line = decode_response(self._readline())
                lines.append(line)
                if line.startswith(terminator):
                    break
                if len(lines) > 200:
                    break
        elapsed = int((time.monotonic() - started) * 1000)
        combined = "\n".join(lines)
        if self.log is not None:
            self.log.response(code, combined, elapsed)
        return FTPResponse(code=code, text=combined,
                            raw=("\n".join(lines)).encode("utf-8", "replace"),
                            elapsed_ms=elapsed, lines=lines)

    def send_command(self, command: str, arg: Optional[bytes] = None,
                     display: Optional[str] = None, note: str = "") -> FTPResponse:
        if not self.sock:
            raise FTPError("控制连接未建立")
        wire = command.encode("ascii", "strict")
        if arg is not None:
            wire += b" " + arg
        wire += b"\r\n"
        shown = display or command
        if self.log is not None:
            self.log.command(shown, note=note)
        self.sock.sendall(wire)
        response = self.read_response()
        return response

    def feat(self) -> List[str]:
        response = self.send_command("FEAT", display="FEAT")
        lines = []
        if response.code in (211, 214):
            for line in response.lines[1:]:
                line = line.strip()
                if line and not re.match(r"^\d{3}\s", line):
                    for token in line.split():
                        lines.append(token.upper())
        self.features = sorted(set(lines))
        return self.features

    def pwd(self) -> FTPResponse:
        return self.send_command("PWD", display="PWD")

    def type_i(self) -> FTPResponse:
        return self.send_command("TYPE I", display="TYPE I")

    # --------------------------------------------------------------- 登录探测
    def _reconnect_for_probe(self) -> bool:
        self._close_socket_only()
        try:
            self.connect()
            return True
        except Exception as exc:
            if self.log is not None:
                self.log.error("登录编码探测重连失败：{}".format(exc))
            return False

    def _ensure_clean_control(self) -> bool:
        """若控制连接因前次数据超时而失步/断开，使用已验证编码重建干净会话。"""
        if self.sock and not self.control_dirty:
            return True
        if not self.login_encoding:
            return False
        if self.log is not None:
            self.log.info("检测到控制连接失步或断开，使用已验证编码重建控制连接…")
        self._close_socket_only()
        try:
            self.connect()
            if self._session_anonymous:
                u = self.send_command("USER", b"anonymous", display="USER anonymous（重连恢复）")
                if u.code in (331, 332):
                    p = self.send_command("PASS", b"anonymous@", display="PASS ******（重连恢复）")
                    if p.code != 230:
                        self._close_socket_only()
                        return False
                elif u.code != 230:
                    self._close_socket_only()
                    return False
            else:
                enc = self.login_encoding
                raw_user = self._session_user.encode(enc)
                u = self.send_command(
                    "USER", raw_user,
                    display="USER {}（{}，重连恢复）".format(mask_username(self._session_user), enc.upper()),
                )
                if u.code in (331, 332):
                    try:
                        raw_pass = self._session_pass.encode(enc)
                    except UnicodeEncodeError:
                        raw_pass = self._session_pass.encode("utf-8", "replace")
                    p = self.send_command("PASS", raw_pass, display="PASS ******（重连恢复）")
                    if p.code != 230:
                        self._close_socket_only()
                        return False
                elif u.code != 230:
                    self._close_socket_only()
                    return False
            self._after_login()
            try:
                self.type_i()
            except Exception:
                pass
            self.control_dirty = False
            return True
        except Exception as exc:
            if self.log is not None:
                self.log.error("控制连接重建失败：{}".format(format_socket_error(exc)))
            self._close_socket_only()
            return False

    def _run_dummy_user_probe(self, result: LoginProbe) -> None:
        if result.dummy_user_code:
            return
        if self._reconnect_for_probe():
            dummy = "ftpdiag_probe_{}".format(os.urandom(3).hex())
            try:
                resp = self.send_command(
                    "USER", dummy.encode("ascii"), display="USER <随机探测名>（UTF-8，ASCII）",
                    note="仅用于判断服务器是否对任意用户名都返回 331；不提交密码")
                result.dummy_user_code = resp.code
                result.dummy_user_text = short_text(resp.text, 300)
            except Exception as exc:
                result.notes.append("无效用户名探测失败：{}".format(exc))
            finally:
                self._close_socket_only()

    def authenticate(self, username: str, password: str) -> LoginProbe:
        """以最小锁定风险探测用户名编码。

        默认只提交一次密码。当中文（非 ASCII）用户在 UTF-8 下得到 USER 331 + PASS 530，
        且无风险的随机用户名探测证明服务器对任意 USER 均返回 331（不区分账号存在性）时，
        才允许对 GBK 编码再提交一次密码，避免误杀 GBK 校园 FTP 服务器。
        """
        result = LoginProbe()
        if not self.sock:
            try:
                self.connect()
            except Exception as exc:
                result.message = "控制连接失败：{}".format(exc)
                result.error_kind = "network"
                return result

        if username.lower() == "anonymous":
            try:
                u = self.send_command("USER", b"anonymous",
                                      display="USER anonymous（内置匿名模式）")
                result.attempts.append(LoginAttempt(
                    encoding="anonymous", user_bytes_len=len("anonymous"),
                    user_code=u.code, user_text=short_text(u.text, 300)))
                if u.code in (331, 332):
                    p = self.send_command("PASS", b"anonymous@",
                                          display="PASS ******（匿名邮箱占位）")
                    result.attempts[-1].pass_code = p.code
                    result.attempts[-1].pass_text = short_text(p.text, 300)
                    result.success = p.code == 230
                elif u.code == 230:
                    result.success = True
                if result.success:
                    self.login_encoding = "anonymous"
                    self.file_encoding = "utf-8"
                    self._session_anonymous = True
                    self._session_user = "anonymous"
                    self._session_pass = ""
                    result.encoding = "anonymous"
                    result.message = "匿名登录成功"
                    self._after_login()
                else:
                    result.error_kind = "anonymous_denied"
                    result.message = "服务器拒绝匿名登录"
            except Exception as exc:
                result.error_kind = "network"
                result.message = "匿名登录异常：{}".format(exc)
            return result

        candidates = [("UTF-8", "utf-8"), ("GBK", "gbk")]
        encoded_candidates = []
        for label, enc in candidates:
            try:
                raw_u = username.encode(enc)
                encoded_candidates.append((label, enc, raw_u))
            except UnicodeEncodeError:
                encoded_candidates.append((label, enc, None))

        attempted_byte_keys = set()
        password_attempted = False
        allow_alt_encoding_pass = False
        last_pass_code = 0
        any_user_accepted = False
        successful = False

        for idx, (label, enc, raw_user) in enumerate(encoded_candidates):
            if raw_user is None:
                result.attempts.append(LoginAttempt(
                    encoding=label, user_bytes_len=0, note="用户名无法用该编码表示"))
                continue
            key = raw_user
            if key in attempted_byte_keys:
                result.attempts.append(LoginAttempt(
                    encoding=label,
                    user_bytes_len=len(raw_user),
                    note="与已尝试编码的字节完全相同（ASCII 用户名），未重复发送",
                ))
                continue
            attempted_byte_keys.add(key)
            if not self.sock and not self._reconnect_for_probe():
                result.attempts.append(LoginAttempt(
                    encoding=label, user_bytes_len=len(raw_user), note="重连失败"))
                break
            display = "USER {}（{}，{} 字节）".format(
                mask_username(username), label, len(raw_user))
            try:
                user_resp = self.send_command("USER", raw_user, display=display)
            except Exception as exc:
                result.attempts.append(LoginAttempt(
                    encoding=label, user_bytes_len=len(raw_user),
                    note="发送 USER 失败：{}".format(exc)))
                self._close_socket_only()
                break
            attempt = LoginAttempt(
                encoding=label,
                user_bytes_len=len(raw_user),
                user_code=user_resp.code,
                user_text=short_text(user_resp.text, 300),
            )
            result.attempts.append(attempt)
            if user_resp.code in (331, 332):
                any_user_accepted = True
                result.user_accepted = True
                if user_resp.code == 332:
                    attempt.note = "服务器要求 ACCT，程序未实现"
                    self._close_socket_only()
                    break
                if password_attempted and not allow_alt_encoding_pass:
                    attempt.note = "已提交过一次密码且服务器区分用户名存在性；不重复提交，避免账号锁定"
                    self._close_socket_only()
                    continue
                if result.lockout_suspected:
                    attempt.note = "检测到账号锁定提示；停止提交密码"
                    self._close_socket_only()
                    break
                try:
                    raw_pass = password.encode(enc)
                except UnicodeEncodeError:
                    raw_pass = password.encode("utf-8", "replace")
                try:
                    pass_resp = self.send_command(
                        "PASS", raw_pass, display="PASS ******",
                        note="按 {} 编码发送；密码不记录".format(label))
                except Exception as exc:
                    attempt.note = "发送 PASS 失败：{}".format(exc)
                    self._close_socket_only()
                    break
                if password_attempted and allow_alt_encoding_pass:
                    attempt.note = "服务器对任意 USER 均返回 331，已用 {} 编码补充尝试一次登录".format(label)
                    allow_alt_encoding_pass = False
                password_attempted = True
                result.password_attempted = True
                last_pass_code = pass_resp.code
                attempt.pass_code = pass_resp.code
                attempt.pass_text = short_text(pass_resp.text, 300)
                if pass_resp.code == 230:
                    successful = True
                    result.success = True
                    result.encoding = enc
                    self.login_encoding = enc
                    self.file_encoding = enc
                    self._session_user = username
                    self._session_pass = password
                    self._session_anonymous = False
                    break
                if pass_resp.code == 530:
                    if self._looks_locked(pass_resp.text):
                        result.lockout_suspected = True
                    # 关闭当前连接以便安全探测无效用户名或另一编码。
                    self._close_socket_only()
                    has_distinct_next = any(
                        ru is not None and ru not in attempted_byte_keys
                        for _, _, ru in encoded_candidates[idx + 1:]
                    )
                    if has_distinct_next and not result.lockout_suspected:
                        self._run_dummy_user_probe(result)
                        if result.dummy_user_code in (331, 332):
                            allow_alt_encoding_pass = True
                else:
                    self._close_socket_only()
                continue
            elif user_resp.code == 230:
                successful = True
                result.success = True
                result.encoding = enc
                self.login_encoding = enc
                self.file_encoding = enc
                self._session_user = username
                self._session_pass = password
                self._session_anonymous = False
                break
            else:
                if self._looks_locked(user_resp.text):
                    result.lockout_suspected = True
                attempt.note = "USER 阶段被拒绝"
                self._close_socket_only()
                continue

        if successful:
            result.message = "登录成功；服务器接受的用户名编码：{}".format(result.encoding.upper())
            self._after_login()
            return result

        # 未成功时，若尚未探测过无效用户名，用随机名判断服务器是否在 USER 阶段区分账号。
        if (password_attempted or not any_user_accepted) and not result.dummy_user_code:
            self._run_dummy_user_probe(result)

        result.password_attempted = password_attempted
        if result.lockout_suspected:
            result.error_kind = "account_locked"
            result.message = "服务器提示账号被锁定/禁用/尝试次数过多；请等待或联系管理员，程序不会继续猜密码。"
        elif last_pass_code == 530:
            if result.dummy_user_code == 530:
                result.error_kind = "bad_password"
                result.message = "用户名已被服务器接受，但密码被拒绝；判定为密码错误（高置信度）。"
            elif result.dummy_user_code in (331, 332):
                result.error_kind = "password_or_username"
                result.message = ("服务器对任意 USER 都返回 331，无法仅凭 FTP 响应区分“密码错误”与“用户名不存在”；"
                                  "已按不同编码各最多尝试一次，不会反复猜密码。")
            else:
                result.error_kind = "bad_password"
                result.message = "USER 已被接受、PASS 返回 530；优先判定为密码错误。"
        elif any_user_accepted:
            result.error_kind = "password_or_username"
            result.message = "服务器接受了 USER，但未能完成登录；请检查密码或账号权限。"
        else:
            if result.dummy_user_code == 530:
                result.error_kind = "username_or_encoding"
                result.message = ("UTF-8 与 GBK 两种用户名编码都在 USER 阶段被拒绝；"
                                  "更可能是用户名不存在/拼写错误，或服务器不接受中文用户名。")
            else:
                result.error_kind = "username_or_encoding"
                result.message = ("两种编码均未登录成功，且服务器未明确区分用户名存在性；"
                                  "请核对用户名与编码（报告保留了两组原始响应）。")
        return result

    @staticmethod
    def _looks_locked(text: str) -> bool:
        s = (text or "").lower()
        markers = ("locked", "disabled", "too many", "denied", "blocked",
                   "锁定", "禁用", "过多", "拒绝", "禁止")
        return any(m in s for m in markers)

    def _after_login(self) -> None:
        # 登录后读取 FEAT，决定文件名编码。FEAT 失败不影响连接。
        try:
            self.feat()
        except Exception:
            self.features = []
        if any("UTF8" in f or "UTF-8" in f for f in self.features):
            try:
                r = self.send_command("OPTS UTF8 ON", display="OPTS UTF8 ON")
                if r.code in (200, 202):
                    self.file_encoding = "utf-8"
            except Exception:
                pass
        if not self.file_encoding:
            self.file_encoding = self.login_encoding or "utf-8"

    def _encode_name(self, name: str) -> bytes:
        enc = self.file_encoding or "utf-8"
        try:
            return name.encode(enc)
        except (UnicodeEncodeError, LookupError):
            return name.encode("utf-8", "replace")

    # ------------------------------------------------------------------ PASV
    def open_passive(self, force_peer: bool = False, prefer_epsv: bool = False) -> PassiveProbe:
        self._ensure_clean_control()
        probe = PassiveProbe(mode="EPSV" if prefer_epsv else "PASV",
                             peer_ip=self.peer_ip, forced_peer=force_peer)
        started = time.monotonic()
        response = None
        try:
            if prefer_epsv:
                response = self.send_command("EPSV", display="EPSV")
                probe.raw = short_text(response.text, 500)
                if response.code == 229:
                    port = parse_epsv(response.text)
                    probe.returned_ip = self.peer_ip
                    probe.returned_port = port
                    probe.mode = "EPSV"
                else:
                    probe.error = "EPSV 未成功：{} {}".format(response.code, short_text(response.text))
                    return probe
            else:
                response = self.send_command("PASV", display="PASV")
                probe.raw = short_text(response.text, 500)
                if response.code != 227:
                    probe.error = "PASV 未成功：{} {}".format(response.code, short_text(response.text))
                    return probe
                returned_ip, port = parse_pasv(response.text)
                probe.returned_ip = returned_ip
                probe.returned_port = port
                try:
                    probe.private_returned = bool(ipaddress.ip_address(returned_ip).is_private)
                except ValueError:
                    probe.private_returned = False
                probe.differs_from_peer = returned_ip != self.peer_ip

            target_ip = self.peer_ip if (force_peer or not probe.returned_ip) else probe.returned_ip
            if target_ip in ("0.0.0.0", "::"):
                target_ip = self.peer_ip
                force_peer = True
            probe.target_ip = target_ip
            probe.forced_peer = force_peer
            if ":" in target_ip:
                af = socket.AF_INET6
            else:
                af = socket.AF_INET
            ds = socket.socket(af, socket.SOCK_STREAM)
            ds.settimeout(self.timeout)
            try:
                ds.connect((target_ip, probe.returned_port))
                probe.connected = True
                try:
                    probe.local_port = ds.getsockname()[1]
                except Exception:
                    pass
                self.data_sock = ds
                if self.log is not None:
                    self.log.info("PASV 数据连接成功：{}:{}（{}）".format(
                        target_ip, probe.returned_port,
                        "强制控制对端 IP" if force_peer else "使用服务器返回 IP"))
            except Exception as exc:
                probe.error = format_socket_error(exc)
                try:
                    ds.close()
                except Exception:
                    pass
                self.data_sock = None
                if self.log is not None:
                    self.log.error("PASV 数据连接 {}:{} 失败：{}".format(
                        target_ip, probe.returned_port, probe.error))
        except Exception as exc:
            self.control_dirty = True
            probe.error = format_socket_error(exc)
            if self.log is not None:
                self.log.error("PASV 协商失败：{}".format(probe.error))
        finally:
            probe.elapsed_ms = int((time.monotonic() - started) * 1000)
        return probe

    def probe_live_pasv_port(self, timeout: Optional[float] = None) -> Dict[str, Any]:
        """发起一次新的 PASV，对活动监听端口分别探测返回 IP 与控制对端 IP 的 TCP 可达性。"""
        out: Dict[str, Any] = {
            "returned_ip": "",
            "peer_ip": self.peer_ip,
            "port": 0,
            "returned_connected": None,
            "returned_error": "",
            "peer_connected": None,
            "peer_error": "",
            "connected": False,
            "ip": "",
            "error": "",
            "elapsed_ms": 0,
        }
        started = time.monotonic()
        if not self._ensure_clean_control():
            out["error"] = "控制连接不可用"
            return out
        try:
            resp = self.send_command("PASV", display="PASV（独立数据端口 TCP 探测）")
            if resp.code != 227:
                out["error"] = "PASV 返回 {}".format(resp.code)
                return out
            ret_ip, port = parse_pasv(resp.text)
            out["returned_ip"] = ret_ip
            out["port"] = port
            probe_timeout = timeout or min(4.0, self.timeout)

            def _try_tcp(ip: str) -> Tuple[bool, str]:
                af = socket.AF_INET6 if ":" in ip else socket.AF_INET
                s = socket.socket(af, socket.SOCK_STREAM)
                s.settimeout(probe_timeout)
                try:
                    s.connect((ip, port))
                    return True, ""
                except Exception as exc:
                    return False, format_socket_error(exc)
                finally:
                    try:
                        s.close()
                    except Exception:
                        pass

            # 优先探测控制对端 IP（判断高端口是否被校园网/防火墙拦截）
            if self.peer_ip:
                ok_p, err_p = _try_tcp(self.peer_ip)
                out["peer_connected"] = ok_p
                out["peer_error"] = err_p
                out["ip"] = self.peer_ip
                out["connected"] = ok_p
                out["error"] = err_p
            if ret_ip and ret_ip != self.peer_ip:
                ok_r, err_r = _try_tcp(ret_ip)
                out["returned_connected"] = ok_r
                out["returned_error"] = err_r
            elif ret_ip:
                out["returned_connected"] = out["peer_connected"]
                out["returned_error"] = out["peer_error"]
            self._abort_data()
        except Exception as exc:
            self.control_dirty = True
            out["error"] = format_socket_error(exc)
        finally:
            out["elapsed_ms"] = int((time.monotonic() - started) * 1000)
        return out

    def _abort_data(self) -> None:
        self.close_data()
        try:
            if self.sock:
                self.send_command("ABOR", display="ABOR")
        except Exception:
            pass

    def _read_data(self, max_bytes: int, sink=None, preview_limit: int = 12000) -> tuple:
        """读取数据连接。返回 (preview, sha, truncated, error, preview, total)。"""
        if not self.data_sock:
            return b"", "", False, "数据连接不存在", b"", 0
        import hashlib
        h = hashlib.sha256()
        total = 0
        truncated = False
        error = ""
        preview = b""
        try:
            self.data_sock.settimeout(self.timeout)
            while True:
                chunk = self.data_sock.recv(65536)
                if not chunk:
                    break
                total += len(chunk)
                h.update(chunk)
                if sink:
                    sink.write(chunk)
                elif len(preview) < preview_limit:
                    preview += chunk[:preview_limit - len(preview)]
                if total > max_bytes:
                    truncated = True
                    break
        except Exception as exc:
            error = format_socket_error(exc)
        finally:
            self.close_data()
        return (preview, h.hexdigest(), truncated, error, preview, total)

    # --------------------------------------------------------------- 列目录
    def list_directory(self, force_peer: bool = False, command: str = "",
                       prefer_epsv: bool = False) -> ListResult:
        result = ListResult(command=command or ("MLSD" if "MLSD" in self.features else "LIST"))
        started = time.monotonic()
        attempts = []
        if command:
            attempts.append(command)
        else:
            if "MLSD" in self.features:
                attempts.append("MLSD")
            attempts.append("LIST")
        for cmd in attempts:
            passive = self.open_passive(force_peer=force_peer, prefer_epsv=prefer_epsv)
            result.passive = passive
            if not passive.connected:
                result.error = passive.error or "数据连接失败"
                self._abort_data()
                result.elapsed_ms = int((time.monotonic() - started) * 1000)
                return result
            try:
                resp = self.send_command(cmd, display=cmd)
                result.code = resp.code
                result.command = cmd
                if resp.code not in (125, 150):
                    result.error = "{} 返回 {} {}".format(cmd, resp.code, short_text(resp.text))
                    self.close_data()
                    if resp.code in (500, 502, 504, 550) and cmd != "LIST":
                        # 某些服务器允许 LIST 但禁用/拒绝 MLSD；继续回退。
                        continue
                    result.elapsed_ms = int((time.monotonic() - started) * 1000)
                    return result
                data, sha, truncated, derr, preview, total = self._read_data(
                    4 * 1024 * 1024, preview_limit=4 * 1024 * 1024)
                final = self.read_response()
                result.final_code = final.code
                result.data_bytes = total
                result.text = decode_response(preview)
                result.entries = parse_listing(result.text)
                result.success = final.code in (226, 250) and not derr and not truncated
                if not result.success:
                    result.error = derr or "最终响应 {} {}".format(final.code, short_text(final.text))
                if truncated:
                    result.error = "目录列表超过读取上限，已截断"
                result.elapsed_ms = int((time.monotonic() - started) * 1000)
                if self.log is not None:
                    self.log.info("{} 完成：{} 字节，{} 个条目，最终 {}".format(
                        cmd, total, len(result.entries), final.code))
                return result
            except Exception as exc:
                result.error = "{} 执行异常：{}".format(cmd, format_socket_error(exc))
                self.close_data()
                try:
                    self.read_response()
                except Exception:
                    # 传输或控制响应超时，控制信道已失步，下次操作将自动重建干净连接。
                    self.control_dirty = True
                    self._close_socket_only()
                result.elapsed_ms = int((time.monotonic() - started) * 1000)
                return result
        result.elapsed_ms = int((time.monotonic() - started) * 1000)
        return result

    # --------------------------------------------------------------- 下载
    def download(self, remote_name: str, expected_size: Optional[int] = None,
                 max_bytes: int = 16 * 1024 * 1024, force_peer: bool = False,
                 prefer_epsv: bool = False) -> TransferResult:
        result = TransferResult(kind="download", filename=remote_name,
                                expected_size=expected_size)
        started = time.monotonic()
        passive = self.open_passive(force_peer=force_peer, prefer_epsv=prefer_epsv)
        result.passive = passive
        if not passive.connected:
            result.error = passive.error or "数据连接失败"
            self._abort_data()
            result.elapsed_ms = int((time.monotonic() - started) * 1000)
            return result
        fd = None
        path = ""
        try:
            fd, path = tempfile.mkstemp(prefix="ftpdiag_dl_", suffix=".bin")
            with os.fdopen(fd, "wb") as sink:
                fd = None
                result.command = "RETR {}".format(remote_name)
                resp = self.send_command("RETR", self._encode_name(remote_name),
                                         display=result.command)
                result.code = resp.code
                result.response_text = short_text(resp.text, 1000)
                if resp.code not in (125, 150):
                    result.error = "RETR 返回 {} {}".format(resp.code, short_text(resp.text))
                    result.permission_denied = resp.code in (550, 553)
                    self.close_data()
                    return result
                preview, sha, truncated, derr, _preview, _total = self._read_data(
                    max_bytes, sink=sink)
            result.local_path = path
            result.bytes_count = os.path.getsize(path) if os.path.exists(path) else 0
            final = self.read_response()
            result.final_code = final.code
            result.final_text = short_text(final.text, 1000)
            result.sha256 = sha
            result.success = final.code in (226, 250) and not derr and not truncated
            if truncated:
                result.error = "文件超过下载上限 {} 字节，已中止".format(max_bytes)
            elif derr:
                result.error = derr
            elif final.code not in (226, 250):
                result.error = "最终响应 {} {}".format(final.code, short_text(final.text))
            if expected_size is not None and result.success:
                if result.bytes_count == expected_size:
                    result.integrity = "大小一致（{} 字节）".format(result.bytes_count)
                else:
                    result.integrity = "大小不一致：期望 {}，实际 {}".format(expected_size, result.bytes_count)
                    result.error = result.integrity
            elif result.success:
                result.integrity = "服务器未提供文件大小；已计算 SHA-256"
            if not result.success:
                try:
                    os.unlink(path)
                except OSError:
                    pass
                result.local_path = ""
        except Exception as exc:
            result.error = "{}: {}".format(type(exc).__name__, exc)
            self.close_data()
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            result.elapsed_ms = int((time.monotonic() - started) * 1000)
        return result

    # --------------------------------------------------------------- 上传
    def _remote_size(self, name: str) -> Tuple[bool, str]:
        """检查远端文件是否已存在。返回 (exists, 说明)。"""
        try:
            r = self.send_command("SIZE", self._encode_name(name), display="SIZE {}".format(name))
            if r.code == 213:
                return True, "SIZE 返回 {}".format(short_text(r.text, 80))
            if r.code in (500, 502, 504):
                return False, "服务器不支持 SIZE（无法在 STOR 前完全确认，使用唯一时间戳名）"
            return False, "SIZE 返回 {}".format(r.code)
        except Exception as exc:
            return False, "SIZE 检查异常：{}".format(exc)

    def upload_test(self, filename: str, data: bytes, consent: bool = False,
                    force_peer: bool = False, prefer_epsv: bool = False) -> TransferResult:
        if not consent:
            raise PermissionError("上传测试必须由用户明确确认")
        result = TransferResult(kind="upload", filename=filename)
        started = time.monotonic()
        exists, exists_note = self._remote_size(filename)
        result.data_preview = exists_note
        if exists:
            result.error = "同名临时文件已存在，为不覆盖已有文件，已拒绝上传"
            result.critical = True
            return result
        passive = self.open_passive(force_peer=force_peer, prefer_epsv=prefer_epsv)
        result.passive = passive
        if not passive.connected:
            result.error = passive.error or "数据连接失败"
            self._abort_data()
            result.elapsed_ms = int((time.monotonic() - started) * 1000)
            return result
        try:
            result.command = "STOR {}".format(filename)
            resp = self.send_command("STOR", self._encode_name(filename),
                                     display=result.command)
            result.code = resp.code
            result.response_text = short_text(resp.text, 1000)
            if resp.code not in (125, 150):
                result.error = "STOR 返回 {} {}".format(resp.code, short_text(resp.text))
                result.permission_denied = resp.code in (550, 553)
                self.close_data()
                return result
            try:
                self.data_sock.sendall(data)
                self.close_data()
            except Exception as exc:
                result.error = "上传数据发送失败：{}".format(exc)
                self.close_data()
            try:
                final = self.read_response()
                result.final_code = final.code
                result.final_text = short_text(final.text, 1000)
                if final.code not in (226, 250):
                    result.error = "最终响应 {} {}".format(final.code, short_text(final.text))
                else:
                    result.success = not result.error
            except Exception as exc:
                result.error = "等待上传最终响应失败：{}".format(exc)
            result.bytes_count = len(data) if result.success else 0
            result.sha256 = sha256_bytes(data)
            # 无论上传是否成功，只要可能落盘，都尝试 DELE；失败必须标红。
            try:
                dele = self.send_command("DELE", self._encode_name(filename),
                                         display="DELE {}".format(filename))
                result.delete_code = dele.code
                result.delete_text = short_text(dele.text, 1000)
                result.delete_ok = dele.code in (250, 200)
                if not result.delete_ok:
                    result.delete_error = "DELE 返回 {} {}".format(dele.code, short_text(dele.text))
                    result.critical = True
            except Exception as exc:
                result.delete_ok = False
                result.delete_error = "DELE 异常：{}".format(exc)
                result.critical = True
        except Exception as exc:
            result.error = "{}: {}".format(type(exc).__name__, exc)
            self.close_data()
        finally:
            result.elapsed_ms = int((time.monotonic() - started) * 1000)
        return result

    # --------------------------------------------------------------- 主动模式
    def active_list_test(self, timeout: Optional[float] = None) -> dict:
        """PORT 主动模式探测。校园网/NAT 下失败是预期结果，不应当作主故障。"""
        started = time.monotonic()
        out = {
            "tested": False,
            "success": False,
            "expected_failure": True,
            "port_response": "",
            "accepted": False,
            "data_bytes": 0,
            "error": "",
            "elapsed_ms": 0,
        }
        listener = None
        try:
            self._ensure_clean_control()
            if not self.sock or not self.local_ip or ":" in self.local_ip:
                out["error"] = "当前控制连接不是 IPv4，跳过 PORT 探测"
                return out
            port_timeout = timeout or min(5.0, self.timeout)
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            bind_ip = self.local_ip if self.local_ip not in ("0.0.0.0", "") else ""
            listener.bind((bind_ip, 0))
            listener.listen(1)
            listener.settimeout(port_timeout)
            port = listener.getsockname()[1]
            nums = self.local_ip.split(".")
            arg = ",".join(nums + [str(port // 256), str(port % 256)])
            resp = self.send_command("PORT", arg.encode("ascii"), display="PORT {}".format(arg))
            out["tested"] = True
            out["port_response"] = "{} {}".format(resp.code, short_text(resp.text))
            if resp.code != 200:
                out["error"] = "PORT 命令未被接受"
                return out

            # RFC 959: 服务器收到 LIST 后才会回连客户端的 PORT；
            # 并发 accept 可同时兼容“先连后 150”和“先 150 后连”两类 FTP 服务器。
            accepted_box: Dict[str, Any] = {"conn": None, "error": None}

            def _accept_worker() -> None:
                try:
                    c, _ = listener.accept()
                    accepted_box["conn"] = c
                except Exception as exc:
                    accepted_box["error"] = exc

            accept_thread = threading.Thread(target=_accept_worker, daemon=True)
            accept_thread.start()

            old_timeout = self.sock.gettimeout()
            try:
                self.sock.settimeout(port_timeout)
                list_resp = self.send_command("LIST", display="LIST（主动模式 PORT）")
            except Exception as exc:
                self.control_dirty = True
                out["error"] = "发送主动模式 LIST 失败：{}".format(format_socket_error(exc))
                try:
                    listener.close()
                except Exception:
                    pass
                accept_thread.join(timeout=0.5)
                return out
            finally:
                if self.sock:
                    try:
                        self.sock.settimeout(old_timeout)
                    except Exception:
                        pass

            if list_resp.code not in (125, 150):
                out["error"] = "LIST 返回 {} {}（校园网/NAT 下预期失败）".format(
                    list_resp.code, short_text(list_resp.text))
                try:
                    listener.close()
                except Exception:
                    pass
                accept_thread.join(timeout=0.5)
                return out

            accept_thread.join(timeout=port_timeout)
            conn = accepted_box.get("conn")
            if conn is None:
                err = accepted_box.get("error")
                if isinstance(err, socket.timeout) or err is None:
                    out["error"] = "服务器未回连本地 PORT（校园网/NAT 下预期失败）"
                else:
                    out["error"] = "主动模式回连失败：{}".format(format_socket_error(err))
                try:
                    self.read_response()
                except Exception:
                    self.control_dirty = True
                return out

            out["accepted"] = True
            conn.settimeout(port_timeout)
            try:
                data = b""
                while True:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                    if len(data) > 12000000:
                        break
                out["data_bytes"] = len(data)
            finally:
                try:
                    conn.close()
                except Exception:
                    pass
            try:
                final = self.read_response()
                out["success"] = final.code in (226, 250)
                if not out["success"]:
                    out["error"] = "最终响应 {} {}".format(final.code, short_text(final.text))
            except Exception as exc:
                self.control_dirty = True
                out["error"] = "等待 LIST 最终响应失败：{}".format(format_socket_error(exc))
        except Exception as exc:
            out["error"] = "PORT 探测异常：{}".format(exc)
        finally:
            if listener:
                try:
                    listener.close()
                except Exception:
                    pass
            out["elapsed_ms"] = int((time.monotonic() - started) * 1000)
        return out


def probe_tls(host: str, port: int, timeout: float = 10.0,
              connect_ip: str = "", log: Optional[ProtocolLog] = None) -> TLSProbe:
    """在独立连接上探测 AUTH TLS、证书和时间有效性；不升级主控制连接。"""
    result = TLSProbe()
    result.local_time = now_iso()
    client = None
    try:
        client = FTPClient(host, port, timeout=timeout, log=log,
                           connect_ip=connect_ip)
        client.connect()
        resp = client.send_command("AUTH TLS", display="AUTH TLS")
        result.auth_code = resp.code
        result.auth_text = short_text(resp.text, 500)
        if resp.code != 234:
            result.error = "服务器不支持 AUTH TLS（{}）".format(resp.code)
            return result
        result.auth_tls_supported = True
        raw_sock = client.sock
        # 先不校验证书，确保能读到证书信息。
        ctx = ssl._create_unverified_context()
        try:
            tls = ctx.wrap_socket(raw_sock, server_hostname=host if not _is_ip(host) else None)
            result.handshake_ok = True
            result.protocol = tls.version() or ""
            cipher = tls.cipher()
            result.cipher = cipher[0] if cipher else ""
            cert = tls.getpeercert() or {}
            result.not_before = cert.get("notBefore", "")
            result.not_after = cert.get("notAfter", "")
            result.issuer = _name_to_text(cert.get("issuer", ()))
            result.subject = _name_to_text(cert.get("subject", ()))
            tls.close()
            client.sock = None
            # 再用默认校验连接一次，记录验证错误。
            client2 = FTPClient(host, port, timeout=timeout, log=log, connect_ip=connect_ip)
            client2.connect()
            try:
                r2 = client2.send_command("AUTH TLS", display="AUTH TLS（证书校验）")
                if r2.code == 234:
                    vctx = ssl.create_default_context()
                    # IP 直连时不做主机名匹配，但仍验证证书链/有效期。
                    vctx.check_hostname = False
                    try:
                        vtls = vctx.wrap_socket(client2.sock,
                                                server_hostname=host if not _is_ip(host) else None)
                        result.verify_ok = True
                        vtls.close()
                        client2.sock = None
                    except ssl.SSLError as exc:
                        result.verify_error = "{}: {}".format(type(exc).__name__, exc)
            finally:
                client2.close()
            if not result.verify_ok and not result.verify_error:
                result.verify_error = "默认证书校验未通过（服务器可能使用自签名证书）"
            if result.not_before or result.not_after:
                try:
                    now_ts = time.time()
                    if result.not_before and now_ts < ssl.cert_time_to_seconds(result.not_before):
                        result.time_problem = "本机时间早于证书生效时间（notBefore={}）".format(result.not_before)
                    if result.not_after and now_ts > ssl.cert_time_to_seconds(result.not_after):
                        result.time_problem = "本机时间晚于证书过期时间（notAfter={}）".format(result.not_after)
                except Exception:
                    pass
        except ssl.SSLError as exc:
            result.error = "TLS 握手失败：{}".format(exc)
        except Exception as exc:
            result.error = "TLS 探测异常：{}".format(exc)
    except Exception as exc:
        result.error = "TLS 探测连接失败：{}".format(exc)
    finally:
        try:
            if client:
                client.close()
        except Exception:
            pass
    return result


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _name_to_text(parts) -> str:
    out = []
    for rdn in parts or ():
        for key, value in rdn:
            out.append("{}={}".format(key, value))
    return ", ".join(out)
