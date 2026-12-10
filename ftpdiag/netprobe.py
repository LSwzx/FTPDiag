"""TCP 连通性与 FTP banner 探测。"""

from __future__ import annotations

import dataclasses
import ipaddress
import socket
import time
from dataclasses import dataclass, field
from typing import List, Optional

from .config import FALLBACK_TIMEOUT
from .logbook import ProtocolLog
from .models import Target
from .util import decode_response, format_socket_error, now_iso, short_text


@dataclass
class TCPAttempt:
    address: str
    port: int
    connected: bool
    elapsed_ms: int = 0
    error: str = ""

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


@dataclass
class TCPResult:
    connected: bool = False
    peer_ip: str = ""
    local_ip: str = ""
    elapsed_ms: int = 0
    error: str = ""
    attempts: List[TCPAttempt] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = dataclasses.asdict(self)
        d["attempts"] = [a.to_dict() for a in self.attempts]
        return d


@dataclass
class PortEntry:
    port: int
    primary: bool = False
    connected: bool = False
    peer_ip: str = ""
    local_ip: str = ""
    banner: str = ""
    banner_code: int = 0
    elapsed_ms: int = 0
    error: str = ""
    selected: bool = False
    attempts: List[TCPAttempt] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = dataclasses.asdict(self)
        d["attempts"] = [a.to_dict() for a in self.attempts]
        return d


def tcp_probe(host: str, port: int, timeout: float,
              addresses: Optional[List[str]] = None) -> TCPResult:
    result = TCPResult()
    started = time.monotonic()
    if not addresses:
        try:
            infos = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
            addresses = []
            for info in infos:
                ip = info[4][0]
                if ip not in addresses:
                    addresses.append(ip)
        except Exception as exc:
            result.error = "解析失败：{}".format(format_socket_error(exc))
            result.elapsed_ms = int((time.monotonic() - started) * 1000)
            return result
    for ip in addresses:
        attempt_started = time.monotonic()
        attempt = TCPAttempt(address=ip, port=port, connected=False)
        sock = None
        try:
            family = socket.AF_INET6 if ":" in ip else socket.AF_INET
            sock = socket.socket(family, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((ip, port))
            attempt.connected = True
            result.connected = True
            result.peer_ip = ip
            result.local_ip = sock.getsockname()[0]
            try:
                sock.close()
            except Exception:
                pass
            sock = None
        except Exception as exc:
            attempt.error = format_socket_error(exc)
            if sock:
                try:
                    sock.close()
                except Exception:
                    pass
        finally:
            attempt.elapsed_ms = int((time.monotonic() - attempt_started) * 1000)
            result.attempts.append(attempt)
        if result.connected:
            break
    if not result.connected:
        result.error = "; ".join("{}: {}".format(a.address, a.error) for a in result.attempts)
    result.elapsed_ms = int((time.monotonic() - started) * 1000)
    return result


def read_banner(host: str, port: int, timeout: float,
                address: str = "",
                addresses: Optional[List[str]] = None) -> tuple:
    """返回 (connected, banner_text, code, local_ip, error, attempts, elapsed_ms)。"""
    addr_list = [address] if address else (list(addresses) if addresses else None)
    result = tcp_probe(host, port, timeout, addr_list)
    if not result.connected:
        return False, "", 0, "", result.error, result.attempts, result.elapsed_ms
    sock = None
    started = time.monotonic()
    banner = ""
    code = 0
    error = ""
    try:
        family = socket.AF_INET6 if ":" in result.peer_ip else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((result.peer_ip, port))
        data = b""
        while b"\n" not in data and len(data) < 8192:
            chunk = sock.recv(2048)
            if not chunk:
                break
            data += chunk
            text = decode_response(data)
            if len(text) >= 4 and text[:3].isdigit() and text[3] in " -":
                # 单行 220 或 220- 多行：多行再读一轮到结束。
                if text[3] == "-":
                    term = text[:3] + " "
                    while term not in text and len(data) < 8192:
                        chunk = sock.recv(2048)
                        if not chunk:
                            break
                        data += chunk
                        text = decode_response(data)
                break
        banner = decode_response(data).strip()
        if len(banner) >= 3 and banner[:3].isdigit():
            code = int(banner[:3])
    except Exception as exc:
        error = format_socket_error(exc)
    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass
    return True, banner, code, result.local_ip, error, result.attempts, int(
        (time.monotonic() - started) * 1000)


def scan_ports(target: Target, timeout: float,
               addresses: Optional[List[str]] = None,
               log: Optional[ProtocolLog] = None) -> List[PortEntry]:
    """按 URL 端口 -> 21 -> 2121 -> 2021 尝试，记录每次连接与 banner。

    一旦某个端口返回 220 就停止，避免对备用端口做无谓的连接。
    """
    entries: List[PortEntry] = []
    candidates = target.port_candidates()
    for idx, port in enumerate(candidates):
        primary = idx == 0
        effective_timeout = timeout if primary else min(FALLBACK_TIMEOUT, timeout)
        entry = PortEntry(port=port, primary=primary)
        started = time.monotonic()
        if log is not None:
            log.info("端口探测：{}:{}（超时 {:.1f}s）".format(target.host, port, effective_timeout))
        connected, banner, code, local_ip, error, attempts, connect_ms = read_banner(
            target.host, port, effective_timeout,
            addresses=addresses if addresses else None)
        entry.connected = connected
        entry.banner = short_text(banner, 2000)
        entry.banner_code = code
        entry.local_ip = local_ip
        entry.error = error
        entry.attempts = attempts
        entry.elapsed_ms = int((time.monotonic() - started) * 1000)
        if attempts:
            connected_attempt = next((a for a in attempts if a.connected), None)
            entry.peer_ip = connected_attempt.address if connected_attempt else ""
        if code == 220:
            entry.selected = True
            entries.append(entry)
            if log is not None:
                log.info("端口 {} 返回 220，选为控制端口".format(port))
            break
        entries.append(entry)
        if not connected:
            if log is not None:
                log.error("端口 {} 无法连接：{}".format(port, error))
        else:
            if log is not None:
                log.error("端口 {} 已连接但未返回有效 220 banner（code={}）".format(port, code))
    return entries
