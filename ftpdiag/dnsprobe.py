"""DNS 主动探测：系统解析 vs 公共 DNS，A/AAAA 分开记录。

只使用 UDP socket 和标准库，不依赖 DoH/外部程序；nslookup 原文另作证据。
"""

from __future__ import annotations

import dataclasses
import ipaddress
import os
import random
import socket
import struct
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .config import DNS_QUERY_TIMEOUT, PUBLIC_DNS_SERVERS
from .util import format_socket_error, now_iso, is_ip_literal
from .winenv import run_command


QTYPE = {1: "A", 28: "AAAA", 5: "CNAME"}
RCODE = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}


@dataclass
class DnsAnswer:
    server: str
    qtype: str
    addresses: List[str] = field(default_factory=list)
    cname: List[str] = field(default_factory=list)
    rcode: int = -1
    rcode_text: str = ""
    elapsed_ms: int = 0
    error: str = ""
    truncated: bool = False

    @property
    def ok(self) -> bool:
        return not self.error and self.rcode == 0

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


@dataclass
class DnsProbeResult:
    host: str
    is_ip: bool
    system_v4: List[str] = field(default_factory=list)
    system_v6: List[str] = field(default_factory=list)
    system_error: str = ""
    system_v4_error: str = ""
    system_v6_error: str = ""
    system_elapsed_ms: int = 0
    public: List[DnsAnswer] = field(default_factory=list)
    nslookup_raw: str = ""
    nslookup_error: str = ""
    divergent: bool = False
    resolution_failed: bool = False
    notes: List[str] = field(default_factory=list)
    collected_at: str = field(default_factory=now_iso)

    @property
    def public_v4(self) -> List[str]:
        out = []
        for a in self.public:
            if a.qtype == "A" and a.ok:
                for ip in a.addresses:
                    if ip not in out:
                        out.append(ip)
        return out

    @property
    def public_v6(self) -> List[str]:
        out = []
        for a in self.public:
            if a.qtype == "AAAA" and a.ok:
                for ip in a.addresses:
                    if ip not in out:
                        out.append(ip)
        return out

    @property
    def public_ok_count(self) -> int:
        return sum(1 for a in self.public if a.ok)

    def public_errors(self) -> List[str]:
        return ["{} {}: {}".format(a.server, a.qtype, a.error or a.rcode_text)
                for a in self.public if not a.ok]

    def to_dict(self) -> dict:
        d = dataclasses.asdict(self)
        d["public_v4"] = self.public_v4
        d["public_v6"] = self.public_v6
        d["public_ok_count"] = self.public_ok_count
        return d


def _encode_name(name: str) -> bytes:
    name = (name or "").strip().rstrip(".")
    if not name:
        return b"\x00"
    try:
        name.encode("ascii")
    except UnicodeEncodeError:
        name = name.encode("idna").decode("ascii")
    out = b""
    for label in name.split("."):
        b = label.encode("ascii")
        if len(b) > 63:
            raise ValueError("DNS 标签过长")
        out += bytes([len(b)]) + b
    return out + b"\x00"


def build_query(name: str, qtype: int, query_id: int) -> bytes:
    header = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    return header + _encode_name(name) + struct.pack("!HH", qtype, 1)


def _read_name(data: bytes, offset: int, depth: int = 0) -> Tuple[str, int]:
    if depth > 20:
        raise ValueError("DNS 压缩指针循环")
    labels = []
    while True:
        if offset >= len(data):
            raise ValueError("DNS 名称越界")
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("DNS 指针越界")
            ptr = ((length & 0x3F) << 8) | data[offset + 1]
            suffix, _ = _read_name(data, ptr, depth + 1)
            if suffix:
                labels.append(suffix)
            offset += 2
            break
        offset += 1
        if offset + length > len(data):
            raise ValueError("DNS 标签越界")
        label_bytes = data[offset:offset + length]
        try:
            labels.append(label_bytes.decode("idna"))
        except Exception:
            labels.append(label_bytes.decode("ascii", "replace"))
        offset += length
    return ".".join(labels), offset


def parse_response(data: bytes, expected_id: int) -> dict:
    if len(data) < 12:
        raise ValueError("DNS 响应过短")
    ident, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
    if ident != expected_id:
        raise ValueError("DNS 响应 ID 不匹配（可能被篡改/干扰）")
    qr = (flags >> 15) & 1
    if not qr:
        raise ValueError("DNS 响应不是 QR=1")
    rcode = flags & 0x0F
    truncated = bool((flags >> 9) & 1)
    offset = 12
    for _ in range(qd):
        _, offset = _read_name(data, offset)
        if offset + 4 > len(data):
            raise ValueError("DNS 问题段越界")
        offset += 4
    addresses = []
    cnames = []
    for _ in range(an):
        _, offset = _read_name(data, offset)
        if offset + 10 > len(data):
            raise ValueError("DNS 答案段越界")
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        rdata = data[offset:offset + rdlen]
        if len(rdata) != rdlen:
            raise ValueError("DNS rdata 越界")
        offset += rdlen
        if rclass != 1:
            continue
        if rtype == 1 and rdlen == 4:
            ip = socket.inet_ntoa(rdata)
            if ip not in addresses:
                addresses.append(ip)
        elif rtype == 28 and rdlen == 16:
            ip = socket.inet_ntop(socket.AF_INET6, rdata)
            if ip not in addresses:
                addresses.append(ip)
        elif rtype == 5:
            try:
                cname, _ = _read_name(data, offset - rdlen)
                if cname and cname not in cnames:
                    cnames.append(cname)
            except Exception:
                pass
    return {
        "rcode": rcode,
        "rcode_text": RCODE.get(rcode, "RCODE{}".format(rcode)),
        "truncated": truncated,
        "addresses": addresses,
        "cnames": cnames,
    }


def query_public_dns(server: str, name: str, qtype: int,
                     qtype_name: str, timeout: float = DNS_QUERY_TIMEOUT) -> DnsAnswer:
    started = time.monotonic()
    query_id = random.randint(0, 65535)
    result = DnsAnswer(server=server, qtype=qtype_name)
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        packet = build_query(name, qtype, query_id)
        sock.sendto(packet, (server, 53))
        data, _ = sock.recvfrom(4096)
        parsed = parse_response(data, query_id)
        result.rcode = parsed["rcode"]
        result.rcode_text = parsed["rcode_text"]
        result.truncated = parsed["truncated"]
        result.addresses = parsed["addresses"]
        result.cname = parsed["cnames"]
        if result.truncated:
            result.error = "响应被截断（未启用 TCP 重试）"
    except socket.timeout:
        result.error = "查询超时（{:.1f}s）".format(timeout)
    except Exception as exc:
        result.error = "{}: {}".format(type(exc).__name__, exc)
    finally:
        try:
            if sock:
                sock.close()
        except Exception:
            pass
        result.elapsed_ms = int((time.monotonic() - started) * 1000)
    return result


def _system_resolve(host: str, family: int, timeout: float) -> tuple:
    started = time.monotonic()
    box: Dict[str, Any] = {}

    def worker():
        try:
            infos = socket.getaddrinfo(host, None, family, socket.SOCK_STREAM)
            addrs = []
            for info in infos:
                ip = info[4][0]
                if ip not in addrs:
                    addrs.append(ip)
            box["addrs"] = addrs
        except Exception as exc:
            box["error"] = format_socket_error(exc)

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        return [], "系统解析超时（{:.1f}s）".format(timeout), int((time.monotonic() - started) * 1000)
    return box.get("addrs", []), box.get("error", ""), int((time.monotonic() - started) * 1000)


def _nslookup(host: str, timeout: float) -> tuple:
    try:
        c = run_command(["nslookup", host], timeout=timeout)
        text = (c.stdout or "") + (("\n[stderr]\n" + c.stderr) if c.stderr else "")
        return text.strip(), c.error
    except Exception as exc:
        return "", str(exc)


def probe_dns(host: str, timeout: float = DNS_QUERY_TIMEOUT,
              include_nslookup: bool = True) -> DnsProbeResult:
    host = (host or "").strip("[]")
    result = DnsProbeResult(host=host, is_ip=is_ip_literal(host))
    if result.is_ip:
        try:
            ip = ipaddress.ip_address(host.split("%", 1)[0])
            if ip.version == 4:
                result.system_v4 = [host]
            else:
                result.system_v6 = [host]
            result.notes.append("目标是 IP 字面量，跳过 DNS 解析对比。")
        except ValueError:
            result.system_error = "无法解析 IP 字面量"
        return result

    started = time.monotonic()
    v4, err4, ms4 = _system_resolve(host, socket.AF_INET, timeout)
    v6, err6, ms6 = _system_resolve(host, socket.AF_INET6, timeout)
    result.system_v4 = v4
    result.system_v6 = v6
    result.system_v4_error = err4
    result.system_v6_error = err6
    if not v4 and not v6:
        result.system_error = "; ".join(x for x in (err4, err6) if x)
        result.resolution_failed = True
    elif not v6 and err6:
        result.notes.append("本机没有可用的 IPv6 解析结果（可能未启用 IPv6）；这不等于 DNS 分流。")
    result.system_elapsed_ms = int((time.monotonic() - started) * 1000)

    tasks = []
    with ThreadPoolExecutor(max_workers=min(6, max(1, len(PUBLIC_DNS_SERVERS) * 2))) as pool:
        for server in PUBLIC_DNS_SERVERS:
            for qtype, qname in ((1, "A"), (28, "AAAA")):
                tasks.append(pool.submit(query_public_dns, server, host, qtype, qname, timeout))
        for future in as_completed(tasks):
            try:
                result.public.append(future.result())
            except Exception as exc:
                result.public.append(DnsAnswer(server="?", qtype="?", error=str(exc)))
    result.public.sort(key=lambda a: (a.qtype, a.server))

    # 只在同一地址族内比较；系统没有 IPv6 而公共 DNS 有 AAAA，不应算“分流”。
    v4_divergent = bool(result.system_v4 and result.public_v4 and
                        set(result.system_v4) != set(result.public_v4))
    v6_divergent = bool(result.system_v6 and result.public_v6 and
                        set(result.system_v6) != set(result.public_v6))
    result.divergent = v4_divergent or v6_divergent
    if not (result.system_v4 or result.system_v6) and (result.public_v4 or result.public_v6):
        result.resolution_failed = True
    if result.public_ok_count == 0:
        result.notes.append("所有公共 DNS 查询均失败；可能是校园网只允许系统 DNS，或 UDP/53 被拦截。")
    elif result.divergent:
        result.notes.append("系统解析结果与公共 DNS 不完全一致；CDN 多出口也会造成差异，需结合 TCP 结果判断。")

    if include_nslookup:
        nl, nlerr = _nslookup(host, min(8.0, timeout + 3.0))
        result.nslookup_raw = nl
        result.nslookup_error = nlerr
    return result
