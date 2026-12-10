"""Windows 本机网络环境采集。

只调用系统自带的 ipconfig / route / netsh / sc，不依赖 PowerShell，
也不下载任何组件。所有原始输出都会被保留，供日志导出和人工复核。
"""

from __future__ import annotations

import dataclasses
import locale
import os
import platform
import re
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .config import PROXY_ENV_NAMES
from .util import (
    boot_time_iso,
    clean_text,
    format_socket_error,
    is_admin,
    is_windows,
    now_iso,
    parse_ip_list,
)

CREATE_NO_WINDOW = 0x08000000 if is_windows() else 0


@dataclass
class CommandResult:
    command: str
    returncode: Optional[int] = None
    stdout: str = ""
    stderr: str = ""
    error: str = ""
    duration_ms: int = 0
    encoding: str = ""

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.error

    def to_dict(self, include_raw: bool = True) -> dict:
        d = {
            "command": self.command,
            "returncode": self.returncode,
            "duration_ms": self.duration_ms,
            "ok": self.ok,
            "error": self.error,
        }
        if include_raw:
            d["stdout"] = self.stdout
            d["stderr"] = self.stderr
        return d


def _decode_console(data: bytes) -> tuple:
    if not data:
        return "", ""
    encodings = []
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        encodings.append("utf-16")
    encodings.extend(["utf-8", "gbk", locale.getpreferredencoding(False) or "mbcs"])
    for enc in encodings:
        try:
            return data.decode(enc), enc
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("utf-8", "replace"), "utf-8/replace"


def run_command(args: List[str], timeout: float = 12.0) -> CommandResult:
    command = " ".join(args)
    started = time.monotonic()
    try:
        proc = subprocess.run(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
            check=False,
        )
        out, enc = _decode_console(proc.stdout)
        err, _ = _decode_console(proc.stderr)
        return CommandResult(
            command=command,
            returncode=proc.returncode,
            stdout=clean_text(out),
            stderr=clean_text(err),
            duration_ms=int((time.monotonic() - started) * 1000),
            encoding=enc,
        )
    except FileNotFoundError:
        return CommandResult(command=command, error="命令不存在", duration_ms=int((time.monotonic() - started) * 1000))
    except subprocess.TimeoutExpired:
        return CommandResult(command=command, error="命令执行超时（{:.0f}s）".format(timeout),
                             duration_ms=int((time.monotonic() - started) * 1000))
    except OSError as exc:
        return CommandResult(command=command, error=format_socket_error(exc),
                             duration_ms=int((time.monotonic() - started) * 1000))


@dataclass
class Adapter:
    name: str
    description: str = ""
    mac: str = ""
    ipv4: List[str] = field(default_factory=list)
    ipv6: List[str] = field(default_factory=list)
    gateways: List[str] = field(default_factory=list)
    dns: List[str] = field(default_factory=list)
    dhcp: str = ""
    media_state: str = ""
    is_wifi: bool = False

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


@dataclass
class Route:
    destination: str
    netmask: str = ""
    gateway: str = ""
    interface: str = ""
    metric: str = ""
    family: str = "IPv4"
    adapter: str = ""

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


@dataclass
class WifiInfo:
    service_available: bool = False
    state: str = ""
    ssid: str = ""
    bssid: str = ""
    authentication: str = ""
    cipher: str = ""
    signal: str = ""
    radio_type: str = ""
    channel: str = ""
    profile: str = ""
    raw_error: str = ""
    interfaces: List[dict] = field(default_factory=list)

    @property
    def connected(self) -> bool:
        s = (self.state or "").lower()
        return ("connected" in s or "已连接" in s) and "disconnected" not in s and "断开" not in s

    def to_dict(self) -> dict:
        d = dataclasses.asdict(self)
        d["connected"] = self.connected
        return d


@dataclass
class ProxyInfo:
    enabled: bool = False
    proxy_server: str = ""
    pac_url: str = ""
    proxy_override: str = ""
    auto_detect: bool = False
    env: Dict[str, str] = field(default_factory=dict)
    winhttp_raw: str = ""
    winhttp_direct: bool = False
    registry_error: str = ""

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


@dataclass
class EnvironmentInfo:
    collected_at: str
    admin: bool
    windows: Dict[str, Any]
    hostname: str
    windows_user: str
    adapters: List[Adapter]
    default_routes: List[Route]
    all_routes: List[Route]
    wifi: WifiInfo
    wifi_profiles: List[str]
    proxies: ProxyInfo
    dns_servers: List[str]
    commands: Dict[str, CommandResult]
    boot_time: str
    timezone_name: str
    timezone_offset: str
    w32time: str

    def to_dict(self, include_raw: bool = False, redactor=None) -> dict:
        d = {
            "collected_at": self.collected_at,
            "admin": self.admin,
            "windows": self.windows,
            "hostname": self.hostname,
            "windows_user": self.windows_user,
            "adapters": [a.to_dict() for a in self.adapters],
            "default_routes": [r.to_dict() for r in self.default_routes],
            "route_count": len(self.all_routes),
            "wifi": self.wifi.to_dict(),
            "wifi_profiles": self.wifi_profiles,
            "proxies": self.proxies.to_dict(),
            "dns_servers": self.dns_servers,
            "boot_time": self.boot_time,
            "timezone": {"name": self.timezone_name, "offset": self.timezone_offset},
            "w32time": self.w32time,
            "commands": {k: v.to_dict(include_raw=include_raw) for k, v in self.commands.items()},
        }
        if redactor:
            return redactor.deep(d)
        return d

    def raw_env_files(self, redactor=None) -> Dict[str, str]:
        files = {}
        for key, result in self.commands.items():
            body = "# 命令: {}\n# 返回码: {}\n\n".format(result.command, result.returncode)
            body += result.stdout or ""
            if result.stderr:
                body += "\n\n[stderr]\n" + result.stderr
            if result.error:
                body += "\n\n[error] " + result.error
            if redactor:
                body = redactor.redact(body)
            files["{}.txt".format(key)] = body
        p = self.proxies
        proxy_lines = [
            "# 代理设置原文（注册表 HKCU Internet Settings + 环境变量 + WinHTTP）",
            "系统代理启用: {}".format(p.enabled),
            "ProxyServer: {}".format(p.proxy_server),
            "AutoConfigURL: {}".format(p.pac_url),
            "ProxyOverride: {}".format(p.proxy_override),
            "AutoDetect: {}".format(p.auto_detect),
            "WinHTTP 直连: {}".format(p.winhttp_direct),
            "",
            "[代理环境变量]",
        ]
        for k, v in sorted(p.env.items()):
            proxy_lines.append("{}={}".format(k, v))
        proxy_lines.extend(["", "[WinHTTP]", p.winhttp_raw or "（无输出）"])
        body = "\n".join(proxy_lines)
        if redactor:
            body = redactor.redact(body)
        files["proxy.txt"] = body
        return files


def _norm_label(s: str) -> str:
    return re.sub(r"[\s.．。·]+", "", (s or "")).lower()


def _strip_ip_suffix(value: str) -> str:
    value = (value or "").strip()
    value = re.sub(r"[（(](首选|Preferred|临时|Temporary|公共|Public|已弃用|Deprecated)[）)]",
                   "", value, flags=re.I)
    value = value.replace("%", "%")
    return value.strip().rstrip(",")


def _extract_ips(value: str) -> List[str]:
    value = _strip_ip_suffix(value)
    # IPv6 带 %接口号 时，保留但去掉区域后再校验。
    out = []
    for token in re.split(r"[,;\s]+", value):
        token = token.strip()
        if not token:
            continue
        candidate = token.split("%", 1)[0]
        try:
            import ipaddress
            ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if token not in out:
            out.append(token)
    return out


def parse_ipconfig(text: str) -> tuple:
    """返回 (adapters, hostname, windows_user, global_fields)。"""
    adapters: List[Adapter] = []
    hostname = ""
    current: Optional[Adapter] = None
    last_field = ""
    global_fields: Dict[str, str] = {}
    lines = (text or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")
    heading_re = re.compile(r"^[^\s].*:\s*$")

    for raw_line in lines:
        if not raw_line.strip():
            continue
        line = raw_line.rstrip()
        is_heading = bool(heading_re.match(line)) and "windows ip" not in line.lower()
        if is_heading:
            # “主机名 . . . : xxx” 不是适配器标题；没有缩进且含冒号，但通常键值对
            # 的第一段有空格/点。这里只看真标题：冒号前没有 " . " 也没有多个空格。
            before = line[:-1]
            if " . " in before or "  " in before or "：" in before:
                is_heading = False
        if is_heading:
            current = Adapter(name=line[:-1].strip())
            current.is_wifi = any(k in current.name.lower() for k in ("wlan", "wi-fi", "wifi", "无线"))
            adapters.append(current)
            last_field = ""
            continue

        if ":" in line or "：" in line:
            sep = ":" if ":" in line and ("：" not in line or line.index(":") < line.index("：")) else "："
            key, value = line.split(sep, 1)
            label = _norm_label(key)
            value = value.strip()
            last_field = ""
            if current is None:
                # Windows IP 配置的全局信息
                if any(k in label for k in ("主机名", "hostname")):
                    hostname = value
                global_fields[label] = value
                continue
            if any(k in label for k in ("描述", "description")):
                current.description = value
            elif any(k in label for k in ("物理地址", "physicaladdress")):
                current.mac = value
            elif "ipv4" in label and "地址" in label or "ipv4address" in label:
                current.ipv4.extend(_extract_ips(value))
                last_field = "ipv4"
            elif "ipv6" in label and "地址" in label or "ipv6address" in label:
                current.ipv6.extend(_extract_ips(value))
                last_field = "ipv6"
            elif any(k in label for k in ("默认网关", "defaultgateway")):
                current.gateways.extend(_extract_ips(value))
                last_field = "gateway"
            elif any(k in label for k in ("dns服务器", "dnsservers")):
                current.dns.extend(_extract_ips(value))
                last_field = "dns"
            elif any(k in label for k in ("媒体状态", "mediastate")):
                current.media_state = value
            elif any(k in label for k in ("dhcp已启用", "dhcpenabled")):
                current.dhcp = value
            else:
                last_field = ""
            continue

        # 无冒号的续行：DNS、网关、IPv6 地址
        if current is not None and raw_line.startswith((" ", "\t")):
            vals = _extract_ips(line)
            if not vals:
                continue
            if last_field == "dns":
                current.dns.extend([v for v in vals if v not in current.dns])
            elif last_field == "gateway":
                current.gateways.extend([v for v in vals if v not in current.gateways])
            elif last_field == "ipv6":
                current.ipv6.extend([v for v in vals if v not in current.ipv6])
            elif last_field == "ipv4":
                current.ipv4.extend([v for v in vals if v not in current.ipv4])
    return adapters, hostname, global_fields


def parse_route(text: str, family: str = "IPv4") -> List[Route]:
    routes: List[Route] = []
    for line in (text or "").replace("\r", "").split("\n"):
        fields = line.split()
        if len(fields) < 5:
            continue
        if family == "IPv4":
            if not re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", fields[0]):
                continue
            dest, netmask, gateway, iface, metric = fields[:5]
            if dest == "0.0.0.0" and netmask == "0.0.0.0":
                routes.append(Route(dest, netmask, gateway, iface, metric, family))
            elif dest not in ("Network",):
                # 只把非默认路由用于统计（数量），避免报告过大。
                routes.append(Route(dest, netmask, gateway, iface, metric, family))
        else:
            if fields[0] == "::/0" or fields[0].lower() == "::/0":
                metric = fields[2] if len(fields) > 2 else ""
                dest = fields[0]
                gateway = fields[-1] if fields[-1].count(":") >= 2 else ""
                iface = fields[-2] if len(fields) >= 2 else ""
                routes.append(Route(dest, "", gateway, iface, metric, family))
            else:
                # route print -6 也可能给出 ::/0 行，只需默认路由。
                continue
    return routes


def _key_value_lines(text: str) -> List[tuple]:
    pairs = []
    for line in (text or "").replace("\r", "").split("\n"):
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip()
        value = value.strip()
        if key and value:
            pairs.append((key, value))
    return pairs


WIFI_KEYS = {
    "name": ("名称", "name"),
    "description": ("描述", "description"),
    "guid": ("guid",),
    "state": ("状态", "state"),
    "ssid": ("ssid",),
    "bssid": ("bssid",),
    "network_type": ("网络类型", "networktype"),
    "radio_type": ("无线电类型", "radiotype"),
    "authentication": ("身份验证", "authentication"),
    "cipher": ("密码", "cipher"),
    "connection_mode": ("连接模式", "connectionmode"),
    "channel": ("通道", "channel"),
    "receive_rate": ("接收速率", "receiverate"),
    "transmit_rate": ("传输速率", "transmitrate"),
    "signal": ("信号", "signal"),
    "profile": ("配置文件", "profile"),
}


def _wifi_field(key: str) -> str:
    k = _norm_label(key)
    for field, candidates in WIFI_KEYS.items():
        if any(k == c or k.startswith(c) for c in candidates):
            return field
    return ""


def parse_wifi(text: str) -> WifiInfo:
    info = WifiInfo()
    lower = (text or "").lower()
    if "无线自动配置服务未运行" in text or "wireless autoconfig service is not running" in lower:
        info.raw_error = "WLAN AutoConfig 服务未运行"
        return info
    if "没有无线接口" in text or "no wireless interface" in lower:
        info.raw_error = "没有无线接口"
        return info
    pairs = _key_value_lines(text)
    if not pairs:
        return info
    info.service_available = True
    fields = {}
    current = {}
    for key, value in pairs:
        field = _wifi_field(key)
        if field:
            if field == "name" and current:
                info.interfaces.append(current)
                current = {}
            current[field] = value
            fields.setdefault(field, value)
    if current:
        info.interfaces.append(current)
    info.state = fields.get("state", "")
    info.ssid = fields.get("ssid", "")
    info.bssid = fields.get("bssid", "")
    info.authentication = fields.get("authentication", "")
    info.cipher = fields.get("cipher", "")
    info.signal = fields.get("signal", "")
    info.radio_type = fields.get("radio_type", "")
    info.channel = fields.get("channel", "")
    info.profile = fields.get("profile", "")
    return info


def parse_wifi_profiles(text: str) -> List[str]:
    names = []
    for line in (text or "").replace("\r", "").split("\n"):
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        k = _norm_label(key)
        if "profile" in k or "配置文件" in k:
            name = value.strip()
            if name and name not in names:
                names.append(name)
    return names


def _read_proxy_registry() -> tuple:
    values: Dict[str, Any] = {}
    error = ""
    try:
        import winreg
        path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as key:
            for name in ("ProxyEnable", "ProxyServer", "AutoConfigURL", "ProxyOverride", "AutoDetect"):
                try:
                    v, _ = winreg.QueryValueEx(key, name)
                    values[name] = v
                except OSError:
                    pass
    except Exception as exc:
        error = str(exc)
    return values, error


def parse_winhttp_proxy(text: str) -> bool:
    lower = (text or "").lower()
    if "direct access" in lower or "直接访问" in text:
        return True
    return False


def collect_environment(command_timeout: float = 12.0) -> EnvironmentInfo:
    if is_windows():
        commands = {
            "ipconfig": run_command(["ipconfig", "/all"], timeout=command_timeout),
            "route4": run_command(["route", "print", "-4"], timeout=command_timeout),
            "route6": run_command(["route", "print", "-6"], timeout=command_timeout),
            "wlan": run_command(["netsh", "wlan", "show", "interfaces"], timeout=command_timeout),
            "wlan_profiles": run_command(["netsh", "wlan", "show", "profiles"], timeout=command_timeout),
            "winhttp": run_command(["netsh", "winhttp", "show", "proxy"], timeout=command_timeout),
            "interfaces": run_command(["netsh", "interface", "show", "interface"], timeout=command_timeout),
            "w32time": run_command(["sc", "query", "w32time"], timeout=min(6.0, command_timeout)),
        }
        w32 = run_command(["w32tm", "/query", "/status"], timeout=min(6.0, command_timeout))
        commands["w32tm_status"] = w32
    else:
        commands = {}

    ipconfig_raw = commands.get("ipconfig", CommandResult(command="ipconfig /all")).stdout
    adapters, hostname, global_fields = parse_ipconfig(ipconfig_raw)
    route4_raw = commands.get("route4", CommandResult(command="route print -4")).stdout
    route6_raw = commands.get("route6", CommandResult(command="route print -6")).stdout
    routes4 = parse_route(route4_raw, "IPv4")
    routes6 = parse_route(route6_raw, "IPv6")
    all_routes = routes4 + routes6
    default_routes = [r for r in all_routes
                      if r.destination in ("0.0.0.0", "::/0")]
    # 将默认路由关联到适配器名（接口 IP -> adapter）。
    for r in default_routes:
        for a in adapters:
            if r.interface in a.ipv4 or r.interface in a.ipv6:
                r.adapter = a.name
                break

    wifi = parse_wifi(commands.get("wlan", CommandResult(command="netsh wlan show interfaces")).stdout)
    profiles = parse_wifi_profiles(
        commands.get("wlan_profiles", CommandResult(command="netsh wlan show profiles")).stdout
    )

    reg, reg_error = _read_proxy_registry() if is_windows() else ({}, "")
    proxy_server = str(reg.get("ProxyServer", "") or "")
    pac_url = str(reg.get("AutoConfigURL", "") or "")
    proxy_enabled = bool(int(reg.get("ProxyEnable", 0) or 0)) or bool(pac_url)
    env_proxy = {name: os.environ.get(name, "") for name in PROXY_ENV_NAMES if os.environ.get(name)}
    winhttp_raw = commands.get("winhttp", CommandResult(command="netsh winhttp show proxy")).stdout
    proxies = ProxyInfo(
        enabled=proxy_enabled,
        proxy_server=proxy_server,
        pac_url=pac_url,
        proxy_override=str(reg.get("ProxyOverride", "") or ""),
        auto_detect=bool(int(reg.get("AutoDetect", 0) or 0)),
        env=env_proxy,
        winhttp_raw=winhttp_raw,
        winhttp_direct=parse_winhttp_proxy(winhttp_raw),
        registry_error=reg_error,
    )

    dns = []
    for a in adapters:
        for server in a.dns:
            if server not in dns:
                dns.append(server)

    if not hostname:
        hostname = socket.gethostname()
    windows_user = os.environ.get("USERNAME", "") or os.environ.get("USER", "")

    if is_windows():
        try:
            wv = sys.getwindowsversion()
            windows = {
                "product": platform.platform(),
                "release": platform.release(),
                "version": "{}.{}.{}".format(wv.major, wv.minor, wv.build),
                "build": str(wv.build),
                "service_pack": getattr(wv, "service_pack", ""),
                "machine": platform.machine(),
                "processor": platform.processor(),
            }
            try:
                import winreg
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as k:
                    for reg_name, key_name in (("ProductName", "product_name"),
                                               ("DisplayVersion", "display_version"),
                                               ("CurrentBuild", "current_build"),
                                               ("UBR", "ubr"),
                                               ("EditionID", "edition")):
                        try:
                            v, _ = winreg.QueryValueEx(k, reg_name)
                            windows[key_name] = str(v)
                        except OSError:
                            pass
            except Exception:
                pass
        except Exception:
            windows = {"product": platform.platform(), "machine": platform.machine()}
    else:
        windows = {"product": platform.platform(), "machine": platform.machine()}

    now = __import__("datetime").datetime.now().astimezone()
    tzname = now.tzname() or "" if now.tzinfo else ""
    offset = now.strftime("%z")
    boot = boot_time_iso()
    w32time = ""
    if commands.get("w32tm_status"):
        c = commands["w32tm_status"]
        w32time = (c.stdout or c.stderr or c.error or "").strip()
    if not w32time and commands.get("w32time"):
        w32time = commands["w32time"].stdout.strip()

    return EnvironmentInfo(
        collected_at=now_iso(),
        admin=is_admin(),
        windows=windows,
        hostname=hostname or socket.gethostname(),
        windows_user=windows_user,
        adapters=adapters,
        default_routes=default_routes,
        all_routes=all_routes,
        wifi=wifi,
        wifi_profiles=profiles,
        proxies=proxies,
        dns_servers=dns,
        commands=commands,
        boot_time=boot,
        timezone_name=tzname,
        timezone_offset=offset,
        w32time=w32time,
    )


def default_route_summary(env: EnvironmentInfo) -> List[str]:
    out = []
    for r in env.default_routes:
        out.append("{} -> {}（接口 {}，metric {}，{}）".format(
            r.destination, r.gateway, r.interface, r.metric, r.adapter or "未知适配器"))
    return out
