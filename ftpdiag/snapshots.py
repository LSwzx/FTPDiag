"""环境快照与故障/恢复对比。"""

from __future__ import annotations

import dataclasses
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config import snapshots_dir
from .models import DiffItem, Snapshot
from .redact import Redactor
from .util import json_dumps, now_iso, now, run_id, stamp_for_file
from .winenv import EnvironmentInfo, collect_environment


def snapshot_data(env: EnvironmentInfo, redactor: Optional[Redactor] = None) -> Dict[str, Any]:
    data = {
        "collected_at": env.collected_at,
        "admin": env.admin,
        "windows": env.windows,
        "hostname": env.hostname,
        "windows_user": env.windows_user,
        "boot_time": env.boot_time,
        "timezone": {"name": env.timezone_name, "offset": env.timezone_offset},
        "adapters": [a.to_dict() for a in env.adapters],
        "default_routes": [r.to_dict() for r in env.default_routes],
        "dns_servers": list(env.dns_servers),
        "wifi": env.wifi.to_dict(),
        "wifi_profiles": list(env.wifi_profiles),
        "proxies": env.proxies.to_dict(),
        "commands": {k: v.to_dict(include_raw=True) for k, v in env.commands.items()},
    }
    if redactor:
        data = redactor.deep(data)
    return data


def make_snapshot(env: EnvironmentInfo, label: str, note: str = "",
                  redactor: Optional[Redactor] = None) -> Snapshot:
    sid = "snap_{}_{}".format(now().strftime("%Y%m%d_%H%M%S"), run_id()[-4:])
    return Snapshot(
        id=sid,
        created_at=now_iso(),
        label=label,
        note=note,
        data=snapshot_data(env, redactor),
    )


def save_snapshot(snapshot: Snapshot, directory: Optional[Path] = None) -> Path:
    directory = Path(directory) if directory else snapshots_dir()
    directory.mkdir(parents=True, exist_ok=True)
    safe_label = re.sub(r"[^0-9A-Za-z\u4e00-\u9fff_-]+", "_", snapshot.label or "snapshot")[:40]
    path = directory / "{}_{}.json".format(snapshot.id, safe_label)
    path.write_text(json.dumps(snapshot.to_dict(), ensure_ascii=False, indent=2),
                    encoding="utf-8")
    return path


def list_snapshots(directory: Optional[Path] = None) -> List[Tuple[Path, dict]]:
    directory = Path(directory) if directory else snapshots_dir()
    if not directory.exists():
        return []
    out = []
    for p in sorted(directory.glob("*.json"), key=lambda x: x.stat().st_mtime, reverse=True):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            out.append((p, data))
        except Exception:
            continue
    return out


def load_snapshot(spec: str, directory: Optional[Path] = None) -> Tuple[Path, dict]:
    p = Path(spec).expanduser()
    if p.exists():
        return p, json.loads(p.read_text(encoding="utf-8"))
    directory = Path(directory) if directory else snapshots_dir()
    candidates = list(directory.glob("*{}*".format(spec)))
    if not candidates:
        raise FileNotFoundError("找不到快照：{}（目录 {}）".format(spec, directory))
    p = max(candidates, key=lambda x: x.stat().st_mtime)
    return p, json.loads(p.read_text(encoding="utf-8"))


def _route_key(r: dict) -> str:
    return "{}|{}|{}|{}".format(r.get("gateway", ""), r.get("interface", ""),
                               r.get("metric", ""), r.get("adapter", ""))


def _adapter_map(data: dict) -> Dict[str, dict]:
    return {a.get("name", "?"): a for a in data.get("adapters", [])}


def diff_snapshots(a: dict, b: dict) -> List[DiffItem]:
    da = a.get("data", a)
    db = b.get("data", b)
    items: List[DiffItem] = []

    def add(area: str, before: Any, after: Any, note: str = ""):
        if before != after:
            items.append(DiffItem(area=area, before=before, after=after, changed=True, note=note))

    # 默认路由
    ra = sorted(_route_key(r) for r in da.get("default_routes", []))
    rb = sorted(_route_key(r) for r in db.get("default_routes", []))
    add("默认路由", ra, rb, "网关/接口/metric 有变化时，可能是 WiFi、VPN、DHCP 或网卡切换。")

    # DNS 服务器
    dnsa = sorted(da.get("dns_servers", []))
    dnsb = sorted(db.get("dns_servers", []))
    add("DNS 服务器", dnsa, dnsb, "DNS 服务器列表变化会改变解析出口/结果。")

    # 每个网卡的 DNS / IP / 状态
    aa = _adapter_map(da)
    ab = _adapter_map(db)
    for name in sorted(set(aa) | set(ab)):
        x = aa.get(name, {})
        y = ab.get(name, {})
        add("网卡 {} / IPv4".format(name), x.get("ipv4"), y.get("ipv4"),
            "IP 变化可能来自 DHCP 重新租约或网络切换。")
        add("网卡 {} / IPv6".format(name), x.get("ipv6"), y.get("ipv6"))
        add("网卡 {} / 状态".format(name), x.get("media_state"), y.get("media_state"))
        add("网卡 {} / DNS".format(name), x.get("dns"), y.get("dns"))

    # 代理
    pa = da.get("proxies", {}) or {}
    pb = db.get("proxies", {}) or {}
    for key, label in (
        ("enabled", "系统代理是否启用"),
        ("proxy_server", "系统代理服务器"),
        ("pac_url", "PAC 地址"),
        ("proxy_override", "代理绕过列表"),
        ("winhttp_direct", "WinHTTP 直连"),
        ("env", "代理环境变量"),
    ):
        add("代理 / " + label, pa.get(key), pb.get(key),
            "代理变化会影响浏览器/资源管理器，但本工具的原始 FTP 不经过 HTTP 代理。")

    # WiFi
    wa = da.get("wifi", {}) or {}
    wb = db.get("wifi", {}) or {}
    for key, label in (
        ("state", "WiFi 状态"),
        ("ssid", "WiFi SSID"),
        ("bssid", "WiFi BSSID"),
        ("authentication", "WiFi 认证"),
        ("signal", "WiFi 信号"),
    ):
        add("WiFi / " + label, wa.get(key), wb.get(key),
            "WiFi 连接/认证变化是“重启后恢复”的常见原因。")

    # 系统启动时间：重启本身会改变它，用于解释恢复。
    add("系统启动时间", da.get("boot_time"), db.get("boot_time"),
        "启动时间变化说明中途重启过；重启会清空租约、路由、DNS 缓存和网卡状态。")
    add("系统时间/时区", da.get("timezone"), db.get("timezone"))
    add("管理员状态", da.get("admin"), db.get("admin"))
    return items


def render_diff(items: List[DiffItem], label_a: str = "快照 A", label_b: str = "快照 B") -> str:
    lines = [
        "环境快照对比",
        "============",
        "对照: {}  ->  {}".format(label_a, label_b),
        "",
    ]
    if not items:
        lines.append("未发现默认路由、DNS、代理、WiFi、网卡状态或启动时间差异。")
        lines.append("如果故障已恢复但这里没有差异，可能是瞬时故障、服务器侧状态变化，")
        lines.append("或需要连续多次采样才能捕捉到时好时坏。")
        return "\n".join(lines) + "\n"
    lines.append("发现 {} 项差异：".format(len(items)))
    for i, item in enumerate(items, 1):
        lines.append("")
        lines.append("{}. {}".format(i, item.area))
        lines.append("   故障/之前: {}".format(_format_value(item.before)))
        lines.append("   恢复/之后: {}".format(_format_value(item.after)))
        if item.note:
            lines.append("   说明: {}".format(item.note))
    lines.append("")
    lines.append("解读建议：")
    lines.append("- 默认路由或 WiFi 状态变化：优先怀疑 WiFi ACL、VPN/多出口、DHCP 租约。")
    lines.append("- DNS 服务器或解析结果变化：优先怀疑 DNS 分流/缓存。")
    lines.append("- 代理开关变化：浏览器/资源管理器可能受影响，但本工具是 TCP 直连。")
    return "\n".join(lines) + "\n"


def _format_value(v: Any) -> str:
    if v is None:
        return "（无）"
    if isinstance(v, (list, tuple)):
        if not v:
            return "（空）"
        return ", ".join(str(x) for x in v)
    if isinstance(v, dict):
        if not v:
            return "（空）"
        return json.dumps(v, ensure_ascii=False, sort_keys=True)
    return str(v)
