"""A/B/C 分级修复。

A 级在 diagnostics.py 中自动执行；本模块实现必须弹窗确认的 B 级系统操作。
所有 B 级操作都保存变更前的值，并在失败时尽量回滚。
C 级只生成建议，不执行。
"""

from __future__ import annotations

import ctypes
import subprocess
import time
from typing import Dict, List, Optional

from .models import RepairRecord
from .util import is_admin, now_iso, short_text
from .winenv import run_command


def _notify_proxy_changed() -> None:
    try:
        wininet = ctypes.windll.wininet
        # INTERNET_OPTION_SETTINGS_CHANGED=39, INTERNET_OPTION_REFRESH=37
        wininet.InternetSetOptionW(None, 39, None, 0)
        wininet.InternetSetOptionW(None, 37, None, 0)
    except Exception:
        pass


def _wifi_adapter_name(runner) -> str:
    if runner.env:
        for a in runner.env.adapters:
            if a.is_wifi:
                return a.name
        for a in runner.env.adapters:
            if a.ipv4:
                return a.name
    return ""


class BRepairManager:
    def __init__(self, runner):
        self.runner = runner
        self.ui = runner.ui

    def _description(self, action_id: str) -> Dict[str, str]:
        wifi_adapter = _wifi_adapter_name(self.runner)
        descriptions = {
            "proxy_disable": {
                "title": "临时禁用系统代理（含 PAC）",
                "what": "把当前用户的 ProxyEnable 设为 0，并临时移除 AutoConfigURL；不修改 WinHTTP 代理。",
                "impact": "浏览器/资源管理器可能暂时无法通过代理上网；本工具的 FTP 是 TCP 直连，不受代理影响。",
                "rollback": "测试结束后自动恢复原来的 ProxyEnable、ProxyServer、AutoConfigURL、AutoDetect；并通知系统刷新代理设置。",
            },
            "nic_restart": {
                "title": "重启网卡（{}）".format(wifi_adapter or "当前网卡"),
                "what": "执行 netsh interface set interface admin=disabled 再 admin=enabled{}。".format(
                    "（接口：{}）".format(wifi_adapter) if wifi_adapter else ""),
                "impact": "会短暂断网，当前远程桌面/下载/在线操作会中断；校园网可能需要重新认证。",
                "rollback": "无论测试结果如何，程序都会在 finally 中重新启用网卡；若启用失败，报告会给出人工命令。",
            },
            "dhcp_renew": {
                "title": "释放并重新获取 DHCP 租约",
                "what": "对当前网卡执行 ipconfig /release 然后 /renew。",
                "impact": "会改变 IP、默认网关和 DNS；可能短时断网，且无法精确恢复原租约。",
                "rollback": "无法精确回滚旧租约；租约会由 DHCP 服务器重新分配。这是 B 级中风险较高的一项。",
            },
            "wifi_connect": {
                "title": "连接已保存的 WiFi",
                "what": "断开当前无线连接，然后 netsh wlan connect 到选定的已保存配置文件。",
                "impact": "会切换出口网络，可能触发校园网认证；当前网络连接会中断。",
                "rollback": "失败时尝试切回原来的 WiFi；成功后保留新 WiFi 并在报告中记录。",
            },
            "wifi_switch": {
                "title": "切换到另一个已保存 WiFi",
                "what": "断开当前无线连接，连接另一个已保存的 WiFi 配置文件。",
                "impact": "出口网络变化，可能绕过/触发不同的校园网 ACL；连接会短暂中断。",
                "rollback": "失败时尝试切回原来的 WiFi。",
            },
        }
        return descriptions.get(action_id, {
            "title": action_id, "what": "", "impact": "", "rollback": "未知操作，不执行。",
        })

    def execute(self, action_id: str) -> RepairRecord:
        if not is_admin():
            raise PermissionError("B 级修复需要管理员权限；请右键以管理员身份运行。")
        info = self._description(action_id)
        record = RepairRecord(
            level="B", id=action_id, title=info["title"],
            command="", executed=False, success=False,
            before="", after="", rollback=info["rollback"],
            detail="what={}；impact={}".format(info["what"], info["impact"]),
            system_changed=True,
        )
        confirm_text = (
            "将执行：{what}\n\n"
            "影响：{impact}\n\n"
            "恢复：{rollback}\n\n"
            "是否继续？"
        ).format(**info)
        if not self.ui.confirm_b_action(info["title"], confirm_text):
            record.detail = "用户取消；未执行。"
            record.after = "未执行"
            return record
        record.executed = True
        if action_id == "proxy_disable":
            return self._proxy_disable(record)
        if action_id == "nic_restart":
            return self._nic_restart(record)
        if action_id == "dhcp_renew":
            return self._dhcp_renew(record)
        if action_id in ("wifi_connect", "wifi_switch"):
            return self._wifi_connect(record)
        record.error = "未知的 B 级操作"
        record.detail = record.error
        return record

    # ------------------------------------------------------------------ 代理
    def _proxy_disable(self, record: RepairRecord) -> RepairRecord:
        try:
            import winreg
        except Exception as exc:
            record.error = "无法访问注册表：{}".format(exc)
            return record
        path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        names = ("ProxyEnable", "ProxyServer", "AutoConfigURL", "AutoDetect")
        saved: Dict[str, tuple] = {}
        key = None
        try:
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_READ | winreg.KEY_WRITE)
            for name in names:
                try:
                    value, typ = winreg.QueryValueEx(key, name)
                    saved[name] = (value, typ, True)
                except OSError:
                    saved[name] = (None, winreg.REG_SZ, False)
            record.before = "ProxyEnable={} AutoConfigURL={}".format(
                saved["ProxyEnable"][0], saved["AutoConfigURL"][0] or "无")
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
            try:
                winreg.DeleteValue(key, "AutoConfigURL")
            except OSError:
                pass
            _notify_proxy_changed()
            test = self.runner._retest("临时禁用系统代理后")
            record.success = test.list_ok
            record.after = test.summary()
            record.command = "注册表 HKCU Internet Settings: ProxyEnable=0, 删除 AutoConfigURL"
            record.detail += "；复测：" + test.summary()
            return record
        except Exception as exc:
            record.error = "{}: {}".format(type(exc).__name__, exc)
            record.after = "执行异常"
            return record
        finally:
            # 临时修复必须恢复，避免用户离开后代理仍被改掉。
            try:
                if key:
                    for name, (value, typ, existed) in saved.items():
                        try:
                            if existed:
                                winreg.SetValueEx(key, name, 0, typ, value)
                            else:
                                try:
                                    winreg.DeleteValue(key, name)
                                except OSError:
                                    pass
                        except Exception:
                            pass
                    winreg.CloseKey(key)
                _notify_proxy_changed()
                record.rollback = (record.rollback + "（已执行恢复）")
            except Exception as exc:
                record.rollback = (record.rollback + "；恢复失败：{}".format(exc))

    # ------------------------------------------------------------------ 网卡
    def _nic_restart(self, record: RepairRecord) -> RepairRecord:
        name = _wifi_adapter_name(self.runner)
        if not name:
            record.error = "没有找到可重启的网卡名称"
            return record
        record.before = "网卡：{}".format(name)
        disabled = False
        try:
            # 先尝试禁用，再在 finally 中启用；即使测试失败也不会把网卡留在禁用状态。
            r1 = run_command(["netsh", "interface", "set", "interface",
                              "name={}".format(name), "admin=disabled"], timeout=15)
            disabled = r1.ok
            record.command = "netsh interface set interface name=\"{}\" admin=disabled / enabled".format(name)
            if not disabled:
                record.error = "禁用网卡失败：{}".format(r1.stderr or r1.stdout or r1.error)
                return record
            time.sleep(2.0)
            r2 = run_command(["netsh", "interface", "set", "interface",
                              "name={}".format(name), "admin=enabled"], timeout=15)
            disabled = not r2.ok
            if not r2.ok:
                record.error = "重新启用网卡失败：{}".format(r2.stderr or r2.stdout or r2.error)
                return record
            time.sleep(4.0)
            test = self.runner._retest("重启网卡后")
            record.success = test.list_ok
            record.after = test.summary()
            record.detail += "；复测：" + test.summary()
            return record
        except Exception as exc:
            record.error = "{}: {}".format(type(exc).__name__, exc)
            return record
        finally:
            if disabled:
                try:
                    run_command(["netsh", "interface", "set", "interface",
                                 "name={}".format(name), "admin=enabled"], timeout=15)
                except Exception:
                    pass
            record.rollback = record.rollback + "（已确保重新启用）"

    # ------------------------------------------------------------------ DHCP
    def _dhcp_renew(self, record: RepairRecord) -> RepairRecord:
        name = _wifi_adapter_name(self.runner)
        if not name:
            record.error = "没有找到可续租的网卡名称"
            return record
        record.before = "网卡：{}".format(name)
        record.command = "ipconfig /release \"{}\" && ipconfig /renew \"{}\"".format(name, name)
        try:
            r1 = run_command(["ipconfig", "/release", name], timeout=25)
            r2 = run_command(["ipconfig", "/renew", name], timeout=45)
            if not r2.ok:
                record.error = "续租失败：{}".format(r2.stderr or r2.stdout or r2.error)
            time.sleep(2.0)
            test = self.runner._retest("重新获取 DHCP 后")
            record.success = test.list_ok
            record.after = test.summary()
            record.detail += "；release={}；renew={}".format(r1.returncode, r2.returncode)
            return record
        except Exception as exc:
            record.error = "{}: {}".format(type(exc).__name__, exc)
            return record

    # ------------------------------------------------------------------ WiFi
    def _wifi_connect(self, record: RepairRecord) -> RepairRecord:
        if not self.runner.env:
            record.error = "没有环境信息"
            return record
        profiles = list(self.runner.env.wifi_profiles)
        if not profiles:
            record.error = "没有已保存的 WiFi 配置文件"
            return record
        current = self.runner.env.wifi.ssid or ""
        choice = self.runner.ui.choose_wifi_profile(profiles, current)
        if not choice:
            record.detail = "用户未选择 WiFi 配置文件，未执行。"
            record.executed = False
            return record
        record.command = "netsh wlan disconnect; netsh wlan connect name=\"{}\"".format(choice)
        record.before = "当前 SSID={}".format(current or "未知")
        try:
            run_command(["netsh", "wlan", "disconnect"], timeout=15)
            time.sleep(1.0)
            r = run_command(["netsh", "wlan", "connect", "name={}".format(choice)], timeout=20)
            if not r.ok:
                record.error = "连接 WiFi 失败：{}".format(r.stderr or r.stdout or r.error)
                return record
            time.sleep(5.0)
            test = self.runner._retest("切换 WiFi 后")
            record.success = test.list_ok
            record.after = "{}；{}".format(choice, test.summary())
            record.detail += "；复测：" + test.summary()
            if not record.success and current:
                try:
                    run_command(["netsh", "wlan", "connect", "name={}".format(current)], timeout=20)
                    record.rollback += "；已尝试切回原 WiFi {}".format(current)
                except Exception as exc:
                    record.rollback += "；切回失败：{}".format(exc)
            return record
        except Exception as exc:
            record.error = "{}: {}".format(type(exc).__name__, exc)
            if current:
                try:
                    run_command(["netsh", "wlan", "connect", "name={}".format(current)], timeout=20)
                except Exception:
                    pass
            return record


def c_level_suggestions(runner_or_report) -> List[Dict[str, str]]:
    """只生成建议，绝不执行。兼容 DiagnosticRunner 对象或 report 字典。"""
    out = []
    out.append({
        "title": "排查校园网/防火墙是否拦截 PASV 数据端口",
        "command": "让网络管理员检查 FTP 被动模式端口范围（通常 50000-51000）是否有 ACL；\n"
                   "可先在 PowerShell 用 Test-NetConnection <服务器IP> -Port <PASV端口> 复核。",
        "why": "控制端口 21 能登录但 LIST/下载失败，而强制对端 IP 也失败时，通常是数据端口被拦。",
    })
    out.append({
        "title": "不要自动修改防火墙或路由表",
        "command": "如需临时放行，请由管理员手动执行并记录；本工具不执行此类命令。",
        "why": "改防火墙/路由表可能让整台电脑或整个网段失去网络，风险不可控。",
    })
    out.append({
        "title": "禁用 IPv6 仅作为人工排查项",
        "command": "控制面板 -> 网络适配器 -> 属性 -> 取消勾选 Internet 协议版本 6 (TCP/IPv6)；\n"
                   "或（管理员）Disable-NetAdapterBinding -Name \"Wi-Fi\" -ComponentID ms_tcpip6。",
        "why": "若 IPv6 解析存在但路径不通，可能拖慢/干扰解析；本工具只在报告里给出建议。",
    })
    out.append({
        "title": "服务器端 PASV/NAT 配置",
        "command": "请服务器管理员确认 vsftpd/FileZilla Server 的 pasv_address、pasv_min_port、pasv_max_port，\n"
                   "并确保 NAT 端口映射与控制连接对端 IP 一致。",
        "why": "PASV 返回内网 IP 或返回 IP 与客户端看到的控制对端不一致，是服务器 NAT 配置问题。",
    })
    proxy_enabled = False
    if isinstance(runner_or_report, dict):
        env_d = runner_or_report.get("env") or {}
        proxy_enabled = bool((env_d.get("proxies") or {}).get("enabled"))
    elif runner_or_report and getattr(runner_or_report, "env", None):
        proxy_enabled = bool(runner_or_report.env.proxies.enabled)
    if proxy_enabled:
        out.append({
            "title": "临时关闭代理后人工验证浏览器 FTP",
            "command": "Windows 设置 -> 网络和 Internet -> 代理 -> 关闭“使用代理服务器”和“自动检测设置”。",
            "why": "资源管理器/浏览器访问 ftp:// 可能受系统代理影响；本工具是 TCP 直连。",
        })
    return out
