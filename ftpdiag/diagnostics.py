"""分层自检编排与 A 级自动修复。"""

from __future__ import annotations

import dataclasses
import os
import socket
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .config import (
    APP_NAME,
    AUTHOR,
    AUTHOR_GITHUB,
    BUILD_DATE,
    MAX_DOWNLOAD_BYTES,
    SCHEMA_VERSION,
    UPLOAD_BYTES,
    VERSION,
)
from .dnsprobe import DnsProbeResult, probe_dns
from .ftpclient import (
    FTPClient,
    ListResult,
    LoginProbe,
    PassiveProbe,
    TLSProbe,
    TransferResult,
    choose_download_entry,
    probe_tls,
)
from .logbook import ProtocolLog
from .models import CheckStep, RepairRecord, RootCause, Target, confidence_label
from .netprobe import PortEntry, TCPResult, scan_ports, tcp_probe
from .redact import Redactor
from .snapshots import (
    diff_snapshots,
    make_snapshot,
    render_diff,
    save_snapshot,
)
from .util import (
    clean_text,
    format_socket_error,
    is_admin,
    now,
    now_iso,
    run_id,
    sha256_bytes,
    short_text,
    stamp_for_file,
    without_proxy_env,
)
from .winenv import EnvironmentInfo, collect_environment, default_route_summary, run_command


class DiagnosticUI:
    """控制台/测试均可替换的 UI 接口。"""

    def progress(self, message: str) -> None:
        pass

    def detail(self, message: str) -> None:
        pass

    def warn(self, message: str) -> None:
        pass

    def confirm_upload(self, target: Target, filename: str) -> bool:
        return False

    def confirm_b_action(self, title: str, message: str) -> bool:
        return False

    def choose_wifi_profile(self, profiles: List[str], current: str = "") -> str:
        return ""

    def permission_denied(self, message: str) -> None:
        pass


@dataclass
class DiagnosticOptions:
    timeout: float = 15.0
    upload_mode: str = "ask"  # ask / always / never
    auto_repair: bool = True
    do_active: bool = True
    do_tls: bool = True
    collect_snapshots: bool = True
    retry_count: int = 2


@dataclass
class RetestResult:
    label: str = ""
    connected: bool = False
    login_ok: bool = False
    list_ok: bool = False
    forced_peer: bool = False
    encoding: str = ""
    error: str = ""
    client: Optional[FTPClient] = None
    listing: Optional[ListResult] = None
    login: Optional[LoginProbe] = None

    def summary(self) -> str:
        if self.list_ok:
            return "连接、登录、列目录均成功"
        if self.login_ok:
            return "登录成功，但列目录失败"
        if self.connected:
            return "控制连接成功，但登录失败"
        return "控制连接失败"


class DiagnosticRunner:
    def __init__(self, target: Target, password: str,
                 options: Optional[DiagnosticOptions] = None,
                 ui: Optional[DiagnosticUI] = None):
        self.target = target
        self.password = password
        self.options = options or DiagnosticOptions()
        self.ui = ui or DiagnosticUI()
        self.run_id = run_id()
        self.started_at = now_iso()
        self.started_monotonic = time.monotonic()
        self.redactor = Redactor(username=target.username, password=password)
        self.log = ProtocolLog(self.redactor, target.sanitized_url())
        self.env: Optional[EnvironmentInfo] = None
        self.dns: Optional[DnsProbeResult] = None
        self.ports: List[PortEntry] = []
        self.selected: Optional[PortEntry] = None
        self.client: Optional[FTPClient] = None
        self.login: Optional[LoginProbe] = None
        self.pwd: Optional[Any] = None
        self.initial_list: Optional[ListResult] = None
        self.forced_list: Optional[ListResult] = None
        self.epsv_list: Optional[ListResult] = None
        self.force_peer = False
        self.prefer_epsv = False
        self.download: Optional[TransferResult] = None
        self.upload: Optional[TransferResult] = None
        self.active: Dict[str, Any] = {}
        self.tls: Optional[TLSProbe] = None
        self.steps: List[CheckStep] = []
        self.repairs: List[RepairRecord] = []
        self.snapshot_before = None
        self.snapshot_after = None
        self.snapshot_before_path = ""
        self.snapshot_after_path = ""
        self.diff_items: List[Any] = []
        self.diff_text = ""
        self.auth_encoding = ""
        self.critical_flags: List[str] = []
        self.notes: List[str] = []
        self.available_b: List[Dict[str, str]] = []
        self.report: Dict[str, Any] = {}
        self._upload_asked = False
        self._repair_attempts = 0

    # ------------------------------------------------------------------ helpers
    def progress(self, message: str) -> None:
        self.ui.progress(message)

    def _step(self, step_id: str, title: str, status: str, summary: str,
              started: float, details: Optional[Dict[str, Any]] = None,
              error: str = "", raw: str = "") -> CheckStep:
        step = CheckStep(
            id=step_id,
            title=title,
            status=status,
            started_at=now_iso(),
            duration_ms=max(0, int((time.monotonic() - started) * 1000)),
            summary=summary,
            details=details or {},
            error=error,
            raw=clean_text(raw, 8000),
        )
        self.steps.append(step)
        self.ui.detail("[{}] {}：{}".format(
            {"pass": "通过", "warn": "注意", "fail": "失败", "skip": "跳过", "info": "信息"}.get(status, status),
            title, summary))
        return step

    def _login_is_error(self) -> bool:
        return bool(self.login and not self.login.success and
                    self.login.error_kind not in ("network",))

    def _effective_list(self) -> Optional[ListResult]:
        for item in (self.forced_list, self.initial_list, self.epsv_list):
            if item and item.success:
                return item
        return self.initial_list or self.forced_list or self.epsv_list

    def _list_entries(self) -> list:
        for item in (self.initial_list, self.forced_list, self.epsv_list):
            if item and item.success and item.entries:
                return item.entries
        for item in (self.initial_list, self.forced_list, self.epsv_list):
            if item and item.success:
                return item.entries
        return []

    # --------------------------------------------------------------------- run
    def run(self) -> Dict[str, Any]:
        self.ui.progress("开始自检：{}".format(self.target.sanitized_url()))
        self.ui.progress("采集 Windows 网络环境…")
        started = time.monotonic()
        try:
            self.env = collect_environment()
            self.redactor.hostname = self.env.hostname
            self.redactor.windows_user = self.env.windows_user
            summary = self._env_summary()
            status = "pass"
            if not self.env.default_routes and self.target.host not in ("127.0.0.1", "localhost"):
                status = "warn"
            self._step("L1_ENV", "1. 本机网络环境", status, summary, started,
                       details=self.env.to_dict(include_raw=False))
        except Exception as exc:
            self._step("L1_ENV", "1. 本机网络环境", "fail",
                       "环境采集异常：{}".format(exc), started, error=str(exc))
        self.ui.progress("目标：{}；账号：{}；管理员：{}".format(
            self.target.sanitized_url(), self.target.username_display,
            "是" if (self.env and self.env.admin) else "否"))

        if self.options.collect_snapshots:
            try:
                self.snapshot_before = make_snapshot(
                    self.env, "故障/检查前快照",
                    "自检开始时自动采集。故障时先保存快照，重启恢复后再对比。",
                    self.redactor)
                self.snapshot_before_path = str(save_snapshot(self.snapshot_before))
            except Exception as exc:
                self.notes.append("保存检查前快照失败：{}".format(exc))

        # L2 DNS
        self.ui.progress("DNS 解析对比（系统 DNS / 公共 DNS）…")
        started = time.monotonic()
        try:
            self.dns = probe_dns(self.target.host, timeout=min(4.0, self.options.timeout))
            dns_status = "pass"
            if self.dns.resolution_failed:
                dns_status = "fail"
            elif self.dns.divergent:
                dns_status = "warn"
            if self.dns.is_ip:
                dns_status = "info"
            summary = self._dns_summary()
            self._step("L2_DNS", "2. DNS 解析", dns_status, summary, started,
                       details=self.dns.to_dict(), raw=self.dns.nslookup_raw)
        except Exception as exc:
            self._step("L2_DNS", "2. DNS 解析", "fail",
                       "DNS 探测异常：{}".format(exc), started, error=str(exc))

        # Public DNS cross-check over TCP (before/after port scan).
        self._dns_crosscheck()

        # L3/L4 ports and banners
        addresses = []
        if self.dns:
            addresses = self.dns.system_v4 + self.dns.system_v6
        self.ui.progress("端口探测：{}".format(", ".join(str(p) for p in self.target.port_candidates())))
        started = time.monotonic()
        try:
            self.ports = scan_ports(self.target, self.options.timeout, addresses=addresses, log=self.log)
            self.selected = next((p for p in self.ports if p.selected), None)
            connected_any = any(p.connected for p in self.ports)
            banner_ok = self.selected is not None
            tcp_status = "pass" if connected_any else "fail"
            self._step(
                "L3_TCP", "3. TCP 连通目标端口", tcp_status,
                "；".join("{}:{} {}".format(
                    self.target.host, p.port,
                    "已连接" if p.connected else "失败({})".format(short_text(p.error, 90)))
                    for p in self.ports) or "没有尝试任何端口",
                started,
                details={"ports": [p.to_dict() for p in self.ports]},
                error="" if connected_any else "所有候选端口均不可连接",
            )
        except Exception as exc:
            self._step("L3_TCP", "3. TCP 连通目标端口", "fail",
                       "端口探测异常：{}".format(exc), started, error=str(exc))
            connected_any = False
            banner_ok = False

        started = time.monotonic()
        if self.selected:
            self._step(
                "L4_BANNER", "4. 控制连接 banner", "pass",
                "端口 {} 返回 {}：{}".format(
                    self.selected.port, self.selected.banner_code,
                    short_text(self.selected.banner, 200)),
                started,
                details={"selected_port": self.selected.port,
                         "peer_ip": self.selected.peer_ip,
                         "banner": self.selected.banner,
                         "all_ports": [p.to_dict() for p in self.ports]},
            )
        else:
            self._step(
                "L4_BANNER", "4. 控制连接 banner", "fail",
                "没有端口返回 FTP 220 banner。",
                started,
                details={"all_ports": [p.to_dict() for p in self.ports]},
                error="控制连接 banner 失败",
            )

        # TLS probe (independent, informational only)
        if self.options.do_tls and self.selected:
            self.ui.progress("探测 AUTH TLS 能力与证书（不改用加密连接）…")
            started = time.monotonic()
            try:
                self.tls = probe_tls(self.target.host, self.selected.port,
                                     timeout=min(8.0, self.options.timeout),
                                     connect_ip=self.selected.peer_ip, log=self.log)
                if not self.tls.auth_tls_supported:
                    status = "skip"
                    summary = "服务器不支持 AUTH TLS；按明文 FTP 继续（符合默认策略）"
                elif self.tls.time_problem:
                    status = "warn"
                    summary = "证书存在时间问题：" + self.tls.time_problem
                elif self.tls.verify_error:
                    status = "warn"
                    summary = "AUTH TLS 可用，但默认证书校验未通过：{}".format(
                        short_text(self.tls.verify_error, 160))
                else:
                    status = "info"
                    summary = "AUTH TLS 可用，证书校验通过；默认仍使用明文 FTP"
                self._step("X_TLS", "TLS 能力探测（信息）", status, summary, started,
                           details=self.tls.to_dict())
            except Exception as exc:
                self._step("X_TLS", "TLS 能力探测（信息）", "skip",
                           "TLS 探测异常：{}".format(exc), started, error=str(exc))

        if not self.selected and self.options.auto_repair:
            self._apply_connection_auto_repairs()

        if not self.selected:
            self._finish_without_connection()
            return self.finalize()

        # L5 login
        self.ui.progress("建立控制连接并探测用户名编码…")
        started = time.monotonic()
        try:
            self.client = FTPClient(
                self.target.host, self.selected.port, timeout=self.options.timeout,
                log=self.log, redactor=self.redactor,
                connect_ip=self.selected.peer_ip)
            banner = self.client.connect()
            self.login = self.client.authenticate(
                "anonymous" if self.target.anonymous else self.target.username,
                "" if self.target.anonymous else self.password,
            )
            if self.login.success:
                self.auth_encoding = self.login.encoding
                status = "pass"
                summary = "登录成功；用户名编码={}".format(
                    self.login.encoding.upper() if self.login.encoding != "anonymous" else "匿名")
                self._step("L5_LOGIN", "5. 登录（USER/PASS）", status, summary, started,
                           details=self.login.to_dict())
            else:
                self._step("L5_LOGIN", "5. 登录（USER/PASS）", "fail",
                           self.login.message, started,
                           details=self.login.to_dict(), error=self.login.error_kind)
        except Exception as exc:
            self.login = LoginProbe(error_kind="network", message="控制连接/登录异常：{}".format(exc))
            self._step("L5_LOGIN", "5. 登录（USER/PASS）", "fail",
                       self.login.message, started, details=self.login.to_dict(),
                       error=format_socket_error(exc))
            self._close_client()

        if not (self.login and self.login.success):
            self._finish_after_login_failure()
            return self.finalize()

        # L6 PWD + directory listing
        self.ui.progress("PWD / 目录列表…")
        started = time.monotonic()
        try:
            self.client.type_i()
            pwd = self.client.pwd()
            self.pwd = pwd
            self.prefer_epsv = ":" in (self.selected.peer_ip or "")
            self.initial_list = self.client.list_directory(prefer_epsv=self.prefer_epsv)
        except Exception as exc:
            self.initial_list = ListResult(success=False, error=str(exc))
        pwd_text = ""
        try:
            pwd_text = self.pwd.text if self.pwd else ""
        except Exception:
            pass
        list_status = "pass" if self.initial_list and self.initial_list.success else "fail"
        summary = "PWD={}；{}：{}，{} 个条目".format(
            short_text(pwd_text, 80) or "失败",
            self.initial_list.command if self.initial_list else "LIST",
            "成功" if list_status == "pass" else "失败",
            len(self.initial_list.entries) if self.initial_list else 0)
        self._step("L6_LIST", "6. PWD、LIST/MLSD", list_status, summary, started,
                   details={"pwd": pwd_text,
                            "listing": self.initial_list.to_dict() if self.initial_list else {},
                            "file_encoding": self.client.file_encoding,
                            "features": self.client.features},
                   error=(self.initial_list.error if self.initial_list else ""))

        # L7 PASV matrix
        self._run_pasv_matrix()

        # L8 download
        self._run_download()

        # L9 upload, with explicit confirmation
        self._run_upload()

        # Extra active mode test
        if self.options.do_active:
            self._run_active_mode()

        # A-level repairs
        if self.options.auto_repair:
            self._apply_auto_repairs()

        self._finish_snapshots()
        return self.finalize()

    # ------------------------------------------------------------------ layers
    def _env_summary(self) -> str:
        env = self.env
        if not env:
            return "未采集"
        wifi = env.wifi
        wifi_text = "{} {}".format(wifi.state or "未知", wifi.ssid or "")
        if not wifi.service_available:
            wifi_text = wifi.raw_error or "无 WLAN 服务"
        proxy = "启用" if env.proxies.enabled else "未启用"
        return "{}；默认路由 {} 条；WiFi {}；代理 {}；DNS {}".format(
            env.windows.get("product", "Windows"), len(env.default_routes),
            wifi_text.strip(), proxy, ", ".join(env.dns_servers[:4]) or "未配置")

    def _dns_summary(self) -> str:
        d = self.dns
        if not d:
            return "未探测"
        if d.is_ip:
            return "目标是 IP，跳过 DNS"
        if d.resolution_failed:
            return "系统解析失败：{}；公共 DNS 结果 IPv4={} IPv6={}".format(
                short_text(d.system_error or "无地址", 120),
                ",".join(d.public_v4) or "无", ",".join(d.public_v6) or "无")
        base = "系统 IPv4={} / IPv6={}".format(
            ",".join(d.system_v4) or "无", ",".join(d.system_v6) or "无")
        if d.divergent:
            base += "；公共 DNS 不同（IPv4: {} / IPv6: {}）".format(
                ",".join(d.public_v4) or "无", ",".join(d.public_v6) or "无")
        return base

    def _public_addresses(self) -> List[str]:
        if not self.dns:
            return []
        out = []
        for ip in self.dns.public_v4 + self.dns.public_v6:
            if ip not in out:
                out.append(ip)
        return out

    def _dns_crosscheck(self) -> None:
        if not self.dns or self.dns.is_ip or not self.dns.public_v4:
            return
        # 只做一次快速 TCP 交叉验证，帮助区分“DNS 指错”和“整条网络不通”。
        port = self.target.primary_port()
        started = time.monotonic()
        checks = []
        for ip in self.dns.public_v4[:2]:
            r = tcp_probe(ip, port, min(4.0, self.options.timeout), addresses=[ip])
            checks.append({
                "ip": ip,
                "port": port,
                "connected": r.connected,
                "error": r.error,
                "elapsed_ms": r.elapsed_ms,
            })
        any_ok = any(c["connected"] for c in checks)
        system_ok = bool(self.dns.system_v4)
        status = "info"
        if checks and any_ok and not system_ok:
            status = "warn"
        self._step("X_DNS_TCP", "DNS 交叉验证（公共解析地址 TCP）", status,
                   "公共 DNS 地址 {}:{} {}".format(
                       ",".join(c["ip"] for c in checks), port,
                       "可连接" if any_ok else "均不可连接"),
                   started, details={"checks": checks})

    def _run_pasv_matrix(self) -> None:
        self.ui.progress("PASV 数据连接：服务器返回 IP / 强制控制对端 IP…")
        started = time.monotonic()
        if not self.client:
            return
        if self.initial_list and not self.initial_list.success:
            # 控制连接可能因数据连接挂起/超时而失步，先确保控制信道干净再测强制对端 IP。
            self.client._ensure_clean_control()
        try:
            self.forced_list = self.client.list_directory(
                force_peer=True, prefer_epsv=self.prefer_epsv)
        except Exception as exc:
            self.forced_list = ListResult(success=False, error=str(exc))

        # 如果仍然失败且当前不是 EPSV，尝试 EPSV（IPv6/NAT 兼容）。
        if self.forced_list and not self.forced_list.success and not self.prefer_epsv:
            self.client._ensure_clean_control()
            try:
                self.epsv_list = self.client.list_directory(
                    force_peer=True, prefer_epsv=True)
            except Exception as exc:
                self.epsv_list = ListResult(success=False, error=str(exc))

        initial_ok = bool(self.initial_list and self.initial_list.success)
        forced_ok = bool(self.forced_list and self.forced_list.success)
        epsv_ok = bool(self.epsv_list and self.epsv_list.success)

        # 所有被动模式都失败时，新发一次 PASV 并对活动数据端口做独立 TCP 探测，
        # 避免去探测前面已关闭的旧端口导致误报。
        data_reach: Dict[str, Any] = {}
        if not (initial_ok or forced_ok or epsv_ok):
            data_reach = self.client.probe_live_pasv_port(timeout=min(4.0, self.options.timeout))
        else:
            pasv = None
            for listing in (self.forced_list, self.initial_list, self.epsv_list):
                if listing and listing.passive:
                    pasv = listing.passive
                    break
            if pasv and pasv.target_ip and pasv.returned_port:
                data_reach = {
                    "ip": pasv.target_ip,
                    "returned_ip": pasv.returned_ip,
                    "peer_ip": pasv.peer_ip,
                    "port": pasv.returned_port,
                    "connected": pasv.connected,
                    "error": pasv.error,
                    "elapsed_ms": pasv.elapsed_ms,
                }
        if initial_ok:
            status = "pass"
            summary = "服务器返回 IP 可用，{} 个条目".format(len(self.initial_list.entries))
        elif forced_ok:
            status = "warn"
            summary = "服务器返回 IP 失败，强制控制对端 IP 后成功（典型 NAT/多网卡场景）"
            self.force_peer = True
        elif epsv_ok:
            status = "warn"
            summary = "PASV 失败，EPSV 成功"
            self.force_peer = True
            self.prefer_epsv = True
        else:
            status = "fail"
            summary = "所有被动模式均失败；数据端口可能被 WiFi/ACL/防火墙拦截"
        details = {
            "initial_returned": self.initial_list.to_dict() if self.initial_list else None,
            "forced_peer": self.forced_list.to_dict() if self.forced_list else None,
            "epsv": self.epsv_list.to_dict() if self.epsv_list else None,
            "data_port_tcp": data_reach,
        }
        self._step("L7_PASV", "7. PASV 数据连接", status, summary, started,
                   details=details,
                   error="" if (initial_ok or forced_ok or epsv_ok) else "PASV/EPSV 数据连接失败")

    def _run_download(self) -> None:
        started = time.monotonic()
        entries = self._list_entries()
        entry = choose_download_entry(entries)
        if not entry:
            self._step("L8_DOWNLOAD", "8. 小文件下载", "skip",
                       "目录中没有可判断为文件的条目，跳过下载测试。",
                       started, details={"entries": len(entries)})
            return
        if entry.size is not None and entry.size > MAX_DOWNLOAD_BYTES:
            self._step("L8_DOWNLOAD", "8. 小文件下载", "skip",
                       "最小文件 {} 为 {}，超过下载上限，跳过。".format(
                           entry.name, entry.size), started)
            return
        if not self.client:
            self._step("L8_DOWNLOAD", "8. 小文件下载", "skip", "没有可用控制连接", started)
            return
        self.ui.progress("下载测试：{}".format(entry.name))
        use_force = bool(self.force_peer or (self.initial_list and not self.initial_list.success))
        try:
            self.download = self.client.download(
                entry.name, expected_size=entry.size,
                force_peer=use_force, prefer_epsv=self.prefer_epsv)
        except Exception as exc:
            self.download = TransferResult(kind="download", filename=entry.name, error=str(exc))
        d = self.download
        status = "pass" if d.success else ("warn" if d.permission_denied else "fail")
        summary = "{}：{}，{}，{}".format(
            entry.name, d.status_text(),
            "{} 字节".format(d.bytes_count) if d.success else short_text(d.error, 160),
            d.integrity or "")
        self._step("L8_DOWNLOAD", "8. 小文件下载", status, summary, started,
                   details=d.to_dict(), error=d.error)

    def _run_upload(self) -> None:
        started = time.monotonic()
        if self.options.upload_mode == "never":
            self._step("L9_UPLOAD", "9. 上传测试", "skip",
                       "已按参数跳过上传测试（不会在服务器留下文件）。", started)
            return
        if not self.client:
            self._step("L9_UPLOAD", "9. 上传测试", "skip", "没有可用控制连接", started)
            return
        filename = "ftpdiag_test_{}.tmp".format(
            now().strftime("%Y%m%d_%H%M%S_%f"))
        consent = False
        if self.options.upload_mode == "always":
            consent = True
        elif not self._upload_asked:
            self._upload_asked = True
            consent = self.ui.confirm_upload(self.target, filename)
        if not consent:
            self._step("L9_UPLOAD", "9. 上传测试", "skip",
                       "用户未确认上传；未向服务器写入任何测试文件。", started,
                       details={"filename": filename, "consent": False})
            return
        header = (b"FTPDiag upload test\r\n"
                  b"purpose=safe-delete-test\r\n"
                  b"timestamp=" + now_iso().encode("ascii") + b"\r\n")
        pad_len = max(128, UPLOAD_BYTES - len(header))
        payload = header + os.urandom(pad_len)
        self.ui.progress("上传测试（确认后）：{}，完成后立即删除".format(filename))
        use_force = bool(self.force_peer or (self.initial_list and not self.initial_list.success))
        try:
            self.upload = self.client.upload_test(
                filename, payload, consent=True,
                force_peer=use_force, prefer_epsv=self.prefer_epsv)
        except Exception as exc:
            self.upload = TransferResult(kind="upload", filename=filename, error=str(exc))
        u = self.upload
        if u.success and u.delete_ok:
            status = "pass"
        elif u.permission_denied:
            status = "warn"
        elif u.critical:
            status = "fail"
        else:
            status = "fail"
        summary = "{}；上传{}；删除{}".format(
            filename, "成功" if u.success else "失败：{}".format(short_text(u.error, 120)),
            "成功" if u.delete_ok else "失败：{}".format(short_text(u.delete_error, 120)))
        if u.critical:
            summary = "【严重】" + summary
            self.critical_flags.append("上传测试文件删除失败：{}".format(u.delete_error))
        self._step("L9_UPLOAD", "9. 上传测试", status, summary, started,
                   details=u.to_dict(), error=u.error or u.delete_error)

    def _run_active_mode(self) -> None:
        if not self.client:
            return
        self.ui.progress("主动模式 PORT 探测（校园网/NAT 下预期失败）…")
        started = time.monotonic()
        try:
            self.active = self.client.active_list_test(timeout=min(5.0, self.options.timeout))
        except Exception as exc:
            self.active = {"tested": True, "success": False, "expected_failure": True,
                           "error": str(exc), "elapsed_ms": 0}
        if not self.active.get("tested"):
            status = "skip"
            summary = self.active.get("error", "未测试")
        elif self.active.get("success"):
            status = "info"
            summary = "PORT 主动模式意外可用（{} 字节）".format(self.active.get("data_bytes", 0))
        else:
            status = "info"
            summary = "PORT 主动模式失败，符合校园网/NAT 预期：{}".format(
                short_text(self.active.get("error", ""), 150))
        self._step("X_ACTIVE", "主动模式 PORT 探测（预期失败）", status, summary, started,
                   details=self.active)

    # ------------------------------------------------------------------ repair
    def _apply_connection_auto_repairs(self) -> None:
        """DNS 解析或控制端口连接失败时的 A 级安全修复（不改防火墙/路由/系统代理）。"""
        self.ui.progress("控制连接未建立，尝试 A 级安全修复（刷新 DNS / 地址回退 / 重试）…")
        # 1) DNS 失败或分流：ipconfig /flushdns 后重新解析并探测端口。
        if self.dns and (self.dns.resolution_failed or self.dns.divergent):
            self.ui.progress("A 级修复：执行 ipconfig /flushdns 并重新解析…")
            r = run_command(["ipconfig", "/flushdns"], timeout=8.0)
            new_dns = probe_dns(self.target.host, timeout=min(4.0, self.options.timeout),
                                include_nslookup=False)
            addrs = new_dns.system_v4 + new_dns.system_v6
            ports = scan_ports(self.target, self.options.timeout, addresses=addrs, log=self.log)
            sel = next((p for p in ports if p.selected), None)
            rec = RepairRecord(
                level="A", id="A-FLUSHDNS", title="刷新 DNS 解析缓存",
                command="ipconfig /flushdns",
                executed=True, success=bool(sel),
                before="系统解析失败" if self.dns.resolution_failed else "系统/公共 DNS 不一致",
                after=("重新解析并连接 {}:{} 成功".format(sel.peer_ip, sel.port)
                       if sel else "刷新后仍无法连接目标端口"),
                rollback="DNS 缓存会自动重新建立，无需回滚。",
                detail=(r.stdout + r.stderr + r.error).strip()[:1000],
                system_changed=True,
            )
            self.repairs.append(rec)
            if sel:
                self.dns = new_dns
                self.ports = ports
                self.selected = sel
                self.notes.append("A 级修复：刷新 DNS 缓存后成功建立控制连接。")
                return

        # 2) IPv4/IPv6 或公共 DNS 地址回退（只用于本次进程内直连，不改系统 DNS）。
        alt_addrs = []
        if self.dns:
            tried = set()
            for p in self.ports:
                for a in p.attempts:
                    tried.add(a.address)
            for ip in (self.dns.public_v4 + self.dns.system_v4 +
                       self.dns.public_v6 + self.dns.system_v6):
                if ip and ip not in tried and ip not in alt_addrs:
                    alt_addrs.append(ip)
        if alt_addrs:
            self.ui.progress("A 级修复：尝试备用 IPv4/IPv6 或公共 DNS 解析地址…")
            ports = scan_ports(self.target, self.options.timeout, addresses=alt_addrs, log=self.log)
            sel = next((p for p in ports if p.selected), None)
            rec = RepairRecord(
                level="A", id="A-ADDR-FALLBACK", title="回退至可用 IPv4/IPv6 或公共 DNS 解析地址",
                command="进程内直连备用地址：{}".format(", ".join(alt_addrs[:4])),
                executed=True, success=bool(sel),
                before="默认解析地址均无法建立控制连接",
                after=("通过备用地址 {}:{} 连接成功".format(sel.peer_ip, sel.port)
                       if sel else "备用地址同样无法连接"),
                rollback="仅在本次进程内生效，不修改系统 DNS 或 hosts。",
                system_changed=False,
            )
            self.repairs.append(rec)
            if sel:
                self.ports = ports
                self.selected = sel
                self.notes.append("A 级修复：使用备用解析地址 {} 成功建立控制连接。".format(sel.peer_ip))
                return

        # 3) 进程内忽略代理环境变量后复测。
        if self.env and self.env.proxies.env:
            self.ui.progress("A 级修复：进程内临时忽略代理环境变量并复测端口…")
            addrs = (self.dns.system_v4 + self.dns.system_v6) if self.dns else []
            with without_proxy_env():
                ports = scan_ports(self.target, self.options.timeout, addresses=addrs, log=self.log)
            sel = next((p for p in ports if p.selected), None)
            rec = RepairRecord(
                level="A", id="A-NOPROXYENV", title="进程内临时忽略代理环境变量",
                command="临时移除 HTTP_PROXY/HTTPS_PROXY/FTP_PROXY/ALL_PROXY 后重试 TCP",
                executed=True, success=bool(sel),
                before="检测到代理环境变量：{}".format(", ".join(sorted(self.env.proxies.env))),
                after=("连接 {}:{} 成功".format(sel.peer_ip, sel.port) if sel else "忽略后仍无法连接"),
                rollback="测试结束后已自动恢复环境变量。",
                system_changed=False,
            )
            self.repairs.append(rec)
            if sel:
                self.ports = ports
                self.selected = sel
                self.notes.append("A 级修复：忽略代理环境变量后连接成功。")
                return

        # 4) 短暂重试（应对 WiFi 瞬时丢包）。
        addrs = (self.dns.system_v4 + self.dns.system_v6) if self.dns else []
        for i in range(1, max(1, self.options.retry_count) + 1):
            self.ui.progress("A 级修复：重新探测目标端口（{}/{}）…".format(
                i, self.options.retry_count))
            ports = scan_ports(self.target, self.options.timeout, addresses=addrs, log=self.log)
            sel = next((p for p in ports if p.selected), None)
            rec = RepairRecord(
                level="A", id="A-RETRY-TCP-{}".format(i), title="重建连接并重试",
                command="重新 TCP 探测候选端口并读取 220 banner（第 {} 次）".format(i),
                executed=True, success=bool(sel),
                before="控制端口不可连接",
                after=("端口 {}:{} 返回 220".format(sel.peer_ip, sel.port) if sel else "仍无法连接"),
                rollback="不修改系统状态。",
                system_changed=False,
            )
            self.repairs.append(rec)
            if sel:
                self.ports = ports
                self.selected = sel
                self.notes.append("A 级修复：第 {} 次重连后恢复；可能是瞬时故障。".format(i))
                return

    def _retest(self, label: str, force_peer: bool = False,
                clear_proxy: bool = False, use_epsv: bool = False) -> RetestResult:
        result = RetestResult(label=label, forced_peer=force_peer)
        self._close_client()
        ctx = without_proxy_env() if clear_proxy else _nullcontext()
        with ctx:
            try:
                client = FTPClient(
                    self.target.host, self.selected.port if self.selected else self.target.primary_port(),
                    timeout=self.options.timeout, log=self.log, redactor=self.redactor,
                    connect_ip=self.selected.peer_ip if self.selected else "")
                client.connect()
                result.connected = True
                login = client.authenticate(
                    "anonymous" if self.target.anonymous else self.target.username,
                    "" if self.target.anonymous else self.password)
                result.login = login
                result.encoding = login.encoding
                result.login_ok = login.success
                if login.success:
                    client.type_i()
                    listing = client.list_directory(force_peer=force_peer,
                                                    prefer_epsv=use_epsv or self.prefer_epsv)
                    result.listing = listing
                    result.list_ok = listing.success
                    if listing.success:
                        result.client = client
                        self.client = client
                        self.login = login
                        if not force_peer:
                            self.initial_list = listing
                        else:
                            self.forced_list = listing
                    else:
                        client.close()
                else:
                    client.close()
            except Exception as exc:
                result.error = format_socket_error(exc)
                self.log.error("{}复测失败：{}".format(label, result.error))
        return result

    def _apply_auto_repairs(self) -> None:
        if not self.selected or not self.client:
            return
        self.ui.progress("A 级安全修复检查（只改程序内行为/清 DNS 缓存）…")
        initial_ok = bool(self.initial_list and self.initial_list.success)
        forced_ok = bool(self.forced_list and self.forced_list.success)
        epsv_ok = bool(self.epsv_list and self.epsv_list.success)
        download_failed = bool(self.download and not self.download.success)
        proxy_env = bool(self.env and self.env.proxies.env)
        had_failure = (not initial_ok) or download_failed
        if not had_failure:
            return

        # 0) 列表成功但下载失败：先在同一连接上重试一次下载（数据连接可能瞬时抖动）。
        if initial_ok and download_failed and not (self.download and self.download.permission_denied):
            entry = choose_download_entry(self._list_entries())
            if entry and self.client:
                self.ui.progress("A 级修复：重试下载测试…")
                try:
                    d = self.client.download(
                        entry.name, expected_size=entry.size,
                        force_peer=self.force_peer, prefer_epsv=self.prefer_epsv)
                    rec = RepairRecord(
                        level="A", id="A-RETRY-DOWNLOAD", title="重试小文件下载",
                        command="重新建立 PASV 并 RETR {}".format(entry.name),
                        executed=True, success=d.success,
                        before="下载失败", after="下载成功" if d.success else d.error,
                        rollback="无系统修改。", detail=d.error,
                    )
                    self.repairs.append(rec)
                    if d.success:
                        self.download = d
                        self.notes.append("A 级修复：重试下载后恢复。")
                        return
                except Exception as exc:
                    self.repairs.append(RepairRecord(
                        level="A", id="A-RETRY-DOWNLOAD", title="重试小文件下载",
                        command="重新 RETR", executed=True, success=False,
                        before="下载失败", after=str(exc), rollback="无系统修改。"))

        # 1) PASV 返回 IP 被 NAT 破坏：强制使用控制连接对端 IP。
        if not initial_ok and (forced_ok or epsv_ok):
            target_epsv = bool(epsv_ok) and not forced_ok
            before = "PASV 服务器返回 IP 失败；强制对端 IP {}".format(
                "成功" if forced_ok else "未成功")
            self.ui.progress("A 级修复：强制使用控制连接对端 IP 并复测…")
            test = self._retest("强制对端 IP", force_peer=True, use_epsv=target_epsv)
            rec = RepairRecord(
                level="A", id="A-FORCE-PASV",
                title="PASV 改为强制使用控制连接对端 IP" + ("，并使用 EPSV" if target_epsv else ""),
                command="程序内设置 PASV 连接目标 = 控制连接对端 IP" + ("；EPSV" if target_epsv else ""),
                executed=True, success=test.list_ok,
                before=before, after=test.summary(),
                rollback="不修改系统；关闭程序即恢复默认。",
                detail="，".join(filter(None, [test.error, test.listing.error if test.listing else ""])),
                system_changed=False,
            )
            self.repairs.append(rec)
            if test.list_ok:
                self.force_peer = True
                self.prefer_epsv = target_epsv
                self.notes.append("A 级修复已把 PASV 策略改为强制控制对端 IP。")
                return

        # 2) DNS 解析失败或系统/公共解析分歧：flushdns 后重试。
        if self.dns and (self.dns.resolution_failed or self.dns.divergent):
            self.ui.progress("A 级修复：ipconfig /flushdns 后复测…")
            r = run_command(["ipconfig", "/flushdns"], timeout=8.0)
            test = self._retest("DNS 刷新后")
            rec = RepairRecord(
                level="A", id="A-FLUSHDNS", title="刷新 DNS 解析缓存",
                command="ipconfig /flushdns",
                executed=True, success=(r.ok and test.list_ok),
                before="系统解析失败" if self.dns.resolution_failed else "系统/公共 DNS 不一致",
                after=test.summary(),
                rollback="DNS 缓存会自动重新建立，无需回滚。",
                detail=(r.stdout + r.stderr + r.error).strip()[:1000],
                system_changed=True,
            )
            self.repairs.append(rec)
            if test.list_ok:
                self.notes.append("A 级修复：刷新 DNS 后恢复。")
                return

        # 3) 进程内忽略代理环境变量，排除环境变量干扰。
        if proxy_env:
            self.ui.progress("A 级修复：进程内临时忽略代理环境变量并复测…")
            test = self._retest("临时忽略代理环境变量", clear_proxy=True)
            rec = RepairRecord(
                level="A", id="A-NOPROXYENV",
                title="进程内临时忽略代理环境变量",
                command="临时移除 HTTP_PROXY/HTTPS_PROXY/FTP_PROXY/ALL_PROXY 后重试",
                executed=True, success=test.list_ok,
                before="检测到代理环境变量：{}".format(", ".join(sorted(self.env.proxies.env))),
                after=test.summary(),
                rollback="测试结束后已自动恢复环境变量。",
                detail="原始 FTP 为 TCP 直连；此步骤只排除变量干扰，不修改系统代理。",
                system_changed=False,
            )
            self.repairs.append(rec)
            if test.list_ok:
                self.notes.append("A 级修复：忽略代理环境变量后恢复（异常环境变量已恢复原值）。")
                return

        # 4) 纯网络/数据连接失败：重试 N 次。
        if self._login_is_error():
            return
        for i in range(1, max(1, self.options.retry_count) + 1):
            self.ui.progress("A 级修复：重建连接并重试（{}/{}）…".format(
                i, self.options.retry_count))
            test = self._retest("重试 {}".format(i), force_peer=self.force_peer,
                                use_epsv=self.prefer_epsv)
            rec = RepairRecord(
                level="A", id="A-RETRY-{}".format(i), title="重建连接并重试",
                command="关闭并重建控制连接，重新登录并列目录（第 {} 次）".format(i),
                executed=True, success=test.list_ok,
                before="上一步失败", after=test.summary(),
                rollback="不修改系统状态。",
                detail=test.error,
                system_changed=False,
            )
            self.repairs.append(rec)
            if test.list_ok:
                self.notes.append("A 级修复：第 {} 次重试后恢复；可能是瞬时故障。".format(i))
                return
    # ------------------------------------------------------------------ finish
    def _close_client(self) -> None:
        if self.client:
            try:
                self.client.close()
            except Exception:
                pass
            self.client = None

    def _finish_without_connection(self) -> None:
        self._finish_snapshots()

    def _finish_after_login_failure(self) -> None:
        self._finish_snapshots()

    def _finish_snapshots(self) -> None:
        self._close_client()
        if not self.options.collect_snapshots or not self.env:
            return
        try:
            self.ui.progress("采集修复后环境快照并对比…")
            final_env = collect_environment()
            self.env_after = final_env
            recovered = bool(self._effective_list() and self._effective_list().success)
            label = "恢复后快照" if recovered else "检查后快照"
            note = ("修复后自动采集；与检查前快照对比。" if recovered
                    else "自检结束时自动采集；与检查前快照对比。")
            self.snapshot_after = make_snapshot(final_env, label, note, self.redactor)
            self.snapshot_after_path = str(save_snapshot(self.snapshot_after))
            if self.snapshot_before:
                self.diff_items = diff_snapshots(
                    self.snapshot_before.to_dict(), self.snapshot_after.to_dict())
                self.diff_text = render_diff(
                    self.diff_items,
                    self.snapshot_before.label, self.snapshot_after.label)
        except Exception as exc:
            self.notes.append("修复后快照/对比失败：{}".format(exc))

    def finalize(self) -> Dict[str, Any]:
        from .diagnose import analyze
        root_causes, summary = analyze(self)
        self._compute_available_b(root_causes)
        report = {
            "schema": SCHEMA_VERSION,
            "app": {
                "name": APP_NAME,
                "version": VERSION,
                "build_date": BUILD_DATE,
                "author": AUTHOR,
                "author_github": AUTHOR_GITHUB,
                "frozen": bool(getattr(__import__("sys"), "frozen", False)),
            },
            "run": {
                "id": self.run_id,
                "started_at": self.started_at,
                "finished_at": now_iso(),
                "duration_ms": int((time.monotonic() - self.started_monotonic) * 1000),
                "admin": bool(self.env.admin if self.env else is_admin()),
                "windows": self.env.windows if self.env else {},
                "hostname": self.env.hostname if self.env else "",
                "windows_user": self.env.windows_user if self.env else "",
                "timeout_seconds": self.options.timeout,
                "upload_mode": self.options.upload_mode,
                "auto_repair": self.options.auto_repair,
            },
            "target": self.target.to_dict(),
            "auth": {
                "encoding": self.auth_encoding or (self.login.encoding if self.login else ""),
                "success": bool(self.login and self.login.success),
                "attempts": [a.to_dict() for a in self.login.attempts] if self.login else [],
                "error_kind": self.login.error_kind if self.login else "",
                "message": self.login.message if self.login else "",
                "user_accepted": bool(self.login and self.login.user_accepted),
                "dummy_user_code": self.login.dummy_user_code if self.login else 0,
                "dummy_user_text": self.login.dummy_user_text if self.login else "",
                "password_attempted": bool(self.login.password_attempted) if self.login else False,
                "lockout_suspected": bool(self.login.lockout_suspected) if self.login else False,
                "notes": self.login.notes if self.login else [],
            },
            "env": self.env.to_dict(include_raw=False) if self.env else {},
            "dns": self.dns.to_dict() if self.dns else {},
            "ports": [p.to_dict() for p in self.ports],
            "selected_port": self.selected.port if self.selected else None,
            "selected_peer_ip": self.selected.peer_ip if self.selected else "",
            "steps": [s.to_dict() for s in self.steps],
            "pasv": {
                "effective_force_peer": self.force_peer,
                "effective_epsv": self.prefer_epsv,
                "initial": self.initial_list.to_dict() if self.initial_list else None,
                "forced": self.forced_list.to_dict() if self.forced_list else None,
                "epsv": self.epsv_list.to_dict() if self.epsv_list else None,
            },
            "transfers": {
                "download": self.download.to_dict() if self.download else None,
                "upload": self.upload.to_dict() if self.upload else None,
            },
            "active": self.active,
            "tls": self.tls.to_dict() if self.tls else None,
            "repairs": [r.to_dict() for r in self.repairs],
            "snapshots": {
                "before": {
                    "id": self.snapshot_before.id if self.snapshot_before else "",
                    "label": self.snapshot_before.label if self.snapshot_before else "",
                    "path": self.snapshot_before_path,
                },
                "after": {
                    "id": self.snapshot_after.id if self.snapshot_after else "",
                    "label": self.snapshot_after.label if self.snapshot_after else "",
                    "path": self.snapshot_after_path,
                },
                "diff": [d.to_dict() if hasattr(d, "to_dict") else d for d in self.diff_items],
                "diff_text": self.diff_text,
            },
            "root_causes": [c.to_dict() for c in root_causes],
            "summary": summary,
            "critical_flags": self.critical_flags,
            "notes": self.notes,
            "privacy": self.redactor.describe(),
        }
        # 最后再对整份 JSON 跑一遍脱敏，避免某个新字段漏掉。
        self.report = self.redactor.deep(report)
        return self.report

    def _compute_available_b(self, root_causes: List[RootCause]) -> None:
        if not self.env:
            return
        candidates = []
        ids = {c.id for c in root_causes}
        if not self.env.wifi.connected and self.env.wifi_profiles:
            candidates.append({"id": "wifi_connect", "title": "连接已保存的 WiFi",
                               "reason": "WiFi 未连接。"})
        if self.env.proxies.enabled or self.env.proxies.env:
            candidates.append({"id": "proxy_disable", "title": "临时禁用系统代理",
                               "reason": "检测到系统代理/PAC 或代理环境变量。"})
        if self.env.adapters:
            candidates.append({"id": "nic_restart", "title": "重启当前 WiFi/网卡",
                               "reason": "路由/WiFi ACL 类故障的常见恢复手段。"})
        if ids & {"no_default_route", "wifi_disconnected", "route_or_wifi_acl",
                  "dns_failure", "dns_divergent"}:
            candidates.append({"id": "dhcp_renew", "title": "重新获取 DHCP 租约",
                               "reason": "租约/路由/DNS 状态异常。"})
        if len(self.env.wifi_profiles) > 1:
            candidates.append({"id": "wifi_switch", "title": "切换到另一个已保存 WiFi",
                               "reason": "当前 WiFi 出口可能被 ACL 拦截。"})
        for c in candidates:
            c["requires_admin"] = True
        self.available_b = candidates

    # --------------------------------------------------------------- B 级修复入口
    def execute_b_repair(self, action_id: str) -> Optional[RepairRecord]:
        """由 UI 在弹窗确认后调用。执行失败/复测失败会尽量回滚。"""
        if not is_admin():
            raise PermissionError("B 级修复需要管理员权限；请右键以管理员身份运行。")
        from .repairs import BRepairManager
        manager = BRepairManager(self)
        record = manager.execute(action_id)
        if record:
            self.repairs.append(record)
            self._finish_snapshots()
            self.report = self.finalize()
        return record


class _nullcontext:
    def __enter__(self):
        return None

    def __exit__(self, *args):
        return False
