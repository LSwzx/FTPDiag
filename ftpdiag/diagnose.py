"""根因诊断引擎。

输入不是 Windows 报错文本，而是各层探测的交叉证据；输出按置信度排序的
“根因候选 + 证据 + 建议”。没有证据时宁可选“无法确定”，也不把 TimeoutError
原样当成结论。
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .models import RootCause, confidence_label
from .util import is_private_ip, short_text


def _ev(label: str, value: Any) -> str:
    return "{}：{}".format(label, value)


def _route_text(env) -> str:
    if not env.default_routes:
        return "无默认路由"
    return "；".join(
        "{} -> {}（接口 {}，metric {}，{}）".format(
            r.destination, r.gateway, r.interface, r.metric, r.adapter or "未知")
        for r in env.default_routes
    )


def _wifi_text(env) -> str:
    w = env.wifi
    if not w.service_available:
        return w.raw_error or "WLAN 服务不可用"
    return "状态={}，SSID={}，认证={}，信号={}".format(
        w.state or "未知", w.ssid or "无", w.authentication or "未知", w.signal or "未知")


def _proxy_text(env) -> str:
    p = env.proxies
    if not p.enabled and not p.env:
        return "未检测到启用的系统代理或代理环境变量"
    parts = []
    if p.enabled:
        parts.append("系统代理已启用（server={}，PAC={}）".format(
            p.proxy_server or "未填", p.pac_url or "无"))
    if p.env:
        parts.append("代理环境变量：{}".format(", ".join(sorted(p.env))))
    if p.winhttp_direct:
        parts.append("WinHTTP 为直连")
    return "；".join(parts)


def _dns_evidence(dns) -> str:
    if not dns:
        return "未执行 DNS 探测"
    if dns.is_ip:
        return "目标是 IP 字面量"
    parts = [
        "系统 IPv4={}".format(", ".join(dns.system_v4) or "无"),
        "系统 IPv6={}".format(", ".join(dns.system_v6) or "无"),
        "公共 IPv4={}".format(", ".join(dns.public_v4) or "无"),
        "公共 IPv6={}".format(", ".join(dns.public_v6) or "无"),
    ]
    if dns.system_error:
        parts.append("系统解析错误={}".format(short_text(dns.system_error, 220)))
    if dns.system_v4_error and not dns.system_v4:
        parts.append("IPv4 解析错误={}".format(short_text(dns.system_v4_error, 160)))
    if dns.system_v6_error and not dns.system_v6:
        parts.append("IPv6 解析不可用（不一定是故障）")
    if dns.public_errors():
        parts.append("公共 DNS 失败项={}".format("；".join(dns.public_errors()[:3])))
    return "；".join(parts)


def _login_evidence(login) -> List[str]:
    if not login:
        return ["未执行登录探测"]
    out = []
    for a in login.attempts:
        seg = "{}：USER {} {}".format(
            a.encoding, a.user_code, short_text(a.user_text, 120))
        if a.pass_code:
            seg += "；PASS {} {}".format(a.pass_code, short_text(a.pass_text, 120))
        if a.note:
            seg += "（{}）".format(a.note)
        out.append(seg)
    if login.dummy_user_code:
        out.append("无效用户名探测：USER {} {}".format(
            login.dummy_user_code, short_text(login.dummy_user_text, 120)))
    if login.password_attempted:
        out.append("密码仅提交一次，避免触发账号锁定；日志/报告不含密码。")
    return out


def _add_unique(items: List[RootCause], cause: RootCause) -> None:
    for old in items:
        if old.id == cause.id:
            if cause.confidence > old.confidence:
                old.confidence = cause.confidence
                old.level = confidence_label(cause.confidence)
                old.evidence = list(dict.fromkeys(old.evidence + cause.evidence))
                old.suggestions = list(dict.fromkeys(old.suggestions + cause.suggestions))
            return
    items.append(cause)


def _list_ok(listing) -> bool:
    return bool(listing and listing.success)


def _passive_summary(listing) -> str:
    if not listing or not listing.passive:
        return "无 PASV 记录"
    p = listing.passive
    return "返回 {}:{}，控制对端 {}，{}，{}".format(
        p.returned_ip or "?", p.returned_port or "?",
        p.peer_ip or "?",
        "使用对端 IP" if p.forced_peer else "使用返回 IP",
        "连接成功" if p.connected else "连接失败：{}".format(short_text(p.error, 160)))


def analyze(runner) -> Tuple[List[RootCause], Dict[str, Any]]:
    causes: List[RootCause] = []
    env = runner.env
    dns = runner.dns
    login = runner.login
    initial = runner.initial_list
    forced = runner.forced_list
    epsv = runner.epsv_list
    effective = runner._effective_list()
    selected = runner.selected
    client_ok = bool(runner.client)
    login_ok = bool(login and login.success)
    initial_ok = _list_ok(initial)
    forced_ok = _list_ok(forced)
    epsv_ok = _list_ok(epsv)
    effective_ok = _list_ok(effective)
    download_ok = bool(runner.download and runner.download.success)
    download_attempted = runner.download is not None
    upload_ok = bool(runner.upload and runner.upload.success)
    upload_attempted = runner.upload is not None
    upload_permission = bool(runner.upload and runner.upload.permission_denied)
    upload_delete_failed = bool(runner.upload and runner.upload.critical)
    active = runner.active or {}
    tls = runner.tls
    critical = list(runner.critical_flags)

    # ---------------------------------------------------------------- 网络层
    if not selected:
        local_target = (runner.target.host or "").lower() in ("127.0.0.1", "localhost", "::1")
        if local_target:
            _add_unique(causes, RootCause(
                id="local_service_unavailable",
                title="本地测试目标端口没有可用的 FTP 服务",
                confidence=0.92,
                evidence=["目标是本机回环地址",
                          "候选端口：{}".format(", ".join(str(p.port) for p in runner.ports))],
                explanation="这是本地测试/端口错误场景，不应按校园 WiFi 或服务器 ACL 处理。",
                suggestions=["确认 FTP 服务是否已启动、端口是否填写正确。"],
            ))
        if dns and dns.resolution_failed:
            public_ok = bool(dns.public_v4 or dns.public_v6)
            cross = None
            for s in runner.steps:
                if s.id == "X_DNS_TCP":
                    cross = s.details
            cross_ok = bool(cross and any(c.get("connected") for c in cross.get("checks", [])))
            score = 0.90 if (public_ok and cross_ok) else 0.82
            ev = [_dns_evidence(dns)]
            if cross_ok:
                ev.append("公共 DNS 地址的 TCP 探测成功，说明目标端口可达，问题在系统解析/缓存")
            _add_unique(causes, RootCause(
                id="dns_failure",
                title="DNS 解析失败或系统 DNS 把域名解析到了错误地址",
                confidence=score,
                evidence=ev,
                explanation="系统解析不到目标，而公共 DNS 有结果；也可能是校园网 DNS 分流/缓存异常。",
                suggestions=[
                    "A 级：执行 ipconfig /flushdns 后重试（程序已尝试）。",
                    "核对系统 DNS 设置；校园网 DNS 异常时可临时改用公共 DNS（需人工操作）。",
                    "如果只有某一台电脑异常，优先比较系统 DNS 与公共 DNS 的解析结果。",
                ],
                auto_fixable=True,
            ))
        if env and not env.wifi.connected:
            _add_unique(causes, RootCause(
                id="wifi_disconnected",
                title="WiFi 未连接或无线认证状态异常",
                confidence=0.88,
                evidence=[_wifi_text(env), _route_text(env)],
                explanation="连 WiFi 才复现、重启恢复，常见于 WiFi 认证掉线、校园网 ACL 或 DHCP 租约异常。",
                suggestions=[
                    "B 级：连接已保存的校园 WiFi（会断网并需确认）。",
                    "重新认证校园网，或重启 WiFi 网卡。",
                    "故障时先保存快照，恢复后再保存快照，用 diff 对比默认路由/DNS/WiFi。",
                ],
            ))
        if env and not env.default_routes and not (dns and dns.is_ip and runner.target.host in ("127.0.0.1", "localhost")):
            _add_unique(causes, RootCause(
                id="no_default_route",
                title="本机没有默认路由（没有可用出口）",
                confidence=0.86,
                evidence=[_route_text(env), _wifi_text(env)],
                explanation="没有 0.0.0.0/0 或 ::/0 默认路由时，任何外网连接都会超时/不可达。",
                suggestions=[
                    "B 级：重新获取 DHCP 租约或重启网卡（需确认，可能断网）。",
                    "检查是否连接了 VPN/多网卡导致路由被抢占。",
                    "保存故障快照，恢复后 diff 默认路由。",
                ],
            ))
        if env and env.proxies.enabled:
            _add_unique(causes, RootCause(
                id="proxy_interference",
                title="系统代理/PAC 可能干扰资源管理器或浏览器，但不是本工具 FTP 直连失败的直接原因",
                confidence=0.46,
                evidence=[_proxy_text(env)],
                explanation="FTPDiag 使用原始 TCP，不经过 HTTP 代理；如果连资源管理器也打不开，代理可能是附加因素。",
                suggestions=[
                    "B 级：在确认影响范围后临时禁用系统代理（会恢复）。",
                    "关闭 PAC/自动检测设置后，用浏览器/资源管理器对照测试。",
                ],
            ))
        # 端口层
        if runner.ports:
            errors = "；".join("{}:{} {}".format(
                runner.target.host, p.port, short_text(p.error, 120))
                for p in runner.ports if not p.connected)
            connected_no_banner = [p for p in runner.ports if p.connected and p.banner_code != 220]
            if connected_no_banner and not selected:
                _add_unique(causes, RootCause(
                    id="banner_failure",
                    title="端口可连接，但没有返回有效的 FTP 220 banner",
                    confidence=0.78,
                    evidence=[
                        "端口 {}".format(", ".join(str(p.port) for p in connected_no_banner)),
                        "banner/code：{}".format("；".join(
                            "{}:{} {}".format(p.port, p.banner_code, short_text(p.banner, 100))
                            for p in connected_no_banner)),
                    ],
                    explanation="可能是端口跑的不是 FTP、服务器应用层异常，或中间设备拦截/改写了明文响应。",
                    suggestions=[
                        "向管理员确认 FTP 服务端口与 banner。",
                        "尝试用学校提供的客户端对照；导出本报告给管理员。",
                    ],
                ))
            elif any(p.connected for p in runner.ports):
                pass
            else:
                timeout_like = any(("超时" in p.error or "timed out" in p.error.lower()
                                    or "10060" in p.error) for p in runner.ports)
                refused = any(("拒绝" in p.error or "10061" in p.error) for p in runner.ports)
                if refused and not timeout_like:
                    _add_unique(causes, RootCause(
                        id="port_closed_or_wrong",
                        title="目标端口拒绝连接：端口错误或 FTP 服务未启动",
                        confidence=0.83,
                        evidence=[errors or "所有候选端口拒绝连接"],
                        explanation="TCP 收到 RST（WinError 10061）通常说明主机可达，但该端口没有服务监听。",
                        suggestions=[
                            "核对 ftp:// 后面的端口；校园网 FTP 常用 21，也可能使用 2121/2021。",
                            "联系管理员确认 FTP 服务是否运行、是否有 IP 白名单。",
                        ],
                    ))
                else:
                    _add_unique(causes, RootCause(
                        id="route_or_wifi_acl",
                        title="路由、WiFi 出口 ACL 或防火墙拦截了到 FTP 的 TCP 连接",
                        confidence=0.76 if timeout_like else 0.65,
                        evidence=[errors or "所有候选端口均不可连接",
                                  _route_text(env) if env else "无路由信息",
                                  _wifi_text(env) if env else "无 WiFi 信息"],
                        explanation="连接超时而非拒绝，通常不是“端口没开”，而是路径上的设备丢包/拦截；校园网 WiFi ACL 是常见原因。",
                        suggestions=[
                            "连接手机热点/另一个网络对照；若热点可用，优先怀疑校园 WiFi ACL。",
                            "B 级：重新获取 DHCP 或重启网卡（会断网）。",
                            "C 级：请网络管理员检查防火墙/ACL；本工具不自动改防火墙或路由表。",
                        ],
                    ))
        # TLS 时间/证书（即使明文连接失败，也可能是服务器要求 TLS）
        if tls and tls.time_problem:
            _add_unique(causes, RootCause(
                id="tls_time_or_cert",
                title="TLS 证书与本机时间不一致",
                confidence=0.72,
                evidence=[tls.time_problem,
                          "本机时间={}；证书 notBefore={} notAfter={}".format(
                              tls.local_time, tls.not_before or "?", tls.not_after or "?")],
                explanation="系统时间偏差会导致 FTPS 证书校验失败；默认明文 FTP 不受影响，但学校若要求 TLS 就会表现为登录/握手失败。",
                suggestions=[
                    "校准 Windows 时间（设置 -> 时间和语言 -> 自动设置时间）。",
                    "核对证书链与服务器主机名；将报告交给管理员。",
                ],
            ))

    # ---------------------------------------------------------------- 登录层
    if selected and not login_ok and login:
        ev = _login_evidence(login)
        if login.error_kind == "account_locked":
            _add_unique(causes, RootCause(
                id="account_locked",
                title="账号被服务器锁定/禁用或尝试次数过多",
                confidence=0.94,
                evidence=ev,
                explanation="服务器明确返回锁定/禁用/too many 类信息；继续尝试可能加重锁定。",
                suggestions=["停止反复登录，等待锁定解除或联系管理员。", "确认是否在其它设备/客户端上输错密码。"],
            ))
        elif login.error_kind == "bad_password":
            _add_unique(causes, RootCause(
                id="bad_password",
                title="密码错误（用户名已被服务器接受）",
                confidence=0.88,
                evidence=ev,
                explanation="USER 返回 331，PASS 返回 530，且无效用户名探测返回 530，说明服务器在 USER 阶段会区分账号。",
                suggestions=[
                    "重新输入密码，注意大小写、全角/半角、特殊字符和输入法状态。",
                    "确认密码没有过期；如学校有网页自助服务，先在网页确认账号状态。",
                    "程序只提交一次密码，避免锁定；如仍失败请联系管理员。",
                ],
            ))
        elif login.error_kind == "username_or_encoding":
            _add_unique(causes, RootCause(
                id="username_or_encoding",
                title="用户名不存在、拼写错误，或服务器不支持中文用户名的该编码",
                confidence=0.82,
                evidence=ev,
                explanation="UTF-8 与 GBK 两种编码都在 USER 阶段被拒绝；无效用户名探测也被拒绝，说明服务器会检查用户名。",
                suggestions=[
                    "核对中文用户名（不要有多余空格，注意全角/半角字符）。",
                    "确认学校 FTP 是否要求使用学号/英文账号而不是中文显示名。",
                    "把本报告的登录编码探测段发给管理员确认服务器编码。",
                ],
            ))
        elif login.error_kind == "password_or_username":
            _add_unique(causes, RootCause(
                id="password_or_username_ambiguous",
                title="服务器不区分 USER 阶段的账号存在性，无法只凭响应判断是密码错还是用户名错",
                confidence=0.55,
                evidence=ev,
                explanation="服务器对任意用户名都返回 331，随后 PASS 返回 530；在这种情况下 FTP 协议本身不能可靠区分“密码错”和“用户名不存在”。",
                suggestions=[
                    "先在网页/其它客户端确认账号是否有效，再重新输入密码。",
                    "把报告交给管理员，请其查看服务器日志（程序不会反复猜密码）。",
                    "确认中文用户名编码；报告已记录 UTF-8/GBK 响应。",
                ],
            ))
        elif login.error_kind == "anonymous_denied":
            _add_unique(causes, RootCause(
                id="anonymous_denied",
                title="服务器拒绝匿名登录",
                confidence=0.90,
                evidence=ev,
                explanation="目标是匿名模式，但服务器未允许 anonymous。",
                suggestions=["改用学校账号登录（不要使用匿名模式）。"],
            ))
        elif login.error_kind == "network":
            _add_unique(causes, RootCause(
                id="control_connection_unstable",
                title="控制连接建立后不稳定/被断开",
                confidence=0.65,
                evidence=ev + [login.message],
                explanation="端口能连上，但登录过程中控制连接异常；可能是会话被中间设备重置或服务器限流。",
                suggestions=["重试并观察是否时好时坏；保存故障快照。", "换网络（手机热点）对照，导出日志。"],
            ))

    # ---------------------------------------------------------------- PASV 层
    if login_ok and (not initial_ok or not effective_ok):
        pasv = initial.passive if initial and initial.passive else (
            forced.passive if forced and forced.passive else None)
        returned = pasv.returned_ip if pasv else ""
        peer = pasv.peer_ip if pasv else (runner.selected.peer_ip if selected else "")
        data_check = None
        for s in runner.steps:
            if s.id == "L7_PASV":
                data_check = (s.details or {}).get("data_port_tcp")
        if forced_ok or epsv_ok:
            nat_like = bool(returned and peer and returned != peer) or bool(
                returned and is_private_ip(returned) and not is_private_ip(peer))
            _add_unique(causes, RootCause(
                id="pasv_nat_mismatch",
                title="服务器返回的 PASV IP 不可用（NAT/多网卡地址），需强制使用控制连接对端 IP",
                confidence=0.94 if nat_like else 0.72,
                evidence=[_passive_summary(initial), _passive_summary(forced) if forced_ok else "",
                          "强制对端 IP 后目录列表成功" if forced_ok else "EPSV 后目录列表成功"],
                explanation="PASV 227 返回的 IP 可能是服务器内网地址；客户端连它超时，而控制连接对端 IP 是可达的。",
                suggestions=[
                    "A 级：程序已自动切换到强制对端 IP 并复测。",
                    "请服务器管理员配置 pasv_address / NAT 映射，从根本上修复。",
                ],
                auto_fixable=True,
            ))
        else:
            data_tcp_failed = bool(data_check and not data_check.get("connected"))
            _add_unique(causes, RootCause(
                id="pasv_data_port_blocked",
                title="PASV 数据端口被网络路径拦截",
                confidence=0.86 if data_tcp_failed else 0.62,
                evidence=[_passive_summary(initial), _passive_summary(forced),
                          "数据端口独立 TCP 探测：{}".format(
                              "失败：" + short_text(data_check.get("error", ""), 120)
                              if data_tcp_failed else "结果未知/成功"),
                          "主动模式 PORT：{}".format(
                              "成功" if active.get("success") else
                              "失败（校园网/NAT 下预期）")],
                explanation="控制连接可以登录，但建立/传输数据连接失败；常见于校园 WiFi ACL 只放行 21 而拦截高位被动端口。",
                suggestions=[
                    "A 级：程序已尝试强制对端 IP、EPSV 和重试。",
                    "换手机热点/有线网络对照；若另一网络正常，基本可定位为当前 WiFi/ACL。",
                    "C 级：请管理员放行服务器 PASV 端口范围，或调整服务器 PASV 配置；不要自行改防火墙。",
                ],
                auto_fixable=True,
            ))
            if active.get("success"):
                _add_unique(causes, RootCause(
                    id="active_mode_works",
                    title="主动模式可用，被动模式被拦",
                    confidence=0.78,
                    evidence=["PORT 主动模式 LIST 成功", _passive_summary(initial)],
                    explanation="服务器允许回连客户端，但 PASV 数据端口不可达，说明问题集中在被动端口路径。",
                    suggestions=[
                        "可临时改用主动模式（PORT）验证；校园网/NAT 下通常不稳定。",
                        "请网络管理员检查 PASV 端口范围。",
                    ],
                ))
    elif login_ok and initial_ok and download_attempted and not download_ok:
        d = runner.download
        _add_unique(causes, RootCause(
            id="download_transfer_failure",
            title="目录列表成功但文件传输失败",
            confidence=0.68,
            evidence=[short_text(d.error if d else "未知下载错误", 220),
                      _passive_summary(initial)],
            explanation="可能是数据连接在 RETR 阶段被重置、文件权限不足，或服务器限速/超时。",
            suggestions=[
                "区分 550（权限）与 425/426（数据连接）后分别处理。",
                "A 级：程序已尝试重试；仍失败请导出日志。",
            ],
            auto_fixable=True,
        ))

    # ---------------------------------------------------------------- 账号权限
    if upload_permission:
        _add_unique(causes, RootCause(
            id="no_write_permission",
            title="账号没有写权限（550）——不是连接故障",
            confidence=0.95,
            evidence=["上传 STOR 返回 550/553", "下载/列目录结果：" + (
                "成功" if effective_ok else "未成功")],
            explanation="服务器允许登录/读取，但拒绝写入；这属于账号权限，不应按网络故障处理。",
            suggestions=["联系管理员开通上传权限，或改用只读账号。", "不要把 550 当成 WiFi/PASV 问题。"],
        ))
    if upload_delete_failed:
        u = runner.upload
        _add_unique(causes, RootCause(
            id="upload_cleanup_failed",
            title="【严重】测试上传文件删除失败",
            confidence=0.99,
            evidence=["文件：{}".format(u.filename if u else "?"),
                      "DELE 响应：{}".format(short_text(u.delete_error if u else "", 220))],
            explanation="程序承诺测试后删除临时文件；删除失败意味着服务器上可能残留 ftpdiag_test_*.tmp。",
            suggestions=["请管理员手动删除该临时文件，并在报告中保留此记录。", "检查账号是否有删除权限。"],
        ))

    # ---------------------------------------------------------------- DNS 观察
    if dns and dns.divergent and not (causes and causes[0].id == "dns_failure"):
        # 成功连接时只作观察项，失败且公共地址可达时提高置信度。
        public_ok = False
        for s in runner.steps:
            if s.id == "X_DNS_TCP":
                public_ok = any(c.get("connected") for c in (s.details or {}).get("checks", []))
        if not effective_ok and public_ok:
            score = 0.88
        elif not effective_ok:
            score = 0.52
        else:
            score = 0.30
        _add_unique(causes, RootCause(
            id="dns_divergent",
            title="DNS 分流/缓存：系统 DNS 与公共 DNS 返回不同地址",
            confidence=score,
            evidence=[_dns_evidence(dns)],
            explanation=("本次连接使用系统解析结果{}；若资源管理器/其它客户端走另一出口，可能出现时好时坏。".format(
                "并成功" if effective_ok else "但仍失败")),
            suggestions=[
                "A 级：程序已尝试刷新 DNS 缓存。",
                "用 nslookup 分别查询学校 DNS 与公共 DNS，比较 A/AAAA 记录。",
                "故障快照和恢复快照的 diff 可帮助确认 DNS 是否变化。",
            ],
            auto_fixable=True,
        ))

    # ---------------------------------------------------------------- 代理观察
    if env and env.proxies.enabled and not effective_ok:
        _add_unique(causes, RootCause(
            id="proxy_interference",
            title="系统代理/PAC 可能干扰“浏览器/资源管理器访问 FTP”",
            confidence=0.42,
            evidence=[_proxy_text(env), "FTPDiag 为 TCP 直连，不经过 HTTP 代理"],
            explanation="本工具的原始 FTP 不读代理；但系统代理会影响浏览器/资源管理器的 ftp:// 打开方式。",
            suggestions=[
                "B 级：确认后临时禁用系统代理，观察浏览器是否恢复。",
                "在 Windows 设置中关闭“使用代理服务器”和“自动检测设置”做对照。",
            ],
        ))

    # ---------------------------------------------------------------- 路由/多出口
    if env and len(env.default_routes) > 1:
        _add_unique(causes, RootCause(
            id="multiple_default_routes",
            title="存在多个默认路由/多出口，可能造成时好时坏",
            confidence=0.56,
            evidence=[_route_text(env)],
            explanation="VPN、虚拟网卡、双网卡同时存在时，Windows 会按 metric 选择出口；不同程序/时刻可能走不同路径。",
            suggestions=[
                "断开 VPN/虚拟网卡后对照测试。",
                "保存故障与恢复快照，diff 默认路由和接口 metric。",
                "C 级：确认路由优先级需要管理员操作，本工具不自动改路由表。",
            ],
        ))

    # ---------------------------------------------------------------- 瞬时故障
    repaired_retry = any(r.id.startswith("A-RETRY") and r.success for r in runner.repairs)
    if repaired_retry:
        _add_unique(causes, RootCause(
            id="intermittent_transient",
            title="瞬时故障：重建连接/重试后恢复",
            confidence=0.66,
            evidence=["A 级重试记录：{}".format(
                "；".join(r.after for r in runner.repairs if r.id.startswith("A-RETRY") and r.success))],
            explanation="第一次失败、重试成功，说明不是稳定的端口/账号错误；可能由 WiFi 漫游、DNS 缓存、会话限流或中间设备抖动触发。",
            suggestions=[
                "故障发生时先保存快照，恢复后再保存并 diff。",
                "连续自检 2-3 次，观察是否只在特定 WiFi/时间段失败。",
            ],
        ))

    # ---------------------------------------------------------------- TLS 观察
    if tls and tls.auth_tls_supported and tls.verify_error and not any(c.id == "tls_time_or_cert" for c in causes):
        _add_unique(causes, RootCause(
            id="tls_certificate",
            title="FTPS 证书校验未通过（默认明文 FTP 不受影响）",
            confidence=0.35 if effective_ok else 0.58,
            evidence=["证书校验错误：{}".format(short_text(tls.verify_error, 240)),
                      "证书 notAfter={}".format(tls.not_after or "?")],
            explanation="服务器可能使用自签名证书，或证书链不完整；程序默认不强制 TLS。",
            suggestions=[
                "仅在管理员确认后使用 FTPS；不要盲目忽略证书错误。",
                "校对系统时间，检查证书有效期与主机名。",
            ],
        ))

    # ---------------------------------------------------------------- 快照差异
    diff_areas = []
    for item in runner.diff_items:
        area = getattr(item, "area", "")
        if any(k in area for k in ("默认路由", "DNS", "WiFi", "代理", "启动时间")):
            diff_areas.append(area)
    if diff_areas and (not effective_ok or not login_ok):
        _add_unique(causes, RootCause(
            id="snapshot_change",
            title="故障快照与恢复后快照存在环境差异",
            confidence=0.52,
            evidence=["变化项：{}".format("、".join(dict.fromkeys(diff_areas)))],
            explanation="路由、DNS、代理、WiFi 或启动时间的变化，可解释“重启/换网络后恢复”。",
            suggestions=[
                "查看 snapshots/diff_*.txt 的具体前后值。",
                "在故障复现时先保存快照，再重启/恢复后保存第二份，自动 diff。",
            ],
        ))

    # ---------------------------------------------------------------- 兜底
    if not causes and (not login_ok or not effective_ok or (download_attempted and not download_ok)):
        _add_unique(causes, RootCause(
            id="unclassified",
            title="未能在现有证据下确定单一根因",
            confidence=0.30,
            evidence=[
                "控制端口={}".format(selected.port if selected else "无"),
                "登录={}".format("成功" if login_ok else "失败"),
                "列目录={}".format("成功" if effective_ok else "失败"),
                "原始错误：{}".format(short_text(
                    (login.message if login and not login_ok else "") or
                    (initial.error if initial else "") or "见分层步骤", 300)),
            ],
            explanation="现有探测不足以定位单一原因；需要故障快照、恢复后快照和连续复测。",
            suggestions=[
                "连续运行 2-3 次，保存故障/恢复快照并导出 zip。",
                "换手机热点对照；记录失败的具体时间段。",
            ],
        ))

    causes.sort(key=lambda c: c.confidence, reverse=True)

    # ---------------------------------------------------------------- 总览
    a_fixed = any(r.level == "A" and r.success for r in runner.repairs)
    b_fixed = any(r.level == "B" and r.success for r in runner.repairs)
    if not login_ok or not effective_ok:
        overall = "failed"
    elif not initial_ok or (download_attempted and not download_ok) or upload_delete_failed:
        overall = "degraded"
    else:
        overall = "ok"

    top = causes[0] if causes else None
    if upload_delete_failed:
        headline = "连接测试结束，但【严重】临时上传文件删除失败：{}".format(
            short_text(runner.upload.delete_error if runner.upload else "", 160))
    elif overall == "failed":
        if top:
            headline = "根因候选：{}（置信度：{}，{}%）".format(
                top.title, top.level, int(round(top.confidence * 100)))
        else:
            headline = "连接失败，但现有证据不足以确定单一根因；请导出日志并保存快照。"
    elif overall == "degraded":
        if not initial_ok and effective_ok:
            headline = "连接可用，但默认 PASV 策略失败；已/可用强制控制对端 IP 或 EPSV 恢复。"
        elif download_attempted and not download_ok:
            headline = "登录与目录列表正常，但小文件下载失败。"
        else:
            headline = "连接基本可用，但存在需要关注的问题。"
    else:
        if login_ok and effective_ok:
            headline = "连接、登录、目录列表和被动模式测试正常。"
            if upload_permission:
                headline += " 上传被 550 拒绝：账号无写权限，不算连接故障。"
            elif runner.upload is None:
                headline += " 未执行上传测试。"
        else:
            headline = "自检完成。"

    if a_fixed and overall != "failed":
        headline = "A 级自动修复后连接可用。" + headline
    if b_fixed and overall != "failed":
        headline = "B 级确认修复后连接可用。" + headline

    next_actions = []
    for c in causes[:3]:
        if c.suggestions:
            next_actions.append(c.suggestions[0])
    if not next_actions:
        next_actions = [
            "导出日志 zip 并保存；故障复发时先保存快照，恢复后再保存并 diff。",
            "如果只是偶发问题，连续运行 2-3 次并记录失败时间段。",
        ]

    summary = {
        "overall": overall,
        "headline": headline,
        "connection_ok": login_ok,
        "control_connection_ok": bool(selected),
        "login_ok": login_ok,
        "listing_ok": effective_ok,
        "listing_initial_ok": initial_ok,
        "download_ok": download_ok if download_attempted else None,
        "upload_ok": upload_ok if upload_attempted else None,
        "upload_permission_denied": upload_permission,
        "upload_delete_failed": upload_delete_failed,
        "force_peer_used": bool(runner.force_peer or (forced_ok and not initial_ok)),
        "epsv_used": epsv_ok,
        "a_repair_succeeded": a_fixed,
        "b_repair_succeeded": b_fixed,
        "critical": critical,
        "root_cause_top": top.to_dict() if top else None,
        "next_actions": next_actions,
        "final_encoding": runner.auth_encoding or (login.encoding if login else ""),
        "effective_port": selected.port if selected else None,
        "notes": list(runner.notes),
    }
    return causes, summary
