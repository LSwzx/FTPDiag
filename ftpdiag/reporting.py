"""人读版报告（report.txt）生成。"""

from __future__ import annotations

import textwrap
from typing import Any, Dict, List, Optional

from .config import APP_NAME, AUTHOR, AUTHOR_GITHUB, BUILD_DATE, VERSION
from .util import human_bytes, ms_text, short_text


STATUS_TAG = {
    "pass": "[通过]",
    "warn": "[注意]",
    "fail": "[失败]",
    "skip": "[跳过]",
    "info": "[信息]",
}

OVERALL_TAG = {
    "ok": "连接正常",
    "degraded": "可用但需注意",
    "failed": "连接失败",
}

BAR = "=" * 78


def _line(label: str, value: Any, width: int = 24) -> str:
    return "{}{} {}".format(label, "." * max(3, width - len(label)), value)


def _wrap(text: str, indent: str = "  ", width: int = 96) -> List[str]:
    out = []
    for para in (text or "").splitlines():
        if not para.strip():
            out.append("")
            continue
        out.extend(textwrap.wrap(para, width=width,
                                 initial_indent=indent, subsequent_indent=indent,
                                 replace_whitespace=False))
    return out


def build_report_text(report: Dict[str, Any]) -> str:
    app = report.get("app", {})
    run = report.get("run", {})
    target = report.get("target", {})
    summary = report.get("summary", {})
    causes = report.get("root_causes", [])
    lines: List[str] = []
    add = lines.append

    add(BAR)
    add("FTPDiag 连接自检报告")
    add(BAR)
    add("")
    add(_line("程序版本", "{}（构建 {}）".format(app.get("version", VERSION), app.get("build_date", BUILD_DATE))))
    add(_line("作者署名", "{} ({})".format(app.get("author", AUTHOR), app.get("author_github", AUTHOR_GITHUB))))
    add(_line("运行编号", run.get("id", "")))
    add(_line("运行时间", "{}  ->  {}".format(run.get("started_at", ""), run.get("finished_at", ""))))
    add(_line("目标", target.get("sanitized_url", "")))
    tls = report.get("tls") or {}
    proto = "明文 FTP（默认）"
    if tls.get("auth_tls_supported"):
        proto += "；服务器支持 AUTH TLS（未强制升级）"
    add(_line("协议", proto))
    add(_line("控制端口", str(report.get("selected_port") or target.get("specified_port") or "自动探测")))
    add(_line("账号", target.get("username_masked", "")))
    enc = (report.get("auth", {}) or {}).get("encoding") or "未成功/未测试"
    add(_line("登录编码", enc.upper() if enc not in ("未成功/未测试",) else enc))
    add(_line("管理员运行", "是" if run.get("admin") else "否"))
    win = run.get("windows", {}) or {}
    add(_line("Windows", "{}；{}；{}".format(
        win.get("product", "?"), win.get("version", ""), win.get("machine", ""))))
    add(_line("报告隐私", "密码=******；用户名已打码；代理 URL 凭据已抹除。"))
    if target.get("url_contained_password"):
        add("提示：输入 URL 中曾包含密码，程序未使用它、也未写入报告；登录只使用 getpass 输入。")
    add("")

    overall = summary.get("overall", "failed")
    add("一句话结论：")
    add("  {}（{}）".format(summary.get("headline", "无结论"), OVERALL_TAG.get(overall, overall)))
    if report.get("critical_flags"):
        for c in report["critical_flags"]:
            add("  【严重】" + str(c))
    add("")

    # ---------------------------------------------------------------- 根因候选
    add("-" * 78)
    add("根因候选（按置信度排序）")
    add("-" * 78)
    if not causes:
        add("  未发现需要报告的故障根因；关键连接测试通过。")
    else:
        for i, c in enumerate(causes, 1):
            add("")
            add("{}. {}（置信度：{}，{}%）".format(
                i, c.get("title", ""), c.get("level", ""), c.get("confidence_percent", 0)))
            if c.get("explanation"):
                for ln in _wrap(c["explanation"], "   说明: "):
                    add(ln)
            add("  证据：")
            for e in c.get("evidence", []):
                if not e:
                    continue
                for ln in _wrap(str(e), "   - "):
                    add(ln)
            if c.get("suggestions"):
                add("  建议：")
                for s in c.get("suggestions", []):
                    for ln in _wrap(str(s), "   - "):
                        add(ln)
    add("")

    # ---------------------------------------------------------------- 关键状态
    add("-" * 78)
    add("关键状态")
    add("-" * 78)
    flags = [
        ("控制连接 / 登录", summary.get("login_ok")),
        ("目录列表", summary.get("listing_ok")),
        ("默认 PASV 策略", summary.get("listing_initial_ok")),
        ("下载测试", summary.get("download_ok")),
        ("上传测试", summary.get("upload_ok")),
    ]
    for name, val in flags:
        if val is None:
            text = "未测试/跳过"
        elif name == "上传测试" and summary.get("upload_permission_denied") and not val:
            text = "权限不足（550）"
        else:
            text = "成功" if val else "失败"
        add("  {:<26} {}".format(name, text))
    if summary.get("force_peer_used"):
        add("  {:<26} {}".format("强制对端 IP / EPSV", "已使用并成功"))
    elif summary.get("listing_initial_ok"):
        add("  {:<26} {}".format("强制对端 IP / EPSV", "不需要（默认 PASV 成功）"))
    else:
        add("  {:<26} {}".format("强制对端 IP / EPSV", "未成功"))
    if summary.get("upload_permission_denied"):
        add("  {:<26} {}".format("上传权限", "账号无写权限（550），不是连接故障"))
    add("")

    # ---------------------------------------------------------------- 分层结果
    add("-" * 78)
    add("分层自检结果")
    add("-" * 78)
    for step in report.get("steps", []):
        tag = STATUS_TAG.get(step.get("status"), "[信息]")
        add("{} {}（{}）".format(tag, step.get("title", ""), ms_text(step.get("duration_ms", 0))))
        for ln in _wrap(step.get("summary", ""), "    "):
            add(ln)
        if step.get("error"):
            for ln in _wrap("错误：" + str(step["error"]), "    "):
                add(ln)
        if step.get("id") in ("L3_TCP", "L4_BANNER"):
            ports = step.get("details", {}).get("ports", [])
            if ports:
                add("    端口明细：")
                for p in ports:
                    add("      {}:{}  连接={}  banner={}  耗时={}  {}".format(
                        target.get("host", ""), p.get("port"),
                        "是" if p.get("connected") else "否",
                        short_text(str(p.get("banner", "")), 100) or "无",
                        ms_text(p.get("elapsed_ms", 0)),
                        ("错误=" + short_text(p.get("error", ""), 100)) if p.get("error") else ""))
        if step.get("id") == "L5_LOGIN":
            add("")
        add("")

    # ---------------------------------------------------------------- 登录编码
    auth = report.get("auth", {}) or {}
    add("-" * 78)
    add("用户名编码探测（中文账号重点）")
    add("-" * 78)
    add("  已提交密码：{}；程序只提交一次密码，避免账号锁定。".format(
        "是" if auth.get("password_attempted") else "否"))
    add("  服务器接受的编码：{}".format(auth.get("encoding") or "未成功"))
    for a in auth.get("attempts", []):
        line = "  {:<8} USER {:>3} {!r}".format(
            a.get("encoding", ""), a.get("user_code", 0), short_text(a.get("user_text", ""), 100))
        if a.get("pass_code"):
            line += "  |  PASS {:>3} {!r}".format(
                a.get("pass_code"), short_text(a.get("pass_text", ""), 100))
        if a.get("note"):
            line += "  # " + a["note"]
        add(line)
    if auth.get("dummy_user_code"):
        add("  无效用户名探测：USER {} {!r}".format(
            auth.get("dummy_user_code"), short_text(auth.get("dummy_user_text", ""), 120)))
    if auth.get("message"):
        for ln in _wrap(auth["message"], "  结论: "):
            add(ln)
    add("")

    # ---------------------------------------------------------------- PASV
    add("-" * 78)
    add("PASV 数据连接详情")
    add("-" * 78)
    pasv = report.get("pasv", {}) or {}
    for label, key in (("默认（使用服务器返回 IP）", "initial"),
                       ("强制控制连接对端 IP", "forced"),
                       ("EPSV", "epsv")):
        item = pasv.get(key)
        if not item:
            add("  {}：未测试/无记录".format(label))
            continue
        p = item.get("passive") or {}
        add("  {}：{}".format(label, "成功" if item.get("success") else "失败"))
        add("    PASV 原文: {}".format(short_text(p.get("raw", ""), 220)))
        add("    服务器返回: {}:{}；控制对端: {}；实际连接: {}:{}；{}".format(
            p.get("returned_ip", "?"), p.get("returned_port", "?"),
            p.get("peer_ip", "?"), p.get("target_ip", "?"), p.get("returned_port", "?"),
            "已连接" if p.get("connected") else "失败：" + short_text(p.get("error", ""), 160)))
        if item.get("error"):
            add("    错误: " + short_text(item["error"], 220))
        add("")
    add("")

    # ---------------------------------------------------------------- 传输
    add("-" * 78)
    add("下载 / 上传测试")
    add("-" * 78)
    d = report.get("transfers", {}).get("download")
    if d:
        add("  下载: {}；{}；耗时 {}；{}".format(
            d.get("filename", ""), d.get("status_text", ""),
            ms_text(d.get("elapsed_ms", 0)),
            d.get("integrity", "") or d.get("error", "")))
    else:
        add("  下载: 未执行/跳过")
    u = report.get("transfers", {}).get("upload")
    if u:
        add("  上传: {}；{}；{} 字节；耗时 {}".format(
            u.get("filename", ""), u.get("status_text", ""),
            u.get("bytes_count", 0), ms_text(u.get("elapsed_ms", 0))))
        add("    删除结果: {}".format(
            "成功" if u.get("delete_ok") else "失败/未删除：" + short_text(u.get("delete_error", ""), 200)))
        if u.get("critical"):
            add("    【严重】测试临时文件可能残留在服务器；请管理员手动删除。")
        add("    说明: 上传前检查同名文件；只创建 ftpdiag_test_*.tmp，不覆盖已有文件。")
    else:
        add("  上传: 未执行（未确认或跳过）；没有向服务器写入测试文件。")
    add("")

    # ---------------------------------------------------------------- 主动模式
    active = report.get("active") or {}
    add("-" * 78)
    add("主动模式（PORT）探测")
    add("-" * 78)
    if active.get("tested"):
        add("  结果: {}；{} 字节；{}".format(
            "成功" if active.get("success") else "失败（校园网/NAT 下预期）",
            active.get("data_bytes", 0), short_text(active.get("error", ""), 200)))
    else:
        add("  未测试：{}".format(short_text(active.get("error", "无记录"), 200)))
    add("")

    # ---------------------------------------------------------------- TLS
    tls = report.get("tls")
    if tls:
        add("-" * 78)
        add("TLS / FTPS 能力（信息，不影响默认明文 FTP）")
        add("-" * 78)
        add("  AUTH TLS 支持: {}（响应 {}）".format(
            "是" if tls.get("auth_tls_supported") else "否", tls.get("auth_code", 0)))
        if tls.get("auth_tls_supported"):
            add("  证书校验: {}；{}".format(
                "通过" if tls.get("verify_ok") else "未通过",
                short_text(tls.get("verify_error", ""), 200)))
            add("  证书有效期: {}  ->  {}；协议 {} {}".format(
                tls.get("not_before", ""), tls.get("not_after", ""),
                tls.get("protocol", ""), tls.get("cipher", "")))
            if tls.get("time_problem"):
                add("  【时间问题】" + tls["time_problem"])
        add("")

    # ---------------------------------------------------------------- 修复
    add("-" * 78)
    add("修复记录")
    add("-" * 78)
    repairs = report.get("repairs", [])
    if not repairs:
        add("  没有执行修复（或不需要）。")
    else:
        for r in repairs:
            add("  [{}] {}：{}".format(
                r.get("level", "?"), r.get("title", ""),
                "成功" if r.get("success") else ("未执行" if not r.get("executed") else "失败")))
            add("    做了什么: {}".format(short_text(r.get("command", ""), 300)))
            add("    修复前: {}".format(short_text(r.get("before", ""), 300)))
            add("    修复后: {}".format(short_text(r.get("after", ""), 300)))
            add("    回滚: {}".format(short_text(r.get("rollback", ""), 300)))
            if r.get("error"):
                add("    错误: " + short_text(r["error"], 300))
    add("")
    add("  B 级操作说明：只影响系统网络状态，执行前必须弹窗确认；无管理员权限时按钮置灰。")
    add("  本程序不会自动修改防火墙、路由表、IPv6 设置或服务器配置。")
    add("")

    # ---------------------------------------------------------------- 快照
    add("-" * 78)
    add("故障 / 恢复快照对比")
    add("-" * 78)
    snaps = report.get("snapshots", {}) or {}
    before_label = snaps.get("before", {}).get("label") or "未启用/未采集"
    after_label = snaps.get("after", {}).get("label") or "未启用/未采集"
    add("  检查前: {}（{}）".format(before_label, snaps.get("before", {}).get("id", "")))
    add("  检查后: {}（{}）".format(after_label, snaps.get("after", {}).get("id", "")))
    if snaps.get("diff_text"):
        add("")
        for ln in snaps["diff_text"].splitlines():
            add("  " + ln)
    else:
        add("  未生成 diff（快照采集失败或未启用）。")
    add("")

    # ---------------------------------------------------------------- 环境摘要
    env = report.get("env", {}) or {}
    add("-" * 78)
    add("环境摘要")
    add("-" * 78)
    add("  Windows: {}；管理员: {}".format(
        (env.get("windows") or {}).get("product", "?"),
        "是" if env.get("admin") else "否"))
    add("  默认路由:")
    routes = env.get("default_routes", [])
    if routes:
        for r in routes:
            add("    {} -> {}  接口 {}  metric {}  {}".format(
                r.get("destination"), r.get("gateway"), r.get("interface"),
                r.get("metric"), r.get("adapter", "")))
    else:
        add("    无")
    add("  DNS 服务器: {}".format(", ".join(env.get("dns_servers", [])) or "未配置"))
    wifi = env.get("wifi", {}) or {}
    add("  WiFi: 状态={}，SSID={}，认证={}，信号={}".format(
        wifi.get("state", "?"), wifi.get("ssid", "?"),
        wifi.get("authentication", "?"), wifi.get("signal", "?")))
    add("  代理: {}".format(_proxy_brief(env.get("proxies", {}) or {})))
    adapters = env.get("adapters", [])
    if adapters:
        add("  网卡:")
        for a in adapters:
            add("    {}：IPv4={} IPv6={} 网关={} DNS={}".format(
                a.get("name"), ", ".join(a.get("ipv4", [])) or "无",
                ", ".join(a.get("ipv6", [])) or "无",
                ", ".join(a.get("gateways", [])) or "无",
                ", ".join(a.get("dns", [])) or "无"))
    add("")

    # ---------------------------------------------------------------- DNS
    dns = report.get("dns", {}) or {}
    if dns and not dns.get("is_ip"):
        add("-" * 78)
        add("DNS 对比明细")
        add("-" * 78)
        add("  系统 IPv4: {}".format(", ".join(dns.get("system_v4", [])) or "无"))
        add("  系统 IPv6: {}".format(", ".join(dns.get("system_v6", [])) or "无"))
        add("  公共 IPv4: {}".format(", ".join(dns.get("public_v4", [])) or "无"))
        add("  公共 IPv6: {}".format(", ".join(dns.get("public_v6", [])) or "无"))
        for a in dns.get("public", []):
            add("    {} {}：{}；rcode={}；{}ms；{}".format(
                a.get("server"), a.get("qtype"),
                ", ".join(a.get("addresses", [])) or "无地址",
                a.get("rcode_text", ""), a.get("elapsed_ms", 0),
                a.get("error", "")))
        add("")

    # ---------------------------------------------------------------- C 建议
    add("-" * 78)
    add("C 级建议（只给命令/方向，程序不执行）")
    add("-" * 78)
    try:
        from .repairs import c_level_suggestions
        for c in c_level_suggestions(report):
            add("  - " + c["title"])
            for ln in _wrap(c.get("why", ""), "      "):
                add(ln)
            for cmd_line in c.get("command", "").splitlines():
                add("      $" + cmd_line)
    except Exception:
        add("  见使用说明中的 C 级建议。")
    add("")

    # ---------------------------------------------------------------- 后续
    add("-" * 78)
    add("下一步")
    add("-" * 78)
    for a in summary.get("next_actions", []):
        for ln in _wrap(str(a), "  - "):
            add(ln)
    add("")
    add("如果要把日志带回家分析：关闭本程序前在菜单中选择“导出日志”，或运行")
    add("  FTPDiag.exe export")
    add("生成的 zip 包含 report.txt、report.json、ftp_raw.log、env/ 和 snapshots/；")
    add("密码和用户名已打码，可外发。")
    add("")
    add(BAR)
    add("报告结束（FTPDiag by {} | {}）。若 report.txt 在旧版记事本中乱码，请打开同目录的 report_GBK.txt。".format(
        app.get("author", AUTHOR), app.get("author_github", AUTHOR_GITHUB)))
    add(BAR)
    return "\n".join(lines) + "\n"


def _proxy_brief(p: Dict[str, Any]) -> str:
    if not p.get("enabled") and not p.get("env"):
        return "未启用"
    parts = []
    if p.get("enabled"):
        parts.append("系统代理已启用（{}）".format(short_text(p.get("proxy_server", ""), 120)))
    if p.get("pac_url"):
        parts.append("PAC=" + short_text(p["pac_url"], 120))
    if p.get("env"):
        parts.append("环境变量=" + ", ".join(sorted(p["env"])))
    return "；".join(parts)
