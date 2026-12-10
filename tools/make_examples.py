"""生成三种示例报告（模拟环境，不连真实学校服务器）。

运行：python tools/make_examples.py
"""

from __future__ import annotations

import copy
import json
import os
import sys
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ftpdiag.diagnostics import DiagnosticOptions, DiagnosticRunner
from ftpdiag.models import parse_target
from ftpdiag.reporting import build_report_text
from tests.mock_ftp import MockConfig, MockFTPServer
from tests.test_diagnostics import fake_env

EXAMPLES = ROOT / "examples"
FIXED_TIME = "2026-12-09T14:00:00+08:00"
FIXED_END = "2026-12-09T14:00:02+08:00"


def deep_replace(obj, mapping):
    if isinstance(obj, dict):
        return {k: deep_replace(v, mapping) for k, v in obj.items()}
    if isinstance(obj, list):
        return [deep_replace(v, mapping) for v in obj]
    if isinstance(obj, str):
        for old, new in mapping.items():
            obj = obj.replace(old, new)
        return obj
    return obj


def base_report(server, upload_mode="always", pasv_bad=False):
    target = parse_target("127.0.0.1", username="数学", timeout=1.0)
    target.port = server.port
    opts = DiagnosticOptions(
        timeout=1.0, upload_mode=upload_mode, auto_repair=True,
        do_active=False, do_tls=True, collect_snapshots=False, retry_count=1)
    runner = DiagnosticRunner(target, "p@ss,字", options=opts)
    with mock.patch("ftpdiag.diagnostics.collect_environment", return_value=fake_env()):
        report = runner.run()
    try:
        runner._close_client()
    except Exception:
        pass
    # 把 mock 的随机目标端口/回环地址换成文档保留地址，方便阅读。
    report = deep_replace(report, {
        "127.0.0.1": "203.0.113.10",
        "127,0,0,1": "203,0,113,10",
        str(server.port): "2121",
    })
    for p in report.get("ports", []):
        if p.get("port") == server.port:
            p["port"] = 2121
    for step in report.get("steps", []):
        for p in (step.get("details", {}) or {}).get("ports", []):
            if p.get("port") == server.port:
                p["port"] = 2121
        if step.get("details", {}).get("selected_port") == server.port:
            step["details"]["selected_port"] = 2121
    report["run"]["id"] = "EXAMPLE-{}-20261209".format("PASV" if pasv_bad else "NORMAL")
    report["run"]["started_at"] = FIXED_TIME
    report["run"]["finished_at"] = FIXED_END
    report["run"]["duration_ms"] = 2100
    report["target"]["host"] = "203.0.113.10"
    report["target"]["specified_port"] = 2121
    report["target"]["sanitized_url"] = "ftp://203.0.113.10:2121/"
    report["target"]["port_candidates"] = [2121, 21, 2021]
    report["selected_port"] = 2121
    report["selected_peer_ip"] = "203.0.113.10"
    report["summary"]["effective_port"] = 2121
    report["notes"] = report.get("notes", []) + [
        "示例报告：使用本地模拟 FTP 服务器生成，目标 IP 203.0.113.10 为文档保留地址。"
    ]
    return report


def save_report(name, report, headline_prefix="【示例】"):
    d = EXAMPLES / name
    d.mkdir(parents=True, exist_ok=True)
    report = copy.deepcopy(report)
    report["summary"]["headline"] = headline_prefix + report["summary"].get("headline", "")
    (d / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2),
                                   encoding="utf-8")
    (d / "report.txt").write_text(build_report_text(report), encoding="utf-8-sig")
    print("wrote", d)


def make_normal():
    with MockFTPServer(MockConfig(accept_utf8=True)) as server:
        report = base_report(server, upload_mode="always", pasv_bad=False)
    report["summary"]["headline"] = (
        "连接、登录、目录列表、下载和上传测试均正常；中文用户名以 UTF-8 被服务器接受。")
    save_report("01_normal", report, "【示例·正常】")


def make_pasv_failure():
    with MockFTPServer(MockConfig(accept_utf8=True, advertised_ip="10.255.255.1")) as server:
        report = base_report(server, upload_mode="never", pasv_bad=True)
    report["summary"]["headline"] = (
        "控制连接和登录成功，但服务器 PASV 返回 10.255.255.1；连接该地址超时，"
        "强制使用控制对端 IP 后恢复。")
    save_report("02_pasv_failure", report, "【示例·PASV】")


def make_dns_split():
    with MockFTPServer(MockConfig(accept_utf8=True)) as server:
        report = base_report(server, upload_mode="never", pasv_bad=False)
    report["run"]["id"] = "EXAMPLE-DNS-20261209"
    report["target"]["host"] = "ftp.school.example"
    report["target"]["sanitized_url"] = "ftp://ftp.school.example:2121/"
    report["dns"] = {
        "host": "ftp.school.example",
        "is_ip": False,
        "system_v4": ["203.0.113.10"],
        "system_v6": [],
        "system_error": "",
        "system_v4_error": "",
        "system_v6_error": "没有可用的 IPv6 地址",
        "system_elapsed_ms": 28,
        "public": [
            {"server": "223.5.5.5", "qtype": "A", "addresses": ["198.51.100.20"],
             "cname": ["ftp-cdn.school.example"], "rcode": 0, "rcode_text": "NOERROR",
             "elapsed_ms": 12, "error": "", "truncated": False},
            {"server": "119.29.29.29", "qtype": "A", "addresses": ["198.51.100.21"],
             "cname": [], "rcode": 0, "rcode_text": "NOERROR",
             "elapsed_ms": 30, "error": "", "truncated": False},
            {"server": "223.5.5.5", "qtype": "AAAA", "addresses": [], "cname": [],
             "rcode": 0, "rcode_text": "NOERROR", "elapsed_ms": 8, "error": "",
             "truncated": False},
            {"server": "119.29.29.29", "qtype": "AAAA", "addresses": [], "cname": [],
             "rcode": 0, "rcode_text": "NOERROR", "elapsed_ms": 9, "error": "",
             "truncated": False},
        ],
        "nslookup_raw": "服务器:  school-dns\nAddress:  192.168.1.1\n\n名称: ftp.school.example\nAddress: 203.0.113.10",
        "nslookup_error": "",
        "divergent": True,
        "resolution_failed": False,
        "notes": ["系统 DNS 与公共 DNS 返回不同 IPv4；CDN 多出口也会造成差异，需结合 TCP 结果判断。"],
        "collected_at": FIXED_TIME,
        "public_v4": ["198.51.100.20", "198.51.100.21"],
        "public_v6": [],
        "public_ok_count": 2,
    }
    report["selected_peer_ip"] = "203.0.113.10"
    # 把 DNS 步骤改成“分流观察”并补一条 TCP 交叉验证。
    for s in report["steps"]:
        if s["id"] == "L2_DNS":
            s["status"] = "warn"
            s["summary"] = ("系统 IPv4=203.0.113.10；公共 DNS IPv4=198.51.100.20/198.51.100.21；"
                            "两套解析结果不同。")
            s["details"]["divergent"] = True
            s["details"]["system_v4"] = ["203.0.113.10"]
            s["details"]["public_v4"] = ["198.51.100.20", "198.51.100.21"]
        if s["id"] == "L3_TCP":
            s["summary"] = "系统解析地址 203.0.113.10:2121 可连接"
    report["root_causes"] = [{
        "id": "dns_divergent",
        "title": "DNS 分流/缓存：系统 DNS 与公共 DNS 返回不同地址",
        "confidence": 0.52,
        "confidence_percent": 52,
        "level": "中",
        "evidence": [
            "系统 DNS：203.0.113.10",
            "公共 DNS：198.51.100.20 / 198.51.100.21",
            "本次连接使用系统解析地址，FTP 测试成功；另一出口可能解析到不同地址。",
        ],
        "explanation": "同一域名在不同 DNS/出口得到不同 IP，常见于校园网 DNS 分流、CDN 多出口或本地缓存。",
        "suggestions": [
            "用 nslookup 分别查询学校 DNS 和公共 DNS，记录 A/AAAA 结果。",
            "故障时先保存快照，恢复后再保存并 diff；确认 DNS 服务器/解析结果是否变化。",
            "A 级：故障时执行 ipconfig /flushdns 后复测；若只在学校 WiFi 复现，把本报告交给网络管理员。",
        ],
        "auto_fixable": True,
    }]
    report["summary"]["overall"] = "degraded"
    report["summary"]["root_cause_top"] = report["root_causes"][0]
    report["summary"]["headline"] = (
        "连接测试本身成功，但系统 DNS 与公共 DNS 返回不同地址，存在 DNS 分流/缓存风险；"
        "这不等于当前连接一定失败。")
    report["summary"]["next_actions"] = [
        "故障时保存快照，恢复后再保存并 diff DNS 服务器与解析结果。",
        "换手机热点对照；若热点也解析到不同地址，倾向 CDN/分流而非单机 DNS。",
    ]
    save_report("03_dns_split", report, "【示例·DNS】")


def main():
    EXAMPLES.mkdir(parents=True, exist_ok=True)
    make_normal()
    make_pasv_failure()
    make_dns_split()


if __name__ == "__main__":
    main()
