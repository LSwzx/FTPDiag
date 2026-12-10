from __future__ import annotations

import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ftpdiag.diagnostics import DiagnosticOptions, DiagnosticRunner
from ftpdiag.models import parse_target
from ftpdiag.reporting import build_report_text
from ftpdiag.winenv import (
    Adapter,
    CommandResult,
    EnvironmentInfo,
    ProxyInfo,
    Route,
    WifiInfo,
)
from tests.mock_ftp import MockConfig, MockFTPServer


def fake_env():
    return EnvironmentInfo(
        collected_at="2026-12-09T17:00:00+08:00",
        admin=False,
        windows={"product": "Windows 10 Pro", "version": "10.0.19045",
                 "machine": "AMD64"},
        hostname="TEST-SCHOOL-PC",
        windows_user="student",
        adapters=[Adapter(name="WLAN", description="Intel Wi-Fi", ipv4=["192.168.1.20"],
                          gateways=["192.168.1.1"], dns=["192.168.1.1"], is_wifi=True)],
        default_routes=[Route("0.0.0.0", "0.0.0.0", "192.168.1.1",
                              "192.168.1.20", "25", "IPv4", "WLAN")],
        all_routes=[],
        wifi=WifiInfo(service_available=True, state="已连接", ssid="SchoolWiFi",
                      authentication="WPA2-个人", signal="80%"),
        wifi_profiles=["SchoolWiFi"],
        proxies=ProxyInfo(),
        dns_servers=["192.168.1.1"],
        commands={"ipconfig": CommandResult(
            command="ipconfig /all", returncode=0,
            stdout="Windows IP 配置\n\n无线局域网适配器 WLAN:\n   IPv4 地址 . . . : 192.168.1.20\n"
        )},
        boot_time="2026-12-09T16:00:00+08:00",
        timezone_name="中国标准时间",
        timezone_offset="+0800",
        w32time="",
    )


class DiagnosticTests(unittest.TestCase):
    def run_with(self, server, upload_mode="never", auto_repair=True):
        target = parse_target("127.0.0.1", username="数学", timeout=1.0)
        target.port = server.port
        options = DiagnosticOptions(
            timeout=0.8, upload_mode=upload_mode, auto_repair=auto_repair,
            do_active=False, do_tls=False, collect_snapshots=False, retry_count=1)
        runner = DiagnosticRunner(target, "p@ss,字", options=options)
        with mock.patch("ftpdiag.diagnostics.collect_environment", return_value=fake_env()):
            report = runner.run()
        return runner, report

    def test_pasv_nat_auto_repair(self):
        cfg = MockConfig(accept_utf8=True, advertised_ip="10.255.255.1")
        with MockFTPServer(cfg) as server:
            runner, report = self.run_with(server)
        try:
            self.assertTrue(report["summary"]["login_ok"])
            self.assertTrue(report["summary"]["listing_ok"])
            self.assertTrue(report["summary"]["force_peer_used"])
            self.assertEqual(report["summary"]["overall"], "degraded")
            ids = [r["id"] for r in report["repairs"]]
            self.assertIn("A-FORCE-PASV", ids)
            self.assertTrue(any(c["id"] == "pasv_nat_mismatch"
                                for c in report["root_causes"]))
            self.assertGreaterEqual(report["root_causes"][0]["confidence"], 0.9)
            text = build_report_text(report)
            self.assertIn("根因候选", text)
            self.assertIn("强制使用控制连接对端 IP", text)
            self.assertIn("LSwzx", text)
            self.assertEqual(report["app"]["author"], "LSwzx")
            dump = json.dumps(report, ensure_ascii=False) + text
            self.assertNotIn("p@ss,字", dump)
            self.assertNotIn("数学", dump)
        finally:
            runner._close_client()

    def test_upload_consent_and_delete(self):
        with MockFTPServer(MockConfig(accept_utf8=True)) as server:
            runner, report = self.run_with(server, upload_mode="always", auto_repair=False)
        try:
            up = report["transfers"]["upload"]
            self.assertIsNotNone(up)
            self.assertTrue(up["success"], up)
            self.assertTrue(up["delete_ok"], up)
            self.assertGreaterEqual(up["bytes_count"], 2048)
            self.assertIn("ftpdiag_test_", up["filename"])
            self.assertIn(up["filename"], server.deleted)
            self.assertNotIn("p@ss,字", build_report_text(report))
        finally:
            runner._close_client()

    def test_upload_permission_is_not_connection_failure(self):
        cfg = MockConfig(accept_utf8=True, upload_permission=False)
        with MockFTPServer(cfg) as server:
            runner, report = self.run_with(server, upload_mode="always", auto_repair=False)
        try:
            up = report["transfers"]["upload"]
            self.assertTrue(up["permission_denied"])
            self.assertEqual(report["summary"]["overall"], "ok")
            self.assertTrue(any(c["id"] == "no_write_permission"
                                for c in report["root_causes"]))
        finally:
            runner._close_client()

    def test_dns_failure_triggers_a_level_address_fallback(self):
        from ftpdiag.dnsprobe import DnsAnswer, DnsProbeResult
        with MockFTPServer(MockConfig(accept_utf8=True)) as server:
            target = parse_target("ftp.school.test", username="数学", timeout=1.0)
            target.port = server.port
            options = DiagnosticOptions(
                timeout=0.8, upload_mode="never", auto_repair=True,
                do_active=False, do_tls=False, collect_snapshots=False, retry_count=1)
            runner = DiagnosticRunner(target, "p@ss,字", options=options)
            fake_dns = DnsProbeResult(
                host="ftp.school.test",
                is_ip=False,
                system_v4=[],
                system_v6=[],
                system_error="DNS 解析失败",
                resolution_failed=True,
                public=[DnsAnswer(server="223.5.5.5", qtype="A", addresses=["127.0.0.1"], rcode=0, rcode_text="NOERROR")],
            )
            with mock.patch("ftpdiag.diagnostics.collect_environment", return_value=fake_env()), \
                 mock.patch("ftpdiag.diagnostics.probe_dns", return_value=fake_dns), \
                 mock.patch("ftpdiag.diagnostics.run_command", return_value=CommandResult(command="ipconfig /flushdns", returncode=0)):
                report = runner.run()
            try:
                ids = [r["id"] for r in report["repairs"]]
                self.assertIn("A-FLUSHDNS", ids)
                self.assertIn("A-ADDR-FALLBACK", ids)
                self.assertTrue(report["summary"]["login_ok"])
                self.assertTrue(report["summary"]["listing_ok"])
            finally:
                runner._close_client()


if __name__ == "__main__":
    unittest.main()
