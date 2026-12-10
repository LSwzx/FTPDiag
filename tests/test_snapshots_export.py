from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ftpdiag.config import sessions_dir, snapshots_dir
from ftpdiag.diagnostics import DiagnosticOptions, DiagnosticRunner
from ftpdiag.exporter import export_zip
from ftpdiag.models import parse_target
from ftpdiag.reporting import build_report_text
from ftpdiag.session import save_run
from ftpdiag.snapshots import diff_snapshots, make_snapshot, render_diff, save_snapshot
from ftpdiag.winenv import EnvironmentInfo
from tests.mock_ftp import MockConfig, MockFTPServer
from tests.test_diagnostics import fake_env


class SnapshotExportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="ftpdiag_test_")
        self.old_home = os.environ.get("FTPDIAG_HOME")
        os.environ["FTPDIAG_HOME"] = self.tmp.name

    def tearDown(self):
        if self.old_home is None:
            os.environ.pop("FTPDIAG_HOME", None)
        else:
            os.environ["FTPDIAG_HOME"] = self.old_home
        self.tmp.cleanup()

    def test_snapshot_diff(self):
        a = fake_env()
        sa = make_snapshot(a, "故障快照")
        b = fake_env()
        b.default_routes[0].gateway = "10.0.0.1"
        b.dns_servers = ["10.0.0.2"]
        b.wifi.ssid = "RecoveredWiFi"
        b.proxies.enabled = True
        b.proxies.proxy_server = "http://***:***@proxy:8080"
        sb = make_snapshot(b, "恢复快照")
        items = diff_snapshots(sa.to_dict(), sb.to_dict())
        areas = " ".join(i.area for i in items)
        self.assertIn("默认路由", areas)
        self.assertIn("DNS", areas)
        self.assertIn("WiFi", areas)
        text = render_diff(items, "故障快照", "恢复快照")
        self.assertIn("故障快照", text)
        self.assertIn("10.0.0.1", text)
        pa = save_snapshot(sa)
        pb = save_snapshot(sb)
        self.assertTrue(pa.exists())
        self.assertTrue(pb.exists())

    def test_export_zip_contains_report_and_gbk(self):
        cfg = MockConfig(accept_utf8=True)
        with MockFTPServer(cfg) as server:
            target = parse_target("127.0.0.1", username="数学", timeout=1.0)
            target.port = server.port
            opts = DiagnosticOptions(timeout=0.8, upload_mode="never",
                                     auto_repair=False, do_active=False,
                                     do_tls=False, collect_snapshots=True,
                                     retry_count=1)
            runner = DiagnosticRunner(target, "p@ss,字", options=opts)
            with mock.patch("ftpdiag.diagnostics.collect_environment",
                            return_value=fake_env()):
                # 为了不真正写全局快照，把保存函数替换成记录。
                with mock.patch("ftpdiag.diagnostics.save_snapshot",
                                side_effect=lambda s: Path(self.tmp.name) / (s.id + ".json")):
                    report = runner.run()
            session = save_run(runner)
            out = export_zip(session, str(Path(self.tmp.name) / "out"))
            self.assertTrue(out.exists())
            with zipfile.ZipFile(out) as zf:
                names = zf.namelist()
                self.assertIn("report.txt", names)
                self.assertIn("report_GBK.txt", names)
                self.assertIn("report.json", names)
                self.assertIn("ftp_raw.log", names)
                self.assertIn("GBK副本/report.txt", names)
                self.assertTrue(any(n.startswith("env/") for n in names))
                report_bytes = zf.read("report.txt")
                self.assertNotIn("p@ss,字".encode("utf-8"), report_bytes)
                self.assertNotIn("p@ss,字".encode("gbk"), report_bytes)
                gbk_bytes = zf.read("report_GBK.txt")
                self.assertTrue(gbk_bytes.decode("gbk").startswith("="))
                json_text = zf.read("report.json").decode("utf-8")
                self.assertNotIn("p@ss,字", json_text)
                self.assertNotIn("数学", json_text)
                self.assertIn("一句话结论", report_bytes.decode("utf-8-sig"))
        try:
            runner._close_client()
        except Exception:
            pass


if __name__ == "__main__":
    unittest.main()
