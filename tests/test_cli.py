from __future__ import annotations

import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ftpdiag.cli import main
from tests.mock_ftp import MockConfig, MockFTPServer
from tests.test_diagnostics import fake_env


class CLITests(unittest.TestCase):
    def test_check_cli_exports_zip(self):
        with tempfile.TemporaryDirectory(prefix="ftpdiag_cli_") as tmp:
            old_home = os.environ.get("FTPDIAG_HOME")
            os.environ["FTPDIAG_HOME"] = tmp
            try:
                with MockFTPServer(MockConfig(accept_utf8=True)) as server:
                    target = "127.0.0.1 {}".format(server.port)
                    dest = str(Path(tmp) / "out")
                    with mock.patch("ftpdiag.diagnostics.collect_environment",
                                    return_value=fake_env()), \
                         mock.patch("ftpdiag.cli.read_password", return_value="p@ss,字"):
                        rc = main([
                            "--no-gui", "check", "127.0.0.1", str(server.port),
                            "--user", "数学",
                            "--timeout", "0.8", "--no-upload", "--no-active",
                            "--no-tls", "--no-snapshots", "--no-repairs",
                            "--export", dest,
                        ])
                self.assertEqual(rc, 0)
                zips = list(Path(dest).glob("FTPDiag_日志_*.zip"))
                self.assertEqual(len(zips), 1)
                with zipfile.ZipFile(zips[0]) as zf:
                    names = zf.namelist()
                    self.assertIn("report.txt", names)
                    self.assertIn("report_GBK.txt", names)
                    self.assertIn("ftp_raw.log", names)
                    self.assertNotIn("GBK副本/report_GBK.txt", names)
                    self.assertTrue(zf.read("report_GBK.txt").decode("gbk").startswith("="))
                    raw_log = zf.read("ftp_raw.log").decode("utf-8-sig")
                    self.assertIn(">>> PASS ******", raw_log)
                    self.assertIn("<<< 230", raw_log)
                    self.assertIn("LSwzx", raw_log)
                    self.assertNotIn("p@ss,字", raw_log)
                    self.assertIn("LSwzx", zf.read("report.txt").decode("utf-8-sig"))
            finally:
                if old_home is None:
                    os.environ.pop("FTPDIAG_HOME", None)
                else:
                    os.environ["FTPDIAG_HOME"] = old_home


if __name__ == "__main__":
    unittest.main()
