from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ftpdiag.ftpclient import FTPClient, choose_download_entry, parse_listing, parse_pasv
from ftpdiag.logbook import ProtocolLog
from ftpdiag.redact import Redactor
from tests.mock_ftp import MockConfig, MockFTPServer


class FTPClientTests(unittest.TestCase):
    def make_client(self, server, timeout=1.0):
        red = Redactor(username="数学", password="p@ss,字")
        log = ProtocolLog(red, "ftp://127.0.0.1")
        client = FTPClient("127.0.0.1", server.port, timeout=timeout, log=log, redactor=red,
                           connect_ip="127.0.0.1")
        client.connect()
        return client, log

    def test_parse_pasv(self):
        self.assertEqual(parse_pasv("227 Entering Passive Mode (192,168,1,2,10,20)"),
                         ("192.168.1.2", 10 * 256 + 20))
        with self.assertRaises(ValueError):
            parse_pasv("227 no numbers")

    def test_utf8_login_list_download_upload(self):
        with MockFTPServer(MockConfig(accept_utf8=True, accept_gbk=False)) as server:
            client, log = self.make_client(server)
            try:
                login = client.authenticate("数学", "p@ss,字")
                self.assertTrue(login.success, login.message)
                self.assertEqual(login.encoding, "utf-8")
                listing = client.list_directory()
                self.assertTrue(listing.success, listing.error)
                entry = choose_download_entry(listing.entries)
                self.assertIsNotNone(entry)
                self.assertEqual(entry.name, "hello.txt")
                dl = client.download(entry.name, expected_size=entry.size)
                self.assertTrue(dl.success, dl.error)
                self.assertEqual(dl.integrity, "大小一致（13 字节）")
                with self.assertRaises(PermissionError):
                    client.upload_test("x.tmp", b"x", consent=False)
                up = client.upload_test("ftpdiag_test_1.tmp", b"hello", consent=True)
                self.assertTrue(up.success, up.error)
                self.assertTrue(up.delete_ok, up.delete_error)
                self.assertIn("ftpdiag_test_1.tmp", server.uploaded)
                self.assertIn("ftpdiag_test_1.tmp", server.deleted)
                text = log.to_text()
                self.assertGreater(len(log), 5)
                self.assertIn(">>> PASS ******", text)
                self.assertIn("<<< 230", text)
                self.assertIn("LSwzx", text)
                self.assertNotIn("p@ss,字", text)
                self.assertNotIn("数学", text)
            finally:
                client.close()

    def test_gbk_login(self):
        with MockFTPServer(MockConfig(accept_utf8=False, accept_gbk=True)) as server:
            client, _ = self.make_client(server)
            try:
                login = client.authenticate("数学", "p@ss,字")
                self.assertTrue(login.success, login.message)
                self.assertEqual(login.encoding, "gbk")
                attempts = {a.encoding: a.user_code for a in login.attempts}
                self.assertEqual(attempts.get("UTF-8"), 530)
                self.assertEqual(attempts.get("GBK"), 331)
            finally:
                client.close()

    def test_bad_password_is_distinguished(self):
        with MockFTPServer(MockConfig(accept_utf8=True)) as server:
            client, _ = self.make_client(server)
            try:
                login = client.authenticate("数学", "wrong")
                self.assertFalse(login.success)
                self.assertEqual(login.error_kind, "bad_password", login.message)
                self.assertEqual(login.dummy_user_code, 530)
            finally:
                client.close()

    def test_pasv_bad_ip_forced_peer(self):
        cfg = MockConfig(accept_utf8=True, advertised_ip="10.255.255.1")
        with MockFTPServer(cfg) as server:
            client, _ = self.make_client(server, timeout=0.7)
            try:
                login = client.authenticate("数学", "p@ss,字")
                self.assertTrue(login.success)
                bad = client.list_directory()
                self.assertFalse(bad.success)
                self.assertIsNotNone(bad.passive)
                self.assertEqual(bad.passive.returned_ip, "10.255.255.1")
                good = client.list_directory(force_peer=True)
                self.assertTrue(good.success, good.error)
                self.assertGreaterEqual(len(good.entries), 1)
            finally:
                client.close()

    def test_gbk_login_when_server_always_returns_331(self):
        cfg = MockConfig(accept_utf8=False, accept_gbk=True, always_331_user=True)
        with MockFTPServer(cfg) as server:
            client, _ = self.make_client(server)
            try:
                login = client.authenticate("数学", "p@ss,字")
                self.assertTrue(login.success, login.message)
                self.assertEqual(login.encoding, "gbk")
                self.assertEqual(login.dummy_user_code, 331)
                by_enc = {a.encoding: a for a in login.attempts}
                self.assertEqual(by_enc["UTF-8"].user_code, 331)
                self.assertEqual(by_enc["UTF-8"].pass_code, 530)
                self.assertEqual(by_enc["GBK"].user_code, 331)
                self.assertEqual(by_enc["GBK"].pass_code, 230)
            finally:
                client.close()

    def test_active_port_rfc959(self):
        with MockFTPServer(MockConfig(accept_utf8=True)) as server:
            client, _ = self.make_client(server, timeout=2.0)
            try:
                login = client.authenticate("数学", "p@ss,字")
                self.assertTrue(login.success)
                res = client.active_list_test(timeout=2.0)
                self.assertTrue(res["tested"])
                self.assertTrue(res["accepted"], res)
                self.assertTrue(res["success"], res)
                self.assertGreater(res["data_bytes"], 0)
            finally:
                client.close()

    def test_listing_parser(self):
        text = ("type=file;size=5;modify=20250101000000; a.txt\r\n"
                "type=dir;modify=20250101000000; sub\r\n")
        entries = parse_listing(text)
        self.assertEqual(entries[0].name, "a.txt")
        self.assertEqual(entries[0].size, 5)
        self.assertTrue(entries[1].is_dir)
        unix = parse_listing("-rw-r--r-- 1 o g 12 Jan 01 2025 hello world.txt\r\n")
        self.assertEqual(unix[0].name, "hello world.txt")


if __name__ == "__main__":
    unittest.main()
