from __future__ import annotations

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ftpdiag.models import parse_target, TargetError
from ftpdiag.redact import Redactor
from ftpdiag.ftpclient import parse_listing


class ModelRedactTests(unittest.TestCase):
    def test_target_url_and_password_not_exposed(self):
        t = parse_target("ftp://数学:secret@1.2.3.4:2121", timeout=15)
        self.assertEqual(t.host, "1.2.3.4")
        self.assertEqual(t.port, 2121)
        self.assertEqual(t.username, "数学")
        self.assertTrue(t.had_url_password)
        d = json.dumps(t.to_dict(), ensure_ascii=False)
        self.assertNotIn("secret", d)
        self.assertNotIn("数学", d)
        self.assertIn("数***", d)
        self.assertEqual(t.to_dict()["sanitized_url"], "ftp://1.2.3.4:2121/")

    def test_host_port_forms(self):
        t = parse_target("1.2.3.4 2121")
        self.assertEqual(t.host, "1.2.3.4")
        self.assertEqual(t.port, 2121)
        t = parse_target("[2001:db8::1]:2121")
        self.assertEqual(t.host, "2001:db8::1")
        self.assertEqual(t.port, 2121)
        with self.assertRaises(TargetError):
            parse_target("http://example.com")

    def test_redactor(self):
        r = Redactor(username="数学", password="p@ss,字",
                     hostname="SCHOOL-PC", windows_user="student")
        text = ("USER 数学 PASS p@ss,字\n"
                "http://alice:secret@proxy:8080\n"
                "ProxyServer: bob:topsecret@proxy2:8080\n"
                "HTTP_PROXY=carol:letmein@proxy3:8080\n"
                "C:\\Users\\student\\Desktop\n"
                "主机 SCHOOL-PC，密码：hunter2")
        out = r.redact(text)
        self.assertNotIn("数学", out)
        self.assertNotIn("p@ss,字", out)
        self.assertNotIn("secret", out)
        self.assertNotIn("topsecret", out)
        self.assertNotIn("letmein", out)
        self.assertNotIn("hunter2", out)
        self.assertNotIn("SCHOOL-PC", out)
        self.assertIn("<主机名>", out)
        self.assertIn("******", out)

    def test_password_like_pwd_command_is_not_redacted(self):
        r = Redactor(password="x")
        value = 'PWD=257 "/" is current directory'
        self.assertEqual(r.redact(value), value)

    def test_redactor_deep_preserves_dict_keys(self):
        r = Redactor(username="数学", password="id")
        data = {"id": "run_1", "nested": {"port": 21, "note": "my id is secret"}}
        out = r.deep(data)
        self.assertIn("id", out)
        self.assertEqual(out["nested"]["port"], 21)
        self.assertIn("******", out["nested"]["note"])


if __name__ == "__main__":
    unittest.main()
