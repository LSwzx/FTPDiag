from __future__ import annotations

import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ftpdiag.dnsprobe import build_query, parse_response


class DNSTests(unittest.TestCase):
    def test_parse_a_response(self):
        qid = 0x1234
        query = build_query("ftp.example.edu", 1, qid)
        # 问题段 + 一个 A 记录（不压缩名称，便于构造）。
        question = query[12:]
        answer_name = b"\x03ftp\x07example\x03edu\x00"
        answer = struct.pack("!HHIH", 1, 1, 60, 4) + bytes([203, 0, 113, 9])
        packet = struct.pack("!HHHHHH", qid, 0x8180, 1, 1, 0, 0) + question + answer_name + answer
        parsed = parse_response(packet, qid)
        self.assertEqual(parsed["rcode"], 0)
        self.assertEqual(parsed["addresses"], ["203.0.113.9"])

    def test_id_mismatch_rejected(self):
        packet = struct.pack("!HHHHHH", 1, 0x8180, 0, 0, 0, 0)
        with self.assertRaises(ValueError):
            parse_response(packet, 2)


if __name__ == "__main__":
    unittest.main()
