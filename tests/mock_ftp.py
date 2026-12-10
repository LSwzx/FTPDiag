"""本地模拟 FTP 服务器，用于离线测试中文编码、PASV 与上传删除。

只用于测试，不参与打包。
"""

from __future__ import annotations

import os
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class MockConfig:
    username: str = "数学"
    password: str = "p@ss,字"
    accept_utf8: bool = True
    accept_gbk: bool = False
    advertised_ip: str = "127.0.0.1"
    advertise_mlsd: bool = True
    advertise_epsv: bool = True
    files: dict = field(default_factory=lambda: {"hello.txt": b"hello-ftpdiag"})
    upload_permission: bool = True
    delete_works: bool = True
    allow_anonymous: bool = False
    auth_tls: bool = False
    always_331_user: bool = False


class MockFTPServer:
    def __init__(self, config: Optional[MockConfig] = None):
        self.config = config or MockConfig()
        self.control = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.control.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.control.bind(("127.0.0.1", 0))
        self.control.listen(20)
        self.port = self.control.getsockname()[1]
        self._stop = threading.Event()
        self._threads: List[threading.Thread] = []
        self.uploaded: List[str] = []
        self.deleted: List[str] = []
        self.commands: List[str] = []
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)

    def start(self):
        self._accept_thread.start()
        return self

    def stop(self):
        self._stop.set()
        try:
            self.control.close()
        except Exception:
            pass
        for t in self._threads:
            t.join(timeout=1.0)

    def __enter__(self):
        return self.start()

    def __exit__(self, *args):
        self.stop()

    def _accept_loop(self):
        while not self._stop.is_set():
            try:
                conn, addr = self.control.accept()
            except OSError:
                break
            t = threading.Thread(target=self._handle, args=(conn, addr), daemon=True)
            t.start()
            self._threads.append(t)

    def _send(self, conn, text: str):
        conn.sendall((text + "\r\n").encode("utf-8", "replace"))

    def _handle(self, conn, addr):
        conn.settimeout(10.0)
        self._send(conn, "220 Mock FTP ready")
        buf = b""
        logged_in = False
        user_ok = False
        active_target = None
        data_listener = None
        data_port = 0
        try:
            while not self._stop.is_set():
                while b"\n" not in buf:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    buf += chunk
                line, buf = buf.split(b"\n", 1)
                line = line.rstrip(b"\r")
                if not line:
                    continue
                try:
                    cmd_b, arg = line.split(b" ", 1)
                except ValueError:
                    cmd_b, arg = line, b""
                cmd = cmd_b.decode("ascii", "ignore").upper()
                self.commands.append(cmd)
                if cmd == "AUTH":
                    if self.config.auth_tls:
                        self._send(conn, "234 AUTH TLS OK")
                    else:
                        self._send(conn, "500 AUTH not supported")
                elif cmd == "FEAT":
                    feats = ["211-Features:", " SIZE", " UTF8"]
                    if self.config.advertise_mlsd:
                        feats.append(" MLSD")
                    if self.config.advertise_epsv:
                        feats.append(" EPSV")
                    feats.append("211 End")
                    for f in feats:
                        self._send(conn, f)
                elif cmd == "OPTS":
                    self._send(conn, "200 UTF8 set")
                elif cmd == "USER":
                    logged_in = False
                    user_ok = False
                    if arg == b"anonymous" and self.config.allow_anonymous:
                        user_ok = True
                        self._send(conn, "331 Anonymous OK")
                    elif self.config.accept_utf8 and arg == self.config.username.encode("utf-8"):
                        user_ok = True
                        self._send(conn, "331 Password required")
                    elif self.config.accept_gbk and arg == self.config.username.encode("gbk"):
                        user_ok = True
                        self._send(conn, "331 Password required")
                    elif self.config.always_331_user:
                        user_ok = False
                        self._send(conn, "331 Password required")
                    else:
                        self._send(conn, "530 Login incorrect")
                elif cmd == "PASS":
                    if user_ok and (
                        arg == self.config.password.encode("utf-8") or
                        arg == self.config.password.encode("gbk")
                    ):
                        logged_in = True
                        self._send(conn, "230 Logged in")
                    elif user_ok:
                        self._send(conn, "530 Login incorrect")
                    else:
                        self._send(conn, "530 Please login with USER")
                elif cmd == "PWD":
                    self._send(conn, '257 "/" is current directory')
                elif cmd == "TYPE":
                    self._send(conn, "200 Type set")
                elif cmd == "SYST":
                    self._send(conn, "215 UNIX Type: L8")
                elif cmd in ("PASV", "EPSV"):
                    if not logged_in:
                        self._send(conn, "530 Not logged in")
                        continue
                    if cmd == "EPSV" and not self.config.advertise_epsv:
                        self._send(conn, "500 EPSV not supported")
                        continue
                    if data_listener:
                        try:
                            data_listener.close()
                        except Exception:
                            pass
                    data_listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    data_listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    data_listener.bind(("127.0.0.1", 0))
                    data_listener.listen(1)
                    data_listener.settimeout(3.0)
                    data_port = data_listener.getsockname()[1]
                    if cmd == "PASV":
                        ip = self.config.advertised_ip
                        nums = ip.split(".") + [str(data_port // 256), str(data_port % 256)]
                        self._send(conn, "227 Entering Passive Mode ({})".format(",".join(nums)))
                    else:
                        self._send(conn, "229 Entering Extended Passive Mode (|||{}|)".format(data_port))
                elif cmd in ("LIST", "MLSD"):
                    if not logged_in:
                        self._send(conn, "530 Not logged in")
                        continue
                    if active_target is not None:
                        target_addr = active_target
                        active_target = None
                        self._send(conn, "150 Opening active data connection")
                        try:
                            data_conn = socket.create_connection(target_addr, timeout=3.0)
                            if cmd == "MLSD":
                                payload = "".join(
                                    "type=file;size={};modify=20250101000000; {}\r\n".format(len(v), k)
                                    for k, v in self.config.files.items())
                            else:
                                payload = "".join(
                                    "-rw-r--r-- 1 owner group {} Jan 01 2025 {}\r\n".format(len(v), k)
                                    for k, v in self.config.files.items())
                            data_conn.sendall(payload.encode("utf-8"))
                            data_conn.close()
                            self._send(conn, "226 Transfer complete")
                        except Exception:
                            self._send(conn, "425 Can't open data connection")
                        continue
                    if not data_listener:
                        self._send(conn, "425 Use PASV first")
                        continue
                    self._send(conn, "150 Opening data connection")
                    try:
                        data_conn, _ = data_listener.accept()
                    except socket.timeout:
                        self._send(conn, "425 No data connection")
                        try:
                            data_listener.close()
                        except Exception:
                            pass
                        data_listener = None
                        continue
                    try:
                        if cmd == "MLSD":
                            payload = "".join(
                                "type=file;size={};modify=20250101000000; {}\r\n".format(len(v), k)
                                for k, v in self.config.files.items())
                        else:
                            payload = "".join(
                                "-rw-r--r-- 1 owner group {} Jan 01 2025 {}\r\n".format(len(v), k)
                                for k, v in self.config.files.items())
                        data_conn.sendall(payload.encode("utf-8"))
                    finally:
                        try:
                            data_conn.close()
                        except Exception:
                            pass
                        try:
                            data_listener.close()
                        except Exception:
                            pass
                        data_listener = None
                    self._send(conn, "226 Transfer complete")
                elif cmd == "RETR":
                    name = arg.decode("utf-8", "replace")
                    if not logged_in:
                        self._send(conn, "530 Not logged in")
                        continue
                    if not data_listener:
                        self._send(conn, "425 Use PASV first")
                        continue
                    if name not in self.config.files:
                        self._send(conn, "550 File not found")
                        try:
                            data_listener.close()
                        except Exception:
                            pass
                        data_listener = None
                        continue
                    self._send(conn, "150 Opening data connection")
                    try:
                        data_conn, _ = data_listener.accept()
                        data_conn.sendall(self.config.files[name])
                        data_conn.close()
                    except Exception:
                        self._send(conn, "426 Data connection error")
                        continue
                    finally:
                        try:
                            data_listener.close()
                        except Exception:
                            pass
                        data_listener = None
                    self._send(conn, "226 Transfer complete")
                elif cmd == "STOR":
                    name = arg.decode("utf-8", "replace")
                    if not logged_in:
                        self._send(conn, "530 Not logged in")
                        continue
                    if not self.config.upload_permission:
                        self._send(conn, "550 Permission denied")
                        if data_listener:
                            data_listener.close()
                            data_listener = None
                        continue
                    if not data_listener:
                        self._send(conn, "425 Use PASV first")
                        continue
                    self._send(conn, "150 Ok to send data")
                    try:
                        data_conn, _ = data_listener.accept()
                        payload = b""
                        while True:
                            c = data_conn.recv(4096)
                            if not c:
                                break
                            payload += c
                        data_conn.close()
                        self.config.files[name] = payload
                        self.uploaded.append(name)
                        self._send(conn, "226 Transfer complete")
                    except Exception as exc:
                        self._send(conn, "426 Data connection error")
                    finally:
                        try:
                            data_listener.close()
                        except Exception:
                            pass
                        data_listener = None
                elif cmd == "SIZE":
                    name = arg.decode("utf-8", "replace")
                    if name in self.config.files:
                        self._send(conn, "213 {}".format(len(self.config.files[name])))
                    else:
                        self._send(conn, "550 File not found")
                elif cmd == "DELE":
                    name = arg.decode("utf-8", "replace")
                    if self.config.delete_works:
                        self.config.files.pop(name, None)
                        self.deleted.append(name)
                        self._send(conn, "250 Deleted")
                    else:
                        self._send(conn, "550 Delete denied")
                elif cmd == "ABOR":
                    if data_listener:
                        try:
                            data_listener.close()
                        except Exception:
                            pass
                        data_listener = None
                    self._send(conn, "225 ABOR OK")
                elif cmd == "PORT":
                    if not logged_in:
                        self._send(conn, "530 Not logged in")
                        continue
                    try:
                        nums = [int(x) for x in arg.decode("ascii").split(",")]
                        ip = ".".join(str(x) for x in nums[:4])
                        p = nums[4] * 256 + nums[5]
                        active_target = (ip, p)
                        self._send(conn, "200 PORT command successful")
                    except Exception:
                        self._send(conn, "501 Invalid PORT")
                elif cmd == "QUIT":
                    self._send(conn, "221 Bye")
                    return
                else:
                    self._send(conn, "500 Unknown command")
        except (socket.timeout, ConnectionError, OSError):
            pass
        finally:
            if data_listener:
                try:
                    data_listener.close()
                except Exception:
                    pass
            try:
                conn.close()
            except Exception:
                pass


if __name__ == "__main__":
    srv = MockFTPServer(MockConfig()).start()
    print("Mock FTP on 127.0.0.1:{}".format(srv.port))
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        srv.stop()
