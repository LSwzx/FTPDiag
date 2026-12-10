"""控制台交互与 Windows 弹窗确认。"""

from __future__ import annotations

import getpass
import os
import sys
from typing import List, Optional

from .config import AUTHOR
from .diagnostics import DiagnosticUI
from .models import Target
from .util import console_prepare, is_admin, short_text


def _gui_disabled() -> bool:
    return os.environ.get("FTPDIAG_NO_GUI", "").strip().lower() in ("1", "true", "yes")


def _win32_yes_no(title: str, message: str, default: bool = False) -> Optional[bool]:
    if os.name != "nt":
        return None
    try:
        import ctypes
        # MB_YESNO=0x04, MB_ICONQUESTION=0x20, MB_TOPMOST=0x40000, MB_SETFOREGROUND=0x10000
        # MB_DEFBUTTON1=0x00, MB_DEFBUTTON2=0x100
        flags = 0x04 | 0x20 | 0x40000 | 0x10000 | (0x00 if default else 0x100)
        res = ctypes.windll.user32.MessageBoxW(None, message, title, flags)
        return res == 6  # IDYES
    except Exception:
        return None


def _win32_alert(title: str, message: str) -> bool:
    if os.name != "nt":
        return False
    try:
        import ctypes
        # MB_OK=0x00, MB_ICONWARNING=0x30, MB_TOPMOST=0x40000, MB_SETFOREGROUND=0x10000
        flags = 0x00 | 0x30 | 0x40000 | 0x10000
        ctypes.windll.user32.MessageBoxW(None, message, title, flags)
        return True
    except Exception:
        return False


def ask_yes_no(title: str, message: str, default: bool = False) -> bool:
    """优先使用 Windows 原生弹窗（Tk 或 Win32 MessageBoxW）；不可用时退回控制台。"""
    if not _gui_disabled():
        try:
            import tkinter as tk
            from tkinter import messagebox
            root = tk.Tk()
            root.withdraw()
            try:
                root.attributes("-topmost", True)
            except Exception:
                pass
            result = messagebox.askyesno(title, message, parent=root)
            root.destroy()
            return bool(result)
        except Exception:
            win_res = _win32_yes_no(title, message, default=default)
            if win_res is not None:
                return win_res
    suffix = " [Y/n]" if default else " [y/N]"
    try:
        ans = input(title + "\n" + message + "\n" + suffix + " ").strip().lower()
    except EOFError:
        return default
    if not ans:
        return default
    return ans in ("y", "yes", "是", "确认", "1")


def show_admin_required(message: str = "") -> None:
    """无管理员权限时显示一个“执行”按钮置灰的窗口。"""
    text = message or "此操作会修改系统网络状态，需要管理员权限。"
    text += "\n\n请关闭本程序，右键 FTPDiag.exe，选择“以管理员身份运行”。"
    if not _gui_disabled():
        try:
            import tkinter as tk
            root = tk.Tk()
            root.title("需要管理员权限 - FTPDiag by {}".format(AUTHOR))
            root.geometry("540x250")
            root.resizable(False, False)
            try:
                root.attributes("-topmost", True)
            except Exception:
                pass
            frame = tk.Frame(root, padx=18, pady=16)
            frame.pack(fill="both", expand=True)
            tk.Label(frame, text="B 级修复需要管理员权限", font=("Microsoft YaHei UI", 13, "bold"),
                     fg="#b00020", anchor="w").pack(fill="x")
            tk.Label(frame, text=text, justify="left", wraplength=490,
                     font=("Microsoft YaHei UI", 10), anchor="w").pack(fill="x", pady=(12, 14))
            tk.Label(frame, text="FTPDiag by {} (github.com/{})".format(AUTHOR, AUTHOR),
                     font=("Microsoft YaHei UI", 8), fg="#666666", anchor="w").pack(fill="x", pady=(0, 6))
            btns = tk.Frame(frame)
            btns.pack(fill="x", side="bottom")
            disabled = tk.Button(btns, text="执行（需要管理员）", state="disabled", width=20)
            disabled.pack(side="left")
            tk.Button(btns, text="关闭", width=12, command=root.destroy).pack(side="right")
            root.mainloop()
            return
        except Exception:
            if _win32_alert(
                "需要管理员权限 - FTPDiag by {}".format(AUTHOR),
                "B 级修复需要管理员权限（执行入口已禁用）。\n\n" + text,
            ):
                return
    print("\n[需要管理员] " + text + "\n")


def ask_text(prompt: str, default: str = "") -> str:
    suffix = " [{}]".format(default) if default else ""
    try:
        val = input("{}{}: ".format(prompt, suffix)).strip()
    except EOFError:
        return default
    return val or default


def read_password(anonymous: bool = False) -> str:
    if anonymous:
        return ""
    try:
        # getpass 在 Windows 上走 msvcrt，不回显；密码不进入命令行/历史。
        return getpass.getpass("密码（输入不回显，报告/日志中为 ******）: ")
    except (EOFError, KeyboardInterrupt):
        return ""
    except Exception:
        try:
            return input("密码（输入不回显不可用，请直接输入）: ")
        except EOFError:
            return ""


class ConsoleUI(DiagnosticUI):
    def __init__(self):
        console_prepare()
        self.verbose = True

    def progress(self, message: str) -> None:
        print("\n[*] " + message, flush=True)

    def detail(self, message: str) -> None:
        if self.verbose:
            print("    " + message, flush=True)

    def warn(self, message: str) -> None:
        print("\n[!] " + message, flush=True)

    def confirm_upload(self, target: Target, filename: str) -> bool:
        msg = (
            "将向 FTP 上传一个临时测试文件，并在上传成功后立即删除。\n\n"
            "目标：{}\n"
            "文件名：{}\n"
            "内容：约 2 KB 的随机测试数据\n\n"
            "安全承诺：\n"
            "• 只使用这个新文件名，绝不覆盖已有文件（STOR 前会检查 SIZE）\n"
            "• 上传成功后立即发送 DELE\n"
            "• 删除失败会在报告中用【严重】标出\n\n"
            "是否继续？"
        ).format(target.sanitized_url(), filename)
        return ask_yes_no("上传测试确认 - FTPDiag by {}".format(AUTHOR), msg, default=False)

    def confirm_b_action(self, title: str, message: str) -> bool:
        return ask_yes_no("B 级系统修复确认 - {} (FTPDiag by {})".format(title, AUTHOR),
                          message + "\n\n未点击“是”不会执行任何系统修改。",
                          default=False)

    def choose_wifi_profile(self, profiles: List[str], current: str = "") -> str:
        print("\n可用的 WiFi 配置文件：")
        for i, p in enumerate(profiles, 1):
            mark = "（当前）" if p == current else ""
            print("  {}. {}{}".format(i, p, mark))
        try:
            raw = input("选择要连接的 WiFi 编号（回车取消）: ").strip()
        except EOFError:
            return ""
        if not raw.isdigit():
            return ""
        idx = int(raw) - 1
        return profiles[idx] if 0 <= idx < len(profiles) else ""

    def permission_denied(self, message: str) -> None:
        show_admin_required(message)


class SilentUI(DiagnosticUI):
    """自动化测试用：不弹窗，不询问。"""

    def __init__(self, upload: bool = False):
        self.upload = upload
        self.messages: List[str] = []

    def progress(self, message: str) -> None:
        self.messages.append(message)

    def detail(self, message: str) -> None:
        self.messages.append(message)

    def warn(self, message: str) -> None:
        self.messages.append(message)

    def confirm_upload(self, target: Target, filename: str) -> bool:
        return self.upload

    def confirm_b_action(self, title: str, message: str) -> bool:
        return False

    def choose_wifi_profile(self, profiles: List[str], current: str = "") -> str:
        return ""
