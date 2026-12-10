"""一键导出脱敏日志 zip。"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
import zipfile
from pathlib import Path
from typing import Optional

from .config import APP_NAME, AUTHOR, AUTHOR_GITHUB, VERSION
from .reporting import build_report_text
from .session import resolve_session, session_report
from .util import desktop_dir, ensure_writable_dir, now, short_text


def default_zip_name() -> str:
    return "{}_日志_{}.zip".format(APP_NAME, now().strftime("%Y%m%d_%H%M%S"))


def _read_text(path: Path) -> str:
    for enc in ("utf-8-sig", "utf-8", "gbk"):
        try:
            return path.read_text(encoding=enc)
        except UnicodeDecodeError:
            continue
    return path.read_text(encoding="utf-8", errors="replace")


def _write_utf8(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8-sig")


def _write_gbk_mirror(root: Path) -> None:
    """为所有 .txt/.log 写 GBK 副本，防止旧版记事本乱码。"""
    gbk_root = root / "GBK副本"
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        if p.name in ("manifest.json", "report_GBK.txt") or "GBK副本" in p.parts:
            continue
        if p.suffix.lower() not in (".txt", ".log"):
            continue
        rel = p.relative_to(root)
        target = gbk_root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        text = _read_text(p)
        try:
            target.write_text(text, encoding="gbk", errors="replace")
        except Exception:
            target.write_text(text.encode("gbk", "replace").decode("gbk"),
                              encoding="gbk")


def _readme_text(session_id: str) -> str:
    return """FTPDiag 日志包
================

这是 FTPDiag 自检导出的脱敏日志，不包含网络上传内容。
运行编号：{sid}

直接看这份：
1. report.txt      人读版报告（UTF-8，带 BOM，Win10/11 记事本可直接打开）
2. report_GBK.txt  同一份报告的 GBK 副本，给旧版记事本/老系统用
3. report.json     原始结构化数据（UTF-8），供进一步分析
4. ftp_raw.log     FTP 命令与服务器原始响应；PASS 已打码
5. env/            ipconfig、route、WiFi、代理等原始输出
6. snapshots/      故障/恢复快照与 diff 文本
7. GBK副本/        所有 txt/log 的 GBK 副本

隐私说明：
- 密码在内存中使用，未写入磁盘，报告中为 ******。
- 用户名在报告中打码（只保留首字）。
- 代理 URL 中的用户名/密码已抹除。
- 报告不含密码、完整用户名或命令行密码。

建议：
- 先在 report.txt 顶部看“一句话结论”和“根因候选”。
- 若是偶发故障，故障发生时先保存快照，恢复后再保存并 diff。
- 把整个 zip 交给管理员；不需要额外安装软件。

程序版本：{ver}
作者署名：{author} ({github})
""".format(sid=session_id, ver=VERSION, author=AUTHOR, github=AUTHOR_GITHUB)


def export_zip(session_dir: Optional[Path] = None, dest: Optional[str] = None) -> Path:
    """从 session 目录导出 zip；dest 可为目录或 .zip 完整路径。"""
    session = resolve_session(str(session_dir) if session_dir else "latest")
    report = session_report(session)
    session_id = report.get("run", {}).get("id") or session.name

    staging = Path(tempfile.mkdtemp(prefix="ftpdiag_export_"))
    try:
        # 核心报告
        text = build_report_text(report)
        _write_utf8(staging / "report.txt", text)
        # 根目录的兼容副本必须是真正的 GBK，而不是改了名的 UTF-8。
        (staging / "report_GBK.txt").write_text(
            text.encode("gbk", "replace").decode("gbk"), encoding="gbk")
        (staging / "report.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        _write_utf8(staging / "说明_README.txt", _readme_text(session_id))

        # 原始日志
        raw_src = session / "ftp_raw.log"
        raw_text = _read_text(raw_src) if raw_src.exists() else "# 没有原始 FTP 日志\n"
        _write_utf8(staging / "ftp_raw.log", raw_text)

        # 环境原文
        for sub in ("env", "env_after"):
            src = session / sub
            if not src.exists():
                continue
            for p in sorted(src.glob("*")):
                if p.is_file():
                    _write_utf8(staging / sub / p.name, _read_text(p))

        # 快照
        src_snaps = session / "snapshots"
        if src_snaps.exists():
            (staging / "snapshots").mkdir(parents=True, exist_ok=True)
            for p in sorted(src_snaps.glob("*")):
                if not p.is_file():
                    continue
                if p.suffix.lower() in (".txt", ".log"):
                    _write_utf8(staging / "snapshots" / p.name, _read_text(p))
                else:
                    shutil.copy2(p, staging / "snapshots" / p.name)

        _write_gbk_mirror(staging)

        # manifest
        manifest = []
        for p in sorted(staging.rglob("*")):
            if p.is_file():
                rel = p.relative_to(staging).as_posix()
                data = p.read_bytes()
                manifest.append({
                    "path": rel,
                    "bytes": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                })
        (staging / "manifest.json").write_text(
            json.dumps({
                "app": APP_NAME,
                "version": VERSION,
                "author": AUTHOR,
                "author_github": AUTHOR_GITHUB,
                "files": manifest,
            }, ensure_ascii=False, indent=2), encoding="utf-8")

        # 输出位置
        if dest:
            dp = Path(dest).expanduser()
            if dp.suffix.lower() == ".zip":
                out = dp
                ensure_writable_dir(out.parent)
            else:
                ensure_writable_dir(dp)
                out = dp / default_zip_name()
        else:
            out = desktop_dir() / default_zip_name()
            ensure_writable_dir(out.parent)
        if out.exists():
            stem = out.stem
            for i in range(2, 100):
                cand = out.with_name("{}_{}.zip".format(stem, i))
                if not cand.exists():
                    out = cand
                    break

        with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED,
                             compresslevel=9) as zf:
            for p in sorted(staging.rglob("*")):
                if p.is_file():
                    zf.write(p, p.relative_to(staging).as_posix())
            zf.comment = "FTPDiag {} by {} ({}) 脱敏日志包".format(
                VERSION, AUTHOR, AUTHOR_GITHUB).encode("utf-8")
        return out
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def choose_destination_interactive() -> Optional[str]:
    """交互选择桌面或 U 盘；返回目录（None 表示取消）。"""
    from .util import removable_drives
    desktop = desktop_dir()
    print("\n导出位置：")
    print("  1. 桌面（默认）：{}".format(desktop))
    drives = removable_drives()
    for i, (letter, typ, label) in enumerate(drives, 2):
        print("  {}. U 盘/可移动磁盘 {} {}（{}）".format(i, letter, label, typ))
    print("  也可以直接输入目录路径，例如 E:\\ 或 D:\\FTP日志")
    try:
        raw = input("请选择 [1] 或输入路径: ").strip()
    except EOFError:
        raw = ""
    if not raw:
        return str(desktop)
    if raw.isdigit():
        idx = int(raw)
        if idx == 1:
            return str(desktop)
        if 2 <= idx <= len(drives) + 1:
            return drives[idx - 2][0] + "\\"
        return str(desktop)
    return raw
