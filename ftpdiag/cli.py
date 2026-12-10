"""命令行入口与交互式向导。"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .config import APP_NAME, AUTHOR, AUTHOR_GITHUB, BUILD_DATE, VERSION
from .diagnostics import DiagnosticOptions, DiagnosticRunner
from .exporter import choose_destination_interactive, export_zip
from .models import Target, TargetError, parse_target
from .redact import Redactor
from .repairs import c_level_suggestions
from .session import latest_session, list_sessions, resolve_session, save_run
from .snapshots import (
    diff_snapshots,
    list_snapshots,
    load_snapshot,
    make_snapshot,
    render_diff,
    save_snapshot,
)
from .ui import (
    ConsoleUI,
    ask_text,
    ask_yes_no,
    read_password,
    show_admin_required,
)
from .util import console_prepare, desktop_dir, is_admin, now, short_text
from .winenv import collect_environment


APP_BANNER = r"""
  ______ _____ _____  _____  _____
 |  ____|  _  |  __ \|  __ \|_   _|
 | |__  | |_| | |__) | |  | | | |
 |  __| |  _  |  ___/| |  | | | |
 | |    | | | | |    | |__| |_| |_
 |_|    |_| |_|_|    |_____/|_____|
"""


def _print_banner() -> None:
    print(APP_BANNER)
    print("  FTPDiag v{} - 校园 FTP 连接自检与安全修复".format(VERSION))
    print("  作者：{} ({})".format(AUTHOR, AUTHOR_GITHUB))
    print("  构建 {}；本机管理员：{}".format(BUILD_DATE, "是" if is_admin() else "否"))
    print("  密码使用 getpass 输入，不进命令行、不写日志；报告可脱敏导出。")
    print()


def _print_help_short() -> None:
    print("""
使用说明（简版）
----------------
1. 开始自检：输入 ftp://IP:端口 或“主机 端口”；用户名可输入中文。
2. 密码输入时不回显；程序只提交一次密码，避免账号锁定。
3. A 级修复自动执行，只改程序行为或刷新 DNS 缓存。
4. B 级修复会弹窗确认，必须管理员；无权限时执行按钮置灰。
5. 上传测试会先弹窗确认，只创建 ftpdiag_test_<时间戳>.tmp，上传后立即 DELE。
6. 结束后可一键导出 zip 到桌面或 U 盘；密码/用户名已打码。
7. 故障时先别重启：菜单 2 保存故障快照；恢复后再保存，菜单 3 自动 diff。

命令行：
  FTPDiag.exe check ftp://1.2.3.4:2121 --user 数学
  FTPDiag.exe snapshot --label 故障
  FTPDiag.exe diff
  FTPDiag.exe export --dest E:\\
""")


def _pick_target() -> Optional[Target]:
    raw = ask_text("目标（ftp://IP:端口 或 主机 端口）", "")
    if not raw:
        return None
    # 允许“主机 端口”作为一次输入。
    return parse_target(raw, timeout=15.0)


def _read_credentials(target: Target, args=None) -> Optional[Target]:
    if args is not None and getattr(args, "user", None):
        target.username = args.user.strip()
        target.anonymous = bool(getattr(args, "anonymous", False)) or target.username.lower() == "anonymous"
    if not target.username:
        user = ask_text("用户名（中文可直接输入；留空=匿名登录）", "")
        if user:
            target.username = user
        else:
            anon = ask_yes_no("没有输入用户名", "是否使用匿名登录？默认关闭，匿名一般只能读。", default=False)
            if not anon:
                print("已取消：没有用户名。")
                return None
            target.anonymous = True
            target.username = "anonymous"
    if target.anonymous:
        target.username = "anonymous"
    return target


def _run_one(args=None, interactive: bool = False) -> int:
    ui = ConsoleUI()
    raw_target = getattr(args, "target", None) if args is not None else None
    raw_port = getattr(args, "port", None) if args is not None else None
    if raw_target and raw_port:
        raw_target = "{} {}".format(raw_target, raw_port)
    if not raw_target:
        raw_target = ask_text("目标（ftp://IP:端口 或 主机 端口）", "")
    if not raw_target:
        print("已取消。")
        return 1
    timeout = float(getattr(args, "timeout", 15.0) if args is not None else 15.0)
    if timeout <= 0 or timeout > 180:
        print("超时必须在 1-180 秒之间。")
        return 1
    anonymous = bool(getattr(args, "anonymous", False)) if args is not None else False
    user = getattr(args, "user", "") if args is not None else ""
    try:
        target = parse_target(raw_target, username=user or "", timeout=timeout,
                              anonymous=anonymous)
    except TargetError as exc:
        print("目标格式错误：{}".format(exc))
        return 1
    if target.had_url_password:
        print("[注意] URL 中包含密码，程序不会使用或记录它；请用下面的 getpass 输入。")

    try:
        target = _read_credentials(target, args)
    except TargetError as exc:
        print("目标格式错误：{}".format(exc))
        return 1
    if not target:
        return 1

    password = ""
    if target.anonymous:
        print("匿名模式：不发送密码。")
    else:
        print("\n目标：{}；账号：{}".format(target.sanitized_url(), target.username_display))
        password = read_password(False)
        if password == "":
            if not ask_yes_no("密码为空", "密码为空。继续尝试登录吗？", default=False):
                print("已取消。")
                return 1

    upload_mode = "never" if (args is not None and getattr(args, "no_upload", False)) else "ask"
    auto_repair = not (args is not None and getattr(args, "no_repairs", False))
    options = DiagnosticOptions(
        timeout=timeout,
        upload_mode=upload_mode,
        auto_repair=auto_repair,
        do_active=not (args is not None and getattr(args, "no_active", False)),
        do_tls=not (args is not None and getattr(args, "no_tls", False)),
        collect_snapshots=not (args is not None and getattr(args, "no_snapshots", False)),
    )
    runner = DiagnosticRunner(target, password, options=options, ui=ui)
    try:
        report = runner.run()
    except KeyboardInterrupt:
        print("\n已中断。正在尝试保存已有日志…")
        runner._close_client()
        try:
            report = runner.finalize()
        except Exception:
            report = {}
    except Exception as exc:
        print("\n自检异常：{}: {}".format(type(exc).__name__, exc))
        try:
            runner._close_client()
            report = runner.finalize()
        except Exception:
            report = {}
    if not report:
        print("没有生成报告。")
        return 2

    _print_result(report)
    _offer_b_repairs(runner, args)
    # B 级修复后 report 会被重新 finalize。
    report = runner.report or report

    try:
        session = save_run(runner)
        print("\n[已保存] 本地自检记录：{}".format(session))
    except Exception as exc:
        session = None
        print("\n[保存失败] {}: {}".format(type(exc).__name__, exc))

    export_path = getattr(args, "export", None) if args is not None else None
    if export_path is not None and session:
        try:
            dest = export_path if export_path else str(desktop_dir())
            out = export_zip(session, dest)
            print("[已导出] {}".format(out))
        except Exception as exc:
            print("[导出失败] {}: {}".format(type(exc).__name__, exc))
    elif interactive and session:
        if ask_yes_no("导出日志", "是否把本次自检导出为脱敏 zip（默认桌面，可改 U 盘）？",
                      default=True):
            try:
                dest = choose_destination_interactive()
                if dest:
                    out = export_zip(session, dest)
                    print("[已导出] {}".format(out))
            except Exception as exc:
                print("[导出失败] {}: {}".format(type(exc).__name__, exc))
    else:
        print("稍后可运行 FTPDiag.exe export 导出日志。")

    overall = report.get("summary", {}).get("overall", "failed")
    return 0 if overall in ("ok", "degraded") else 2


def _print_result(report: Dict[str, Any]) -> None:
    summary = report.get("summary", {}) or {}
    print("\n" + "=" * 70)
    print("结果：{}".format(summary.get("headline", "无结论")))
    print("状态：{}".format({"ok": "连接正常", "degraded": "可用但需注意",
                           "failed": "连接失败"}.get(summary.get("overall"), "未知")))
    if report.get("critical_flags"):
        for c in report["critical_flags"]:
            print("【严重】" + str(c))
    causes = report.get("root_causes", [])
    if causes:
        print("\n根因候选：")
        for i, c in enumerate(causes[:3], 1):
            print("  {}. {}（{} {}%）".format(
                i, c.get("title", ""), c.get("level", ""),
                c.get("confidence_percent", 0)))
            for ev in c.get("evidence", [])[:2]:
                if ev:
                    print("     证据：" + short_text(str(ev), 180))
    print("\n分层结果：")
    for s in report.get("steps", []):
        print("  {:<5} {:<28} {}".format(
            {"pass": "[通过]", "warn": "[注意]", "fail": "[失败]",
             "skip": "[跳过]", "info": "[信息]"}.get(s.get("status"), "[信息]"),
            s.get("title", ""), short_text(s.get("summary", ""), 150)))
    if summary.get("next_actions"):
        print("\n下一步：")
        for a in summary["next_actions"][:3]:
            print("  - " + str(a))
    print("=" * 70)


def _offer_b_repairs(runner: DiagnosticRunner, args=None) -> None:
    if args is not None and getattr(args, "no_repairs", False):
        return
    summary = (runner.report or {}).get("summary", {})
    if summary.get("overall") == "ok":
        return
    available = runner.available_b
    if not available:
        return
    if not is_admin():
        print("\n[B 级修复已禁用] 以下操作需要管理员权限；请右键 FTPDiag.exe，选择“以管理员身份运行”。")
        for c in available:
            print("  - {}：{}".format(c.get("title"), c.get("reason", "")))
        try:
            if ask_yes_no("管理员权限", "是否查看“按钮置灰”的说明窗口？", default=False):
                getattr(runner.ui, "permission_denied", show_admin_required)(
                    "检测到 B 级修复项，但当前不是管理员。")
        except Exception:
            pass
        return
    if not ask_yes_no("B 级修复", "检测到可能需要修改系统状态的修复项。是否查看并选择？\n"
                      "每项都会再次弹窗说明影响与回滚方式。", default=False):
        return
    while True:
        print("\n可用的 B 级修复：")
        for i, c in enumerate(available, 1):
            print("  {}. {}：{}".format(i, c.get("title"), c.get("reason", "")))
        print("  0. 返回")
        raw = ask_text("选择编号（每项执行前还会弹窗确认）", "0")
        if not raw.isdigit() or int(raw) == 0:
            break
        idx = int(raw) - 1
        if not (0 <= idx < len(available)):
            print("编号无效。")
            continue
        action_id = available[idx]["id"]
        try:
            record = runner.execute_b_repair(action_id)
        except PermissionError as exc:
            print("[需要管理员] {}".format(exc))
            show_admin_required(str(exc))
            break
        except Exception as exc:
            print("[B 级修复异常] {}: {}".format(type(exc).__name__, exc))
            break
        if record:
            print("[B 级] {}：{}".format(
                record.title, "成功" if record.success else
                ("未执行" if not record.executed else "失败")))
            print("  修复后：" + short_text(record.after, 200))
        _print_result(runner.report or runner.finalize())
        break


# ---------------------------------------------------------------------- 子命令
def _cmd_check(args) -> int:
    return _run_one(args, interactive=False)


def _cmd_snapshot(args) -> int:
    env = collect_environment()
    redactor = Redactor(hostname=env.hostname, windows_user=env.windows_user)
    label = args.label or "手动快照"
    note = args.note or "由 FTPDiag snapshot 命令保存。"
    snap = make_snapshot(env, label, note, redactor)
    path = save_snapshot(snap)
    if args.out:
        out = Path(args.out).expanduser()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(snap.to_dict(), ensure_ascii=False, indent=2),
                       encoding="utf-8")
        path = out
    print("快照已保存：{}".format(path))
    print("ID：{}".format(snap.id))
    print("故障时先保存快照；恢复后再保存一次，然后运行 FTPDiag.exe diff。")
    return 0


def _cmd_diff(args) -> int:
    snaps = list_snapshots()
    if not snaps:
        print("没有快照。先运行：FTPDiag.exe snapshot --label 故障")
        return 1
    try:
        if args.a and args.b:
            pa, da = load_snapshot(args.a)
            pb, db = load_snapshot(args.b)
        elif args.a:
            pb, db = load_snapshot(args.a)
            # 选一个不同于 pb 的最近快照作为 A。
            candidates = [(p, d) for p, d in snaps if p != pb]
            if not candidates:
                print("只有一个快照，无法对比。")
                return 1
            pa, da = candidates[0]
        else:
            if len(snaps) < 2:
                print("至少需要两个快照。故障时存一个，恢复后再存一个。")
                return 1
            pa, da = snaps[1]
            pb, db = snaps[0]
    except FileNotFoundError as exc:
        print(str(exc))
        return 1
    items = diff_snapshots(da, db)
    text = render_diff(items, da.get("label", pa.name), db.get("label", pb.name))
    print(text)
    if args.out:
        out = Path(args.out).expanduser()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8-sig")
        print("已写入：{}".format(out))
    else:
        from .config import snapshots_dir
        out = snapshots_dir() / "diff_{}_{}.txt".format(
            now().strftime("%Y%m%d_%H%M%S"), len(items))
        out.write_text(text, encoding="utf-8-sig")
        print("diff 已保存：{}".format(out))
    return 0


def _cmd_export(args) -> int:
    session = resolve_session(args.session or "latest")
    dest = args.dest
    if not dest:
        dest = str(desktop_dir())
    out = export_zip(session, dest)
    print("已导出：{}".format(out))
    print("可直接把 zip 拷到 U 盘/带回家；report.txt 在 zip 根目录。")
    return 0


def _cmd_sessions(args) -> int:
    rows = list_sessions()
    if not rows:
        print("还没有自检记录。")
        return 0
    for path, meta in rows[:20]:
        print("{}  {}  {}  {}".format(
            path.name, meta.get("created_at", ""), meta.get("overall", ""),
            short_text(meta.get("headline", ""), 110)))
    return 0


def _cmd_version(args) -> int:
    print("{} {} by {} ({})（构建 {}，64 位目标）".format(
        APP_NAME, VERSION, AUTHOR, AUTHOR_GITHUB, BUILD_DATE))
    return 0


# ---------------------------------------------------------------------- 菜单
def _interactive_menu() -> int:
    _print_banner()
    while True:
        print("主菜单")
        print("  1. 开始连接自检")
        print("  2. 保存环境快照")
        print("  3. 对比两个快照（故障 vs 恢复）")
        print("  4. 导出最近一次日志（zip）")
        print("  5. 使用说明")
        print("  0. 退出")
        try:
            choice = input("\n请选择 [1]: ").strip() or "1"
        except EOFError:
            return 0
        if choice == "1":
            _run_one(None, interactive=True)
        elif choice == "2":
            label = ask_text("快照标签", "手动快照")
            note = ask_text("备注（可空）", "")
            env = collect_environment()
            redactor = Redactor(hostname=env.hostname, windows_user=env.windows_user)
            snap = make_snapshot(env, label, note, redactor)
            path = save_snapshot(snap)
            print("已保存：{}（ID {}）".format(path, snap.id))
        elif choice == "3":
            _cmd_diff(argparse.Namespace(a=None, b=None, out=None))
        elif choice == "4":
            if not latest_session():
                print("还没有自检记录，请先运行自检。")
                continue
            dest = choose_destination_interactive()
            if dest:
                try:
                    out = export_zip(None, dest)
                    print("已导出：{}".format(out))
                except Exception as exc:
                    print("导出失败：{}: {}".format(type(exc).__name__, exc))
        elif choice == "5":
            _print_help_short()
        elif choice == "0" or choice.lower() in ("q", "quit", "exit"):
            print("再见。")
            return 0
        else:
            print("无效选项。")


# ---------------------------------------------------------------------- 入口
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="FTPDiag",
        description="FTPDiag - 校园 FTP 连接自检、安全修复与脱敏日志导出",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="无参数启动交互式向导。示例：FTPDiag.exe check ftp://1.2.3.4:2121 --user 数学",
    )
    parser.add_argument("--version", action="version",
                        version="{} {} by {} ({})".format(APP_NAME, VERSION, AUTHOR, AUTHOR_GITHUB))
    parser.add_argument("--no-gui", action="store_true",
                        help="禁用 Tk 弹窗（无桌面环境时用）")
    sub = parser.add_subparsers(dest="command")

    p = sub.add_parser("check", help="执行一次连接自检")
    p.add_argument("target", nargs="?", help="ftp://IP:端口 或 主机名/IP")
    p.add_argument("port", nargs="?", default=None, help="可选端口（兼容“主机 端口”写法）")
    p.add_argument("--user", "-u", default="", help="用户名（支持中文）")
    p.add_argument("--anonymous", action="store_true", help="匿名登录（默认关闭）")
    p.add_argument("--timeout", "-t", type=float, default=15.0, help="超时秒数，默认 15")
    p.add_argument("--no-upload", action="store_true", help="跳过上传测试")
    p.add_argument("--no-active", action="store_true", help="跳过主动模式 PORT 探测")
    p.add_argument("--no-tls", action="store_true", help="跳过 AUTH TLS 探测")
    p.add_argument("--no-repairs", action="store_true", help="不执行 A 级，也不提供 B 级")
    p.add_argument("--no-snapshots", action="store_true", help="不自动采集环境快照")
    p.add_argument("--export", nargs="?", const="", default=None,
                   help="自检后导出 zip；可跟目录或 .zip 路径，默认桌面")
    p.set_defaults(func=_cmd_check)

    p = sub.add_parser("snapshot", help="保存环境快照")
    p.add_argument("--label", default="手动快照")
    p.add_argument("--note", default="")
    p.add_argument("--out", default="")
    p.set_defaults(func=_cmd_snapshot)

    p = sub.add_parser("diff", help="对比两个快照（默认最近两个）")
    p.add_argument("a", nargs="?", default=None)
    p.add_argument("b", nargs="?", default=None)
    p.add_argument("--out", default="")
    p.set_defaults(func=_cmd_diff)

    p = sub.add_parser("export", help="导出最近一次自检的脱敏 zip")
    p.add_argument("--session", default="latest", help="session 目录或 id，默认 latest")
    p.add_argument("--dest", default="", help="输出目录或 .zip 路径，默认桌面")
    p.set_defaults(func=_cmd_export)

    p = sub.add_parser("sessions", help="列出本地自检记录")
    p.set_defaults(func=_cmd_sessions)

    p = sub.add_parser("version", help="显示版本")
    p.set_defaults(func=_cmd_version)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    console_prepare()
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "no_gui", False):
        os.environ["FTPDIAG_NO_GUI"] = "1"
    if not getattr(args, "command", None):
        try:
            return _interactive_menu()
        except KeyboardInterrupt:
            print("\n已中断。")
            return 130
    func = getattr(args, "func", None)
    if not func:
        parser.print_help()
        return 1
    try:
        return int(func(args))
    except KeyboardInterrupt:
        print("\n已中断。")
        return 130
    except FileNotFoundError as exc:
        print(str(exc))
        return 1
    except Exception as exc:
        print("错误：{}: {}".format(type(exc).__name__, exc))
        return 2
