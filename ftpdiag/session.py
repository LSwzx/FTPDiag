"""一次自检的本地持久化。导出 zip 不依赖网络，也不依赖程序仍在运行。"""

from __future__ import annotations

import copy
import json
import os
import shutil
from pathlib import Path
from typing import Any, Dict, Optional

from .config import APP_NAME, VERSION, sessions_dir
from .reporting import build_report_text
from .util import json_dumps, now, now_iso, short_text


def _write_text(path: Path, text: str, bom: bool = True) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8-sig" if bom else "utf-8")


def save_run(runner) -> Path:
    """保存报告、原始日志、环境原文与快照，返回本次 session 目录。"""
    run_id = runner.report.get("run", {}).get("id") or runner.run_id
    directory = sessions_dir() / str(run_id)
    directory.mkdir(parents=True, exist_ok=True)
    report = copy.deepcopy(runner.report)

    # 报告内只保留相对路径，避免把本机用户目录带进外发 zip。
    report.setdefault("snapshots", {})
    if runner.snapshot_before:
        report["snapshots"]["before"] = {
            "id": runner.snapshot_before.id,
            "label": runner.snapshot_before.label,
            "path": "snapshots/before.json",
        }
    if runner.snapshot_after:
        report["snapshots"]["after"] = {
            "id": runner.snapshot_after.id,
            "label": runner.snapshot_after.label,
            "path": "snapshots/after.json",
        }
    _write_text(directory / "report.txt", build_report_text(report))
    (directory / "report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    raw = runner.log.to_text()
    _write_text(directory / "ftp_raw.log", raw)

    if runner.env:
        env_files = runner.env.raw_env_files(runner.redactor)
        for name, text in env_files.items():
            _write_text(directory / "env" / name, text)

    if getattr(runner, "env_after", None):
        for name, text in runner.env_after.raw_env_files(runner.redactor).items():
            _write_text(directory / "env_after" / name, text)

    snaps = directory / "snapshots"
    snaps.mkdir(parents=True, exist_ok=True)
    if runner.snapshot_before:
        (snaps / "before.json").write_text(
            json.dumps(runner.snapshot_before.to_dict(), ensure_ascii=False, indent=2),
            encoding="utf-8")
    if runner.snapshot_after:
        (snaps / "after.json").write_text(
            json.dumps(runner.snapshot_after.to_dict(), ensure_ascii=False, indent=2),
            encoding="utf-8")
    if runner.diff_text:
        _write_text(snaps / "diff_before_after.txt", runner.diff_text)

    metadata = {
        "app": {"name": APP_NAME, "version": VERSION},
        "created_at": now_iso(),
        "session_id": run_id,
        "target": report.get("target", {}).get("sanitized_url", ""),
        "account": report.get("target", {}).get("username_masked", ""),
        "overall": report.get("summary", {}).get("overall", ""),
        "headline": report.get("summary", {}).get("headline", ""),
        "report_file": "report.txt",
        "json_file": "report.json",
        "raw_log": "ftp_raw.log",
    }
    (directory / "metadata.json").write_text(
        json.dumps(metadata, ensure_ascii=False, indent=2), encoding="utf-8")
    return directory


def latest_session() -> Optional[Path]:
    root = sessions_dir()
    if not root.exists():
        return None
    candidates = [p for p in root.iterdir() if p.is_dir() and (p / "report.json").exists()
                  and (p / "metadata.json").exists()]
    if not candidates:
        return None
    return max(candidates, key=lambda p: p.stat().st_mtime)


def resolve_session(spec: str = "latest") -> Path:
    if spec and spec != "latest":
        p = Path(spec).expanduser()
        if p.is_dir() and (p / "report.json").exists():
            return p
        candidate = sessions_dir() / spec
        if candidate.is_dir() and (candidate / "report.json").exists():
            return candidate
        raise FileNotFoundError("找不到 session：{}".format(spec))
    p = latest_session()
    if not p:
        raise FileNotFoundError("还没有可导出的自检记录；请先运行一次自检。")
    return p


def list_sessions() -> list:
    root = sessions_dir()
    out = []
    if not root.exists():
        return out
    for p in sorted(root.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True):
        if not p.is_dir():
            continue
        try:
            meta = json.loads((p / "metadata.json").read_text(encoding="utf-8"))
            out.append((p, meta))
        except Exception:
            continue
    return out


def session_report(directory: Path) -> Dict[str, Any]:
    return json.loads((directory / "report.json").read_text(encoding="utf-8"))
