"""FTP 原始日志（命令 + 服务器原始响应），在写入时立即脱敏。"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from typing import List, Optional

from .config import AUTHOR, AUTHOR_GITHUB
from .redact import Redactor
from .util import clean_text, now, short_text


@dataclass
class ProtocolEvent:
    ts: str
    direction: str
    text: str
    code: Optional[int] = None
    elapsed_ms: int = 0
    note: str = ""

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


class ProtocolLog:
    def __init__(self, redactor: Redactor, target: str = ""):
        self.redactor = redactor
        self.target = target
        self.events: List[ProtocolEvent] = []
        self.started_at = now().isoformat(timespec="seconds")

    def add(self, direction: str, text: str, code: Optional[int] = None,
            elapsed_ms: int = 0, note: str = "") -> None:
        safe = self.redactor.redact(clean_text(text, limit=12000))
        self.events.append(ProtocolEvent(
            ts=now().isoformat(timespec="milliseconds"),
            direction=direction,
            text=safe,
            code=code,
            elapsed_ms=elapsed_ms,
            note=self.redactor.redact(note or ""),
        ))

    def command(self, display: str, code: Optional[int] = None,
                elapsed_ms: int = 0, note: str = "") -> None:
        self.add(">>>", display, code=code, elapsed_ms=elapsed_ms, note=note)

    def response(self, code: int, text: str, elapsed_ms: int = 0) -> None:
        self.add("<<<", text, code=code, elapsed_ms=elapsed_ms)

    def info(self, text: str) -> None:
        self.add("---", text)

    def error(self, text: str) -> None:
        self.add("!!!", text)

    def to_text(self) -> str:
        lines = [
            "# FTPDiag FTP 原始日志（已脱敏）",
            "# 作者: {} ({})".format(AUTHOR, AUTHOR_GITHUB),
            "# 目标: {}".format(self.redactor.redact(self.target)),
            "# 开始: {}".format(self.started_at),
            "# 说明: >>> 为客户端命令，<<< 为服务器响应；PASS 与 USER 已打码。",
            "",
        ]
        for event in self.events:
            prefix = "[{}]".format(event.ts)
            if event.direction in (">>>", "<<<"):
                line = "{} {} {}".format(prefix, event.direction, event.text)
            else:
                line = "{} {} {}".format(prefix, event.direction, event.text)
            if event.elapsed_ms:
                line += "  ({} ms)".format(event.elapsed_ms)
            if event.note:
                line += "  # {}".format(event.note)
            lines.append(line)
        return "\n".join(lines) + "\n"

    def __bool__(self) -> bool:
        return True

    def __len__(self) -> int:
        return len(self.events)
