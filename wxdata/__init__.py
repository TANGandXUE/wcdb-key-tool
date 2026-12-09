"""wxdata — 微信 4.x 实时采集与结构化清洗引擎（Layer 1 & Layer 2）。"""
from __future__ import annotations

import os
import re
import tempfile

__version__ = "1.0.0"

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_ARG_ERROR = 2
EXIT_KEY_ERROR = 3
EXIT_DEP_ERROR = 4

_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")


def sanitize_text(text: str | None) -> str:
    """移除孤立 UTF-16 代理字符，确保下游 JSON/SQLite 写入安全。"""
    if not text:
        return ""
    return _SURROGATE_RE.sub("\ufffd", text)


def atomic_write_bytes(path: str | os.PathLike[str], data: bytes) -> None:
    """写临时文件后原子替换目标路径，防止下游读到半成品。"""
    target = os.fspath(path)
    parent = os.path.dirname(os.path.abspath(target))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp_", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, target)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def atomic_write_text(path: str | os.PathLike[str], text: str, encoding: str = "utf-8") -> None:
    """原子写入文本文件。"""
    atomic_write_bytes(path, sanitize_text(text).encode(encoding))
