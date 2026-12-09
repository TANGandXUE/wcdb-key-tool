"""增量水位线与导出状态管理（state.json）。"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime
from typing import Any

from wxdata import atomic_write_text

DEFAULT_STATE: dict[str, Any] = {
    "contact_username": "",
    "last_sync_at": "",
    "max_server_id": 0,
    "max_timestamp": 0,
    "total_messages": 0,
    "day_hashes": {},
    "exported_media_ids": [],
}


def load_state(path: str) -> dict[str, Any]:
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                merged = dict(DEFAULT_STATE)
                merged.update(data)
                return merged
        except Exception:
            pass
    return dict(DEFAULT_STATE)


def save_state(path: str, state: dict[str, Any]) -> None:
    payload = dict(state)
    payload["last_sync_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    atomic_write_text(path, json.dumps(payload, indent=2, ensure_ascii=False) + "\n")


def compute_day_hash(day_messages: list[dict[str, Any]]) -> str:
    """计算某一天干净消息集合的确定性 SHA256，用于严格幂等增量检测。"""
    canonical = [
        {
            "server_id": m.get("server_id"),
            "local_id": m.get("local_id"),
            "timestamp": m.get("timestamp"),
            "sender": m.get("sender"),
            "type": m.get("type"),
            "content": m.get("content"),
            "quote": m.get("quote"),
            "image": m.get("image"),
            "extra": m.get("extra", {}),
            "session_id": m.get("session_id"),
        }
        for m in day_messages
    ]
    raw = json.dumps(canonical, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()
