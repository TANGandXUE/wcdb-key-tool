"""配置加载与保存管理（config.json）。"""
from __future__ import annotations

import copy
import json
import os
from typing import Any

from wxdata import atomic_write_text

DEFAULT_CONFIG_PATH = "config.json"

DEFAULT_CONFIG: dict[str, Any] = {
    "account_wxid": "",
    "account_dir": "",
    "db_dir": "",
    "decrypted_dir": "decrypted",
    "contact": {
        "username": "",
        "display_name": "",
    },
    "self_name": "我",
    "peer_name": "",
    "out_dir": "exports",
    "day_cutoff": "00:00",
    "session_gap_minutes": 30,
    "merge_burst_seconds": 0,
    "formats": ["db", "json", "jsonl", "md"],
    "split_mode": "both",
    "redact": "none",
    "with_stats": True,
    "keep_raw_xml": False,
    "export_images": True,
    "export_voices": False,
    "export_videos": False,
    "wxgf_convert": "webp",
    "voice_convert": "mp3",
    "web_optimize": False,
    "max_width": 1600,
    "thumb_width": 480,
    "webp_quality": 82,
    "image_quality": "best",
    "image_naming": "datetime",
}


def deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        elif v is not None:
            out[k] = copy.deepcopy(v)
    return out


def load_config(path: str | None = None) -> dict[str, Any]:
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    target = path or DEFAULT_CONFIG_PATH
    if target and os.path.exists(target):
        with open(target, "r", encoding="utf-8") as f:
            user_cfg = json.load(f)
        if isinstance(user_cfg, dict):
            cfg = deep_merge(cfg, user_cfg)
    return cfg


def save_config(cfg: dict[str, Any], path: str | None = None) -> str:
    target = path or DEFAULT_CONFIG_PATH
    merged = deep_merge(DEFAULT_CONFIG, cfg)
    atomic_write_text(target, json.dumps(merged, indent=2, ensure_ascii=False) + "\n")
    return os.path.abspath(target)
