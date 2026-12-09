"""Layer 2: 多格式（SQLite / JSON / JSONL / Markdown）与全量/按天拆分原子导出器。"""
from __future__ import annotations

import json
import os
import sqlite3
import tempfile
from typing import Any

from wxdata import atomic_write_text, sanitize_text
from wxdata.cleaner import build_llm_blocks, compute_day_stats
from wxdata.state import compute_day_hash


def strip_internal_fields(m: dict[str, Any], index_id: int | None = None) -> dict[str, Any]:
    out = {
        "id": index_id if index_id is not None else m.get("id"),
        "local_id": m["local_id"],
        "server_id": m["server_id"],
        "timestamp": m["timestamp"],
        "datetime": m["datetime"],
        "date": m["date"],
        "diary_date": m["diary_date"],
        "time": m["time"],
        "session_id": m.get("session_id", ""),
        "is_self": m["is_self"],
        "sender": m["sender"],
        "sender_username": m["sender_username"],
        "type": m["type"],
        "content": sanitize_text(m["content"]),
        "quote": sanitize_text(m["quote"]) if m.get("quote") else None,
        "image": m.get("image"),
        "extra": m.get("extra") or {},
    }
    if "raw_xml" in m:
        out["raw_xml"] = sanitize_text(m["raw_xml"])
    return out


def group_by_diary_date(messages: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for m in messages:
        grouped.setdefault(m["diary_date"], []).append(m)
    return dict(sorted(grouped.items()))


def write_sqlite(
    out_path: str,
    meta: dict[str, Any],
    messages: list[dict[str, Any]],
    day_stats: dict[str, dict[str, Any]] | None = None,
    media_items: list[dict[str, Any]] | None = None,
) -> str:
    parent = os.path.dirname(os.path.abspath(out_path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".chat_", suffix=".db.tmp", dir=parent)
    os.close(fd)
    try:
        conn = sqlite3.connect(tmp_path)
        conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
        for k, v in meta.items():
            val = json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else str(v)
            conn.execute("INSERT INTO meta (key, value) VALUES (?, ?)", (k, sanitize_text(val)))

        conn.execute("""
            CREATE TABLE messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                local_id INTEGER,
                server_id INTEGER,
                timestamp INTEGER,
                datetime TEXT,
                date TEXT,
                diary_date TEXT,
                session_id TEXT,
                is_self INTEGER,
                sender_username TEXT,
                sender TEXT,
                msg_type INTEGER,
                sub_type INTEGER,
                type TEXT,
                content TEXT,
                quote TEXT,
                image TEXT,
                extra_json TEXT
            )
        """)
        conn.execute("CREATE INDEX idx_messages_diary_date ON messages(diary_date)")
        conn.execute("CREATE INDEX idx_messages_ts ON messages(timestamp)")
        conn.execute("CREATE INDEX idx_messages_server_id ON messages(server_id)")

        conn.executemany(
            """
            INSERT INTO messages (
                local_id, server_id, timestamp, datetime, date, diary_date, session_id,
                is_self, sender_username, sender, msg_type, sub_type,
                type, content, quote, image, extra_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    m["local_id"], m["server_id"], m["timestamp"], m["datetime"],
                    m["date"], m["diary_date"], m.get("session_id", ""),
                    1 if m["is_self"] else 0, m["sender_username"], sanitize_text(m["sender"]),
                    m["msg_type"], m["sub_type"], m["type"], sanitize_text(m["content"]),
                    sanitize_text(m.get("quote") or ""), m.get("image"),
                    sanitize_text(json.dumps(m.get("extra") or {}, ensure_ascii=False)),
                )
                for m in messages
            ],
        )

        if day_stats is not None:
            conn.execute("""
                CREATE TABLE days (
                    diary_date TEXT PRIMARY KEY,
                    total_messages INTEGER,
                    self_count INTEGER,
                    peer_count INTEGER,
                    char_count INTEGER,
                    session_count INTEGER,
                    image_count INTEGER,
                    avg_reply_seconds REAL,
                    stats_json TEXT
                )
            """)
            conn.executemany(
                "INSERT INTO days VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        d, st["total_messages"], st["self_count"], st["peer_count"],
                        st["char_count"], st["session_count"], st["image_count"],
                        st["avg_reply_seconds"], json.dumps(st, ensure_ascii=False),
                    )
                    for d, st in sorted(day_stats.items())
                ],
            )

        if media_items is not None:
            conn.execute("""
                CREATE TABLE media (
                    id TEXT PRIMARY KEY,
                    md5 TEXT,
                    type TEXT,
                    rel_path TEXT,
                    thumb_path TEXT,
                    ext TEXT,
                    width INTEGER,
                    height INTEGER,
                    size_bytes INTEGER,
                    diary_date TEXT,
                    timestamp INTEGER,
                    msg_server_id INTEGER,
                    needs_transcode INTEGER,
                    meta_json TEXT
                )
            """)
            conn.executemany(
                "INSERT INTO media VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        it["id"], it["md5"], it["type"], it["rel_path"], it.get("thumb_path"),
                        it.get("ext"), it.get("width"), it.get("height"), it.get("size_bytes"),
                        it.get("diary_date"), it.get("timestamp"), it.get("msg_server_id"),
                        1 if it.get("needs_transcode") else 0,
                        json.dumps(it, ensure_ascii=False),
                    )
                    for it in media_items
                ],
            )

        conn.commit()
        conn.close()
        os.replace(tmp_path, out_path)
    except Exception:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise
    return out_path


def _format_md_lines(m: dict[str, Any], img_prefix: str = "") -> list[str]:
    lines: list[str] = []
    header = f"- **{m['time']}** `{m['sender']}`: "
    extra = m.get("extra") or {}
    if m["type"] == "image" and m.get("image"):
        rel_img = f"{img_prefix}{m['image']}"
        lines.append(f"{header}[图片]({rel_img})")
        lines.append(f"  ![图片]({rel_img})")
    elif m["type"] == "video" and extra.get("video_path"):
        rel_vid = f"{img_prefix}{extra['video_path']}"
        lines.append(f"{header}[视频]({rel_vid})")
    elif m["type"] == "voice" and extra.get("audio_path"):
        rel_aud = f"{img_prefix}{extra['audio_path']}"
        lines.append(f"{header}{m['content']} ([音频]({rel_aud}))")
    elif m["type"] == "quote" and m.get("quote"):
        lines.append(f"{header}{m['content']}")
        lines.append(f"  > 引用：{m['quote']}")
    elif m["type"] in ("system", "revoke"):
        lines.append(f"- *{m['time']} [{m['type']}] {m['content']}*")
    else:
        body = (m["content"] or "").replace("\n", "\n  ")
        lines.append(f"{header}{body}")
    return lines


def _render_day_markdown(
    day: str,
    day_msgs: list[dict[str, Any]],
    peer_display: str,
    *,
    img_prefix: str = "",
    day_stat: dict[str, Any] | None = None,
    heading_level: str = "#",
) -> list[str]:
    lines = [f"{heading_level} {day} — 与 {peer_display} 的聊天记录（{len(day_msgs)} 条）\n"]
    if day_stat:
        lines.append(
            f"> 互动统计：我 {day_stat['self_count']} 条 / {peer_display} {day_stat['peer_count']} 条 | "
            f"对话段 {day_stat['session_count']} | 图片 {day_stat['image_count']} 张\n"
        )
    cur_session = None
    for m in day_msgs:
        if m.get("session_id") and m["session_id"] != cur_session:
            cur_session = m["session_id"]
            sub_h = "#" * (len(heading_level) + 1)
            lines.append(f"\n{sub_h} 对话段 {cur_session} ({m['time']} 起)\n")
        lines.extend(_format_md_lines(m, img_prefix=img_prefix))
    lines.append("")
    return lines


def export_all_formats(
    out_dir: str,
    meta: dict[str, Any],
    messages: list[dict[str, Any]],
    *,
    formats: set[str],
    split_mode: str = "both",
    with_stats: bool = True,
    merge_burst_seconds: int = 0,
    prev_day_hashes: dict[str, str] | None = None,
    incremental: bool = False,
    media_items: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """按 formats 与 split_mode 原子写出所有目标产物，返回 updated_dates 与产物清单。"""
    os.makedirs(out_dir, exist_ok=True)
    grouped = group_by_diary_date(messages)
    prev_hashes = prev_day_hashes or {}

    day_hashes: dict[str, str] = {}
    day_stats: dict[str, dict[str, Any]] = {}
    updated_dates: list[str] = []

    for day, dmsgs in grouped.items():
        h = compute_day_hash(dmsgs)
        day_hashes[day] = h
        if with_stats:
            day_stats[day] = compute_day_stats(dmsgs)
        if not incremental or prev_hashes.get(day) != h:
            updated_dates.append(day)

    # 检测是否有跨天新增或全量需要写全量文件
    any_changed = (not incremental) or bool(updated_dates) or (set(prev_hashes.keys()) != set(day_hashes.keys()))
    artifacts: list[str] = []

    write_all = split_mode in ("all", "both")
    write_daily = split_mode in ("daily", "both")

    # 1. SQLite
    if "db" in formats:
        db_out = os.path.join(out_dir, "chat.db")
        if any_changed or not os.path.exists(db_out):
            write_sqlite(
                db_out,
                meta,
                messages,
                day_stats=day_stats if with_stats else None,
                media_items=media_items,
            )
        artifacts.append(db_out)

    # 2. JSON
    if "json" in formats:
        if write_all:
            json_out = os.path.join(out_dir, "chat.json")
            if any_changed or not os.path.exists(json_out):
                clean_msgs = [strip_internal_fields(m, i) for i, m in enumerate(messages, 1)]
                days_summary = []
                for d, dmsgs in grouped.items():
                    item = {"date": d, "count": len(dmsgs), "source_hash": day_hashes[d]}
                    if with_stats:
                        item["stats"] = day_stats[d]
                    days_summary.append(item)
                payload = {"meta": meta, "days": days_summary, "messages": clean_msgs}
                atomic_write_text(json_out, json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
            artifacts.append(json_out)

        if write_daily:
            daily_dir = os.path.join(out_dir, "daily")
            os.makedirs(daily_dir, exist_ok=True)
            for day in updated_dates:
                dmsgs = grouped[day]
                clean_dmsgs = [strip_internal_fields(m, i) for i, m in enumerate(dmsgs, 1)]
                day_payload: dict[str, Any] = {
                    "date": day,
                    "contact": meta["contact_display_name"],
                    "source_hash": day_hashes[day],
                    "count": len(clean_dmsgs),
                    "messages": clean_dmsgs,
                }
                if merge_burst_seconds > 0:
                    day_payload["llm_blocks"] = build_llm_blocks(clean_dmsgs, merge_burst_seconds=merge_burst_seconds)
                if with_stats:
                    day_payload["stats"] = day_stats[day]
                dpath = os.path.join(daily_dir, f"{day}.json")
                atomic_write_text(dpath, json.dumps(day_payload, indent=2, ensure_ascii=False) + "\n")

            idx_path = os.path.join(daily_dir, "index.json")
            idx_days = []
            for d, dmsgs in grouped.items():
                entry: dict[str, Any] = {
                    "date": d,
                    "count": len(dmsgs),
                    "source_hash": day_hashes[d],
                    "json_file": f"daily/{d}.json",
                }
                if "md" in formats:
                    entry["md_file"] = f"daily/{d}.md"
                if "jsonl" in formats:
                    entry["jsonl_file"] = f"daily/{d}.jsonl"
                if with_stats:
                    entry["stats"] = day_stats[d]
                idx_days.append(entry)
            atomic_write_text(idx_path, json.dumps({"meta": meta, "days": idx_days}, indent=2, ensure_ascii=False) + "\n")
            artifacts.append(idx_path)

    # 3. JSONL
    if "jsonl" in formats:
        if write_all:
            jsonl_out = os.path.join(out_dir, "chat.jsonl")
            if any_changed or not os.path.exists(jsonl_out):
                lines = [
                    json.dumps(strip_internal_fields(m, i), ensure_ascii=False)
                    for i, m in enumerate(messages, 1)
                ]
                atomic_write_text(jsonl_out, ("\n".join(lines) + "\n") if lines else "")
            artifacts.append(jsonl_out)

        if write_daily:
            daily_dir = os.path.join(out_dir, "daily")
            os.makedirs(daily_dir, exist_ok=True)
            for day in updated_dates:
                dmsgs = grouped[day]
                lines = [
                    json.dumps(strip_internal_fields(m, i), ensure_ascii=False)
                    for i, m in enumerate(dmsgs, 1)
                ]
                atomic_write_text(
                    os.path.join(daily_dir, f"{day}.jsonl"),
                    ("\n".join(lines) + "\n") if lines else "",
                )

    # 4. Markdown
    if "md" in formats:
        peer_display = meta["contact_display_name"]
        if write_all:
            all_md = os.path.join(out_dir, "chat_all.md")
            if any_changed or not os.path.exists(all_md):
                lines = [
                    f"# 与 {peer_display} 的聊天记录",
                    "",
                    f"> 导出时间：{meta['exported_at']} | 共 {meta['total_messages']} 条消息 | 共 {len(grouped)} 天 | 导出图片 {meta.get('exported_images', 0)} 张",
                    "",
                ]
                for day, dmsgs in grouped.items():
                    lines.extend(
                        _render_day_markdown(
                            day,
                            dmsgs,
                            peer_display,
                            img_prefix="",
                            day_stat=day_stats.get(day) if with_stats else None,
                            heading_level="##",
                        )
                    )
                atomic_write_text(all_md, "\n".join(lines) + "\n")
            artifacts.append(all_md)

        if write_daily:
            daily_dir = os.path.join(out_dir, "daily")
            os.makedirs(daily_dir, exist_ok=True)
            for day in updated_dates:
                dmsgs = grouped[day]
                dlines = _render_day_markdown(
                    day,
                    dmsgs,
                    peer_display,
                    img_prefix="../",
                    day_stat=day_stats.get(day) if with_stats else None,
                    heading_level="#",
                )
                atomic_write_text(os.path.join(daily_dir, f"{day}.md"), "\n".join(dlines) + "\n")

    return {
        "day_hashes": day_hashes,
        "updated_dates": updated_dates,
        "total_days": len(grouped),
        "artifacts": artifacts,
    }
