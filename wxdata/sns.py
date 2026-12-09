"""Layer 2: 微信朋友圈（sns.db）解析与导出。"""
from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import xml.etree.ElementTree as ET
from datetime import datetime
from typing import Any

from wxdata import atomic_write_text, sanitize_text
from wxdata.cleaner import decompress_content, parse_day_cutoff, redact_text


def parse_sns_xml(xml_text: str, tid: int, fallback_username: str, cutoff_str: str = "00:00", redact: str = "none") -> dict[str, Any]:
    """解析 SnsTimeLine.content 中的 XML 数据。"""
    xml_body = sanitize_text(xml_text or "").strip()
    root = None
    try:
        root = ET.fromstring(xml_body)
    except ET.ParseError:
        idx = xml_body.find("<SnsDataItem")
        if idx >= 0:
            try:
                root = ET.fromstring(xml_body[idx:])
            except ET.ParseError:
                root = None

    def _txt(node: ET.Element | None, path: str) -> str:
        if node is None:
            return ""
        el = node.find(path)
        return sanitize_text((el.text or "").strip()) if el is not None else ""

    tl = root.find(".//TimelineObject") if root is not None else None
    if tl is None and root is not None and root.tag == "TimelineObject":
        tl = root

    username = _txt(tl, "username") or _txt(root, "username") or fallback_username
    nickname = _txt(tl, "nickname") or _txt(root, "nickname")
    ts_str = _txt(tl, "createTime") or _txt(root, "create_time") or _txt(root, "createTime")
    ts = int(ts_str) if ts_str.isdigit() else 0

    content_desc = _txt(tl, "contentDesc")
    if redact != "none":
        content_desc = redact_text(content_desc, redact)

    is_deleted = _txt(root, "b_deleted") == "1"

    loc_node = tl.find("location") if tl is not None else None
    location = None
    if loc_node is not None:
        poi = sanitize_text((loc_node.attrib.get("poiName") or "").strip())
        city = sanitize_text((loc_node.attrib.get("city") or "").strip())
        lat = loc_node.attrib.get("latitude")
        lng = loc_node.attrib.get("longitude")
        if poi or city or (lat and lng):
            location = {"city": city, "poiname": poi}
            if redact != "strict" and lat and lng:
                try:
                    location["lat"] = float(lat)
                    location["lng"] = float(lng)
                except ValueError:
                    pass

    media_list: list[dict[str, Any]] = []
    if tl is not None:
        for mnode in tl.findall(".//mediaList/media"):
            m_url = _txt(mnode, "url")
            m_thumb = _txt(mnode, "thumb")
            m_type = _txt(mnode, "type")
            m_desc = _txt(mnode, "description")
            media_list.append({
                "type": m_type,
                "url": m_url,
                "thumb": m_thumb,
                "description": m_desc,
            })

    likes: list[dict[str, str]] = []
    comments: list[dict[str, Any]] = []
    if root is not None:
        for ln in root.findall(".//like_user_list/*"):
            lu = _txt(ln, "username") or ln.attrib.get("username", "")
            lnick = _txt(ln, "nickname") or ln.attrib.get("nickname", "")
            if lu or lnick:
                likes.append({"username": lu, "nickname": lnick})
        for cn in root.findall(".//comment_user_list/*"):
            cu = _txt(cn, "username") or cn.attrib.get("username", "")
            cnick = _txt(cn, "nickname") or cn.attrib.get("nickname", "")
            ccontent = _txt(cn, "content")
            if redact != "none":
                ccontent = redact_text(ccontent, redact)
            if cu or ccontent:
                comments.append({"username": cu, "nickname": cnick, "content": ccontent})

    dt = datetime.fromtimestamp(ts) if ts > 0 else datetime.fromtimestamp(0)
    diary_dt = dt - parse_day_cutoff(cutoff_str)
    return {
        "tid": str(tid),
        "username": username,
        "nickname": nickname,
        "timestamp": ts,
        "datetime": dt.strftime("%Y-%m-%d %H:%M:%S") if ts > 0 else "",
        "date": dt.strftime("%Y-%m-%d") if ts > 0 else "",
        "diary_date": diary_dt.strftime("%Y-%m-%d") if ts > 0 else "",
        "text": content_desc,
        "location": location,
        "media": media_list,
        "likes": likes,
        "comments": comments,
        "is_deleted": is_deleted,
    }


def extract_sns_moments(
    decrypted_dir: str = "decrypted",
    *,
    users: set[str] | None = None,
    since_ts: int | None = None,
    until_ts: int | None = None,
    day_cutoff: str = "00:00",
    redact: str = "none",
    include_deleted: bool = False,
) -> list[dict[str, Any]]:
    sns_db = os.path.join(decrypted_dir, "sns", "sns.db")
    if not os.path.exists(sns_db):
        raise FileNotFoundError(f"未找到已解密的朋友圈库: {sns_db}")

    conn = sqlite3.connect(sns_db)
    try:
        rows = conn.execute("SELECT tid, user_name, content FROM SnsTimeLine").fetchall()
    finally:
        conn.close()

    items: list[dict[str, Any]] = []
    for tid, uname, content in rows:
        raw = decompress_content(content)
        post = parse_sns_xml(raw, tid, uname or "", cutoff_str=day_cutoff, redact=redact)
        if not include_deleted and post["is_deleted"]:
            continue
        if users and post["username"] not in users:
            continue
        if since_ts is not None and post["timestamp"] < since_ts:
            continue
        if until_ts is not None and post["timestamp"] > until_ts:
            continue
        items.append(post)

    items.sort(key=lambda x: (x["timestamp"], x["tid"]))
    return items


def export_sns(
    out_dir: str,
    posts: list[dict[str, Any]],
    *,
    formats: set[str],
    split_mode: str = "all",
) -> dict[str, Any]:
    os.makedirs(out_dir, exist_ok=True)
    artifacts: list[str] = []

    by_day: dict[str, list[dict[str, Any]]] = {}
    for p in posts:
        by_day.setdefault(p["diary_date"] or "unknown", []).append(p)

    write_all = split_mode in ("all", "both")
    write_daily = split_mode in ("daily", "both")

    if "db" in formats:
        db_path = os.path.join(out_dir, "sns.db")
        fd, tmp_path = tempfile.mkstemp(prefix=".sns_", suffix=".db.tmp", dir=out_dir)
        os.close(fd)
        try:
            conn = sqlite3.connect(tmp_path)
            conn.execute("""
                CREATE TABLE moments (
                    tid TEXT PRIMARY KEY,
                    username TEXT,
                    nickname TEXT,
                    timestamp INTEGER,
                    datetime TEXT,
                    date TEXT,
                    diary_date TEXT,
                    text TEXT,
                    location_json TEXT,
                    media_json TEXT,
                    likes_json TEXT,
                    comments_json TEXT
                )
            """)
            conn.executemany(
                "INSERT OR REPLACE INTO moments VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        p["tid"], p["username"], p["nickname"], p["timestamp"],
                        p["datetime"], p["date"], p["diary_date"], p["text"],
                        json.dumps(p["location"], ensure_ascii=False) if p["location"] else None,
                        json.dumps(p["media"], ensure_ascii=False),
                        json.dumps(p["likes"], ensure_ascii=False),
                        json.dumps(p["comments"], ensure_ascii=False),
                    )
                    for p in posts
                ],
            )
            conn.commit()
            conn.close()
            os.replace(tmp_path, db_path)
        except Exception:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
            raise
        artifacts.append(db_path)

    if "json" in formats:
        if write_all:
            jp = os.path.join(out_dir, "sns.json")
            atomic_write_text(jp, json.dumps({"total": len(posts), "moments": posts}, indent=2, ensure_ascii=False) + "\n")
            artifacts.append(jp)
        if write_daily:
            ddir = os.path.join(out_dir, "daily")
            os.makedirs(ddir, exist_ok=True)
            for day, dposts in by_day.items():
                atomic_write_text(
                    os.path.join(ddir, f"{day}.json"),
                    json.dumps({"date": day, "count": len(dposts), "moments": dposts}, indent=2, ensure_ascii=False) + "\n",
                )

    if "jsonl" in formats:
        if write_all:
            jlp = os.path.join(out_dir, "sns.jsonl")
            atomic_write_text(jlp, "\n".join(json.dumps(p, ensure_ascii=False) for p in posts) + ("\n" if posts else ""))
            artifacts.append(jlp)
        if write_daily:
            ddir = os.path.join(out_dir, "daily")
            os.makedirs(ddir, exist_ok=True)
            for day, dposts in by_day.items():
                atomic_write_text(
                    os.path.join(ddir, f"{day}.jsonl"),
                    "\n".join(json.dumps(p, ensure_ascii=False) for p in dposts) + "\n",
                )

    if "md" in formats:
        def _render_posts(plist: list[dict[str, Any]], heading: str) -> str:
            lines = [heading, ""]
            for p in plist:
                who = p["nickname"] or p["username"]
                loc = f" · 📍 {p['location']['poiname'] or p['location']['city']}" if p["location"] else ""
                lines.append(f"### {p['datetime']} — {who}{loc}")
                if p["text"]:
                    lines.append("")
                    lines.append(p["text"])
                if p["media"]:
                    lines.append("")
                    lines.append(f"- 媒体数量：{len(p['media'])}")
                if p["comments"]:
                    lines.append("")
                    for c in p["comments"]:
                        lines.append(f"  - 评论 `{c['nickname'] or c['username']}`: {c['content']}")
                lines.append("")
            return "\n".join(lines) + "\n"

        if write_all:
            mp = os.path.join(out_dir, "sns_all.md")
            atomic_write_text(mp, _render_posts(posts, f"# 朋友圈记录（共 {len(posts)} 条）"))
            artifacts.append(mp)
        if write_daily:
            ddir = os.path.join(out_dir, "daily")
            os.makedirs(ddir, exist_ok=True)
            for day, dposts in by_day.items():
                atomic_write_text(os.path.join(ddir, f"{day}.md"), _render_posts(dposts, f"# {day} 朋友圈（{len(dposts)} 条）"))

    return {"total": len(posts), "days": len(by_day), "artifacts": artifacts}
