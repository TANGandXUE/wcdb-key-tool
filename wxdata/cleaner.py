"""Layer 2: 聊天记录清洗、日切归属、对话分段、结构化 extra 提取、脱敏与互动统计。"""
from __future__ import annotations

import glob
import hashlib
import html
import os
import re
import sqlite3
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta
from typing import Any

from wxdata import sanitize_text

try:
    from compression import zstd as _zstd
except ImportError:
    _zstd = None


def parse_day_cutoff(cutoff: str) -> timedelta:
    """解析 HH:MM 格式日切时间（例如 04:00 表示凌晨4点前算作前一天）。"""
    m = re.fullmatch(r"\s*(\d{1,2}):(\d{2})\s*", cutoff or "00:00")
    if not m:
        raise ValueError(f"无效的 day-cutoff 格式: {cutoff!r}，应为 HH:MM（如 04:00）")
    hh, mm = int(m.group(1)), int(m.group(2))
    if not (0 <= hh <= 23 and 0 <= mm <= 59):
        raise ValueError(f"day-cutoff 超出范围: {cutoff!r}")
    return timedelta(hours=hh, minutes=mm)


def decompress_content(raw: str | bytes | None, ct: int | None = None) -> str:
    if raw is None:
        return ""
    if isinstance(raw, str):
        return sanitize_text(raw)
    if ct == 4 or raw.startswith(b"\x28\xb5\x2f\xfd"):
        if _zstd is None:
            raise RuntimeError("当前 Python 不支持 compression.zstd，请使用 Python 3.14+")
        try:
            return sanitize_text(_zstd.decompress(raw).decode("utf-8", errors="replace"))
        except Exception:
            pass
    return sanitize_text(raw.decode("utf-8", errors="replace"))


def strip_xml_tags(text: str) -> str:
    cleaned = re.sub(r"<[^>]+>", "", text or "")
    return sanitize_text(html.unescape(cleaned).strip())


# ============================================================
# Redaction Rules
# ============================================================

_RE_OTP = re.compile(r"((?:验证码|校验码|动态码|授权码|code)[^\d\n]{0,8})(\d{4,8})", re.IGNORECASE)
_RE_CN_ID = re.compile(r"(?<!\d)(\d{4})\d{10}(\d{3}[\dXx])(?!\d)")
_RE_BANK = re.compile(r"(?<!\d)(\d{4})\d{8,11}(\d{4})(?!\d)")
_RE_PHONE = re.compile(r"(?<!\d)(1[3-9]\d)\d{4}(\d{4})(?!\d)")


def redact_text(text: str, mode: str) -> str:
    if not text or mode == "none":
        return text
    out = _RE_OTP.sub(r"\1[验证码已脱敏]", text)
    out = _RE_CN_ID.sub(r"\1**********\2", out)
    out = _RE_BANK.sub(r"\1********\2", out)
    out = _RE_PHONE.sub(r"\1****\2", out)
    return out


def apply_redaction(msg: dict[str, Any], mode: str) -> None:
    if mode == "none":
        return
    msg["content"] = redact_text(msg.get("content", ""), mode)
    if msg.get("quote"):
        msg["quote"] = redact_text(msg["quote"], mode)
    extra = msg.get("extra") or {}
    if isinstance(extra.get("ref_content"), str):
        extra["ref_content"] = redact_text(extra["ref_content"], mode)
    if mode == "strict":
        if msg.get("type") == "transfer":
            extra["amount"] = "[已脱敏]"
            memo = extra.get("memo", "")
            msg["content"] = f"[转账] [已脱敏]" + (f" ({memo})" if memo else "")
        elif msg.get("type") == "location":
            extra.pop("lat", None)
            extra.pop("lng", None)
            if extra.get("label"):
                extra["label"] = "[精确地址已脱敏]"
                poi = extra.get("poiname") or ""
                msg["content"] = f"[位置] {poi}".strip() if poi else "[位置] [已脱敏]"


# ============================================================
# AppMsg & Message Type Cleaning
# ============================================================

def _parse_appmsg(xml_text: str, sub_type: int) -> tuple[str, str, str, dict[str, Any]]:
    """解析 local_type & 0xFFFFFFFF == 49 的复合消息，返回 (type_label, content, quote, extra)。"""
    xml_body = xml_text or ""
    idx = xml_body.find("<msg")
    if idx > 0:
        xml_body = xml_body[idx:]
    appmsg = None
    root = None
    try:
        root = ET.fromstring(xml_body)
        appmsg = root.find("appmsg")
    except ET.ParseError:
        pass

    def _txt(node: ET.Element | None, path: str) -> str:
        if node is None:
            return ""
        el = node.find(path)
        return sanitize_text((el.text or "").strip()) if el is not None else ""

    title = _txt(appmsg, "title")
    des = _txt(appmsg, "des")
    url = _txt(appmsg, "url")
    appname = _txt(root, "appinfo/appname") or _txt(appmsg, "sourcedisplayname")
    extra: dict[str, Any] = {}
    if appname:
        extra["appname"] = appname

    if sub_type == 57:
        ref_name = _txt(appmsg, "refermsg/displayname")
        ref_content_raw = _txt(appmsg, "refermsg/content")
        ref_type = _txt(appmsg, "refermsg/type")
        ref_svrid = _txt(appmsg, "refermsg/svrid")
        if ref_type == "3":
            ref_preview = "[图片]"
        elif ref_type == "47":
            ref_preview = "[表情]"
        elif ref_type == "43":
            ref_preview = "[视频]"
        elif ref_content_raw.startswith("<"):
            ref_preview = strip_xml_tags(ref_content_raw)[:120] or "[消息]"
        else:
            ref_preview = ref_content_raw.replace("\n", " ")[:160]
        quote = f"{ref_name}: {ref_preview}" if ref_name else ref_preview
        extra.update({
            "ref_sender": ref_name,
            "ref_type": ref_type,
            "ref_content": ref_preview,
        })
        if ref_svrid.isdigit():
            extra["ref_server_id"] = int(ref_svrid)
        return "quote", title or "[引用回复]", quote, extra

    if sub_type in (3, 4, 5, 76, 92):
        # 链接 / 音乐 / 文章 / 小程序卡片
        if title:
            extra["title"] = title
        if des:
            extra["desc"] = des
        if url:
            extra["url"] = url
        is_music = sub_type in (3, 76, 92) or "music" in appname.lower() or "网易云" in appname or "qq音乐" in appname.lower()
        t_label = "music" if is_music else "link"
        prefix = "[音乐]" if is_music else "[链接]"
        parts = [f"{prefix} {title}" if title else prefix]
        if des:
            parts.append(des[:120])
        if url:
            parts.append(url)
        return t_label, " | ".join(parts), "", extra

    if sub_type == 6:
        size_str = _txt(appmsg, "appattach/totallen")
        file_ext = _txt(appmsg, "appattach/fileext")
        if title:
            extra["title"] = title
        if size_str.isdigit():
            extra["size_bytes"] = int(size_str)
        if file_ext:
            extra["ext"] = file_ext
        return "file", f"[文件] {title}" if title else "[文件]", "", extra

    if sub_type == 8:
        return "emoji", "[表情]", "", extra

    if sub_type in (33, 36):
        if title:
            extra["title"] = title
        if des:
            extra["desc"] = des
        src_name = appname or _txt(appmsg, "sourcedisplayname")
        if src_name:
            extra["appname"] = src_name
        label = f"{src_name}: {title}" if (src_name and title) else (title or src_name)
        return "miniprogram", f"[小程序] {label}".strip(), "", extra

    if sub_type == 19:
        if title:
            extra["title"] = title
        return "chat_record", f"[聊天记录] {title}" if title else "[聊天记录]", "", extra

    if sub_type == 51:
        finder_desc = _txt(appmsg, "finderFeed/desc")
        finder_nick = _txt(appmsg, "finderFeed/nickname")
        if finder_nick:
            extra["nickname"] = finder_nick
        if finder_desc:
            extra["desc"] = finder_desc
        label = f"{finder_nick}: {finder_desc}" if finder_nick else (finder_desc or title)
        return "finder", f"[视频号] {label}".strip(), "", extra

    if sub_type == 2000:
        fee = _txt(appmsg, "wcpayinfo/feedesc")
        memo = _txt(appmsg, "wcpayinfo/pay_memo")
        if fee:
            extra["amount"] = fee
        if memo:
            extra["memo"] = memo
        text = f"[转账] {fee}" + (f" ({memo})" if memo else "")
        return "transfer", text.strip(), "", extra

    if sub_type == 2001:
        wishing = _txt(appmsg, "wcpayinfo/sendertitle") or title
        if wishing:
            extra["wishing"] = wishing
        return "red_packet", f"[红包] {wishing}".strip(), "", extra

    if title:
        extra["title"] = title
        if des:
            extra["desc"] = des
        if url:
            extra["url"] = url
        return f"appmsg_{sub_type}", f"[卡片] {title}", "", extra
    return f"appmsg_{sub_type}", f"[复合消息 type={sub_type}]", "", extra


def clean_message(
    local_type: int,
    text: str,
    revoked_info: dict[str, Any] | None = None,
) -> tuple[str, int, str, str, dict[str, Any]]:
    """清洗单条消息，返回 (type_label, sub_type, cleaned_content, quote_text, extra)。"""
    base_type = local_type & 0xFFFFFFFF
    sub_type = local_type >> 32
    extra: dict[str, Any] = {}

    if base_type == 1:
        return "text", 0, sanitize_text(text).strip(), "", extra

    if base_type == 3:
        return "image", 0, "[图片]", "", extra

    if base_type == 34:
        m = re.search(r'voicelength="(\d+)"', text)
        if m:
            ms = int(m.group(1))
            extra["duration_ms"] = ms
            secs = f" {round(ms / 1000, 1)}s"
        else:
            secs = ""
        return "voice", 0, f"[语音{secs}]", "", extra

    if base_type == 43:
        m = re.search(r'playlength="(\d+)"', text)
        if m:
            sec = int(m.group(1))
            extra["duration_s"] = sec
            secs = f" {sec}s"
        else:
            secs = ""
        return "video", 0, f"[视频{secs}]", "", extra

    if base_type == 47:
        m_md5 = re.search(r'md5="([0-9a-fA-F]{32})"', text)
        if m_md5:
            extra["emoji_md5"] = m_md5.group(1).lower()
        return "emoji", 0, "[表情]", "", extra

    if base_type == 48:
        m_label = re.search(r'label="([^"]+)"', text)
        m_poi = re.search(r'poiname="([^"]+)"', text)
        m_x = re.search(r'\bx="([^"]+)"', text)
        m_y = re.search(r'\by="([^"]+)"', text)
        poiname = html.unescape(m_poi.group(1)) if m_poi else ""
        label = html.unescape(m_label.group(1)) if m_label else ""
        if poiname:
            extra["poiname"] = poiname
        if label:
            extra["label"] = label
        if m_x and m_y:
            try:
                extra["lat"] = float(m_x.group(1))
                extra["lng"] = float(m_y.group(1))
            except ValueError:
                pass
        loc = poiname or label
        return "location", 0, f"[位置] {loc}".strip(), "", extra

    if base_type == 50:
        m_msg = re.search(r"<VoIPBubbleMsg>.*?<msg>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</msg>", text, re.DOTALL)
        m_dur = re.search(r"<duration>(\d+)</duration>", text)
        m_rt = re.search(r"<room_type>(\d+)</room_type>", text)
        call_kind = "语音通话" if (m_rt and m_rt.group(1) == "1") else ("视频通话" if (m_rt and m_rt.group(1) == "0") else "语音/视频通话")
        extra["call_type"] = call_kind
        if m_dur and int(m_dur.group(1)) > 0:
            extra["duration_s"] = int(m_dur.group(1))
        bubble = strip_xml_tags(m_msg.group(1)) if m_msg else ""
        if bubble:
            return "voip", 0, f"[{call_kind}] {bubble}", "", extra
        return "voip", 0, f"[{call_kind}]", "", extra

    if base_type == 10000:
        cleaned = strip_xml_tags(text) or "[系统消息]"
        if "撤回了一条消息" in cleaned or revoked_info:
            if revoked_info:
                extra["revoke_time"] = revoked_info.get("revoke_time")
            return "revoke", 0, cleaned, "", extra
        return "system", 0, cleaned, "", extra

    if base_type == 10002:
        m = re.search(r"<replacemsg><!\[CDATA\[(.*?)\]\]></replacemsg>", text, re.DOTALL)
        if m:
            cleaned = strip_xml_tags(m.group(1))
            if "撤回" in cleaned or revoked_info:
                return "revoke", 0, cleaned or "[撤回消息]", "", extra
            return "system", 0, cleaned, "", extra
        return "system", 0, strip_xml_tags(text)[:120] or "[系统提示]", "", extra

    if base_type == 49:
        t_label, content, quote, app_extra = _parse_appmsg(text, sub_type)
        return t_label, sub_type, content, quote, app_extra

    return f"type_{local_type}", sub_type, strip_xml_tags(text)[:200] or f"[消息类型 {local_type}]", "", extra


# ============================================================
# Contact / Message DB Loaders
# ============================================================

def load_contacts(contact_db: str) -> list[dict[str, str]]:
    conn = sqlite3.connect(contact_db)
    try:
        rows = conn.execute("SELECT username, remark, nick_name, alias FROM contact").fetchall()
    finally:
        conn.close()
    contacts = []
    for username, remark, nick, alias in rows:
        if not username:
            continue
        r = sanitize_text((remark or "").strip())
        n = sanitize_text((nick or "").strip())
        a = sanitize_text((alias or "").strip())
        display = r or n or username
        contacts.append({
            "username": username,
            "remark": r,
            "nick_name": n,
            "alias": a,
            "display_name": display,
        })
    return contacts


def find_message_dbs(decrypted_dir: str) -> list[str]:
    pattern = os.path.join(decrypted_dir, "message", "message_*.db")
    dbs = []
    for p in sorted(glob.glob(pattern)):
        if re.fullmatch(r"message_\d+\.db", os.path.basename(p).lower()):
            dbs.append(p)
    return dbs


def count_messages_for_username(msg_dbs: list[str], username: str) -> int:
    tbl = "Msg_" + hashlib.md5(username.encode("utf-8")).hexdigest()
    total = 0
    for db in msg_dbs:
        conn = sqlite3.connect(db)
        try:
            exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (tbl,)
            ).fetchone()
            if exists:
                total += conn.execute(f'SELECT count(*) FROM "{tbl}"').fetchone()[0]
        finally:
            conn.close()
    return total


def load_revoke_map(decrypted_dir: str) -> dict[int, dict[str, Any]]:
    gen_db = os.path.join(decrypted_dir, "general", "general.db")
    if not os.path.exists(gen_db):
        return {}
    out: dict[int, dict[str, Any]] = {}
    conn = sqlite3.connect(gen_db)
    try:
        exists = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='revokemessage'"
        ).fetchone()
        if exists:
            for svr_id, msg_type, revoke_time, content in conn.execute(
                "SELECT svr_id, message_type, revoke_time, content FROM revokemessage"
            ):
                if svr_id:
                    out[int(svr_id)] = {
                        "message_type": msg_type,
                        "revoke_time": revoke_time,
                        "content": sanitize_text(content or ""),
                    }
    finally:
        conn.close()
    return out


def resolve_contact(
    contacts: list[dict[str, str]],
    msg_dbs: list[str],
    query: str,
) -> tuple[dict[str, str], int]:
    """按备注/昵称/微信号/wxid 匹配有聊天记录的联系人。"""
    kw = query.strip().lower()
    exact = [
        c for c in contacts
        if kw in (c["remark"].lower(), c["nick_name"].lower(), c["alias"].lower(), c["username"].lower())
    ]
    matches = exact or [
        c for c in contacts
        if kw in c["remark"].lower() or kw in c["nick_name"].lower() or kw in c["alias"].lower() or kw in c["username"].lower()
    ]
    with_msgs = [(count_messages_for_username(msg_dbs, c["username"]), c) for c in matches]
    with_msgs = [x for x in with_msgs if x[0] > 0]

    if not with_msgs:
        raise LookupError(f"未找到匹配 '{query}' 且包含聊天记录的联系人")
    if len(with_msgs) > 1:
        options = ", ".join(
            f"{c['display_name']}({c['username']}, {cnt}条)"
            for cnt, c in sorted(with_msgs, key=lambda x: x[0], reverse=True)
        )
        raise LookupError(f"匹配到多个联系人，请用更精确的备注/wxid 指定: {options}")
    cnt, target = with_msgs[0]
    return target, cnt


def extract_and_clean_messages(
    msg_dbs: list[str],
    contact: dict[str, str],
    contact_by_username: dict[str, dict[str, str]],
    self_username: str | None,
    *,
    decrypted_dir: str = "decrypted",
    since_ts: int | None = None,
    until_ts: int | None = None,
    day_cutoff: str = "00:00",
    session_gap_minutes: int = 30,
    self_name: str = "我",
    peer_name: str | None = None,
    include_types: set[str] | None = None,
    exclude_types: set[str] | None = None,
    redact: str = "none",
    keep_raw_xml: bool = False,
) -> list[dict[str, Any]]:
    """读取、解压、清洗并结构化指定联系人的全部聊天记录。"""
    cutoff_delta = parse_day_cutoff(day_cutoff)
    revoke_map = load_revoke_map(decrypted_dir)
    username = contact["username"]
    tbl = "Msg_" + hashlib.md5(username.encode("utf-8")).hexdigest()
    is_group = username.endswith("@chatroom")
    resolved_peer_name = peer_name or contact["display_name"]

    raw_rows: list[dict[str, Any]] = []
    seen_server_ids: set[int] = set()

    for db in msg_dbs:
        conn = sqlite3.connect(db)
        try:
            exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (tbl,)
            ).fetchone()
            if not exists:
                continue
            name2id = dict(conn.execute("SELECT rowid, user_name FROM Name2Id").fetchall())

            where = []
            params: list[Any] = []
            if since_ts is not None:
                where.append("create_time >= ?")
                params.append(since_ts)
            if until_ts is not None:
                where.append("create_time <= ?")
                params.append(until_ts)
            where_sql = (" WHERE " + " AND ".join(where)) if where else ""

            sql = (
                f'SELECT local_id, server_id, local_type, create_time, real_sender_id, '
                f'message_content, packed_info_data, WCDB_CT_message_content '
                f'FROM "{tbl}"{where_sql} ORDER BY create_time ASC, local_id ASC'
            )
            for local_id, server_id, local_type, create_time, sender_id, content, packed, ct in conn.execute(sql, params):
                if server_id and int(server_id) in seen_server_ids:
                    continue
                if server_id:
                    seen_server_ids.add(int(server_id))

                raw_text = decompress_content(content, ct)
                sender_user = name2id.get(sender_id, "")
                body_text = raw_text
                if is_group and (local_type & 0xFFFFFFFF) in (1, 3, 49) and ":\n" in raw_text:
                    prefix, rest = raw_text.split(":\n", 1)
                    if prefix and len(prefix) < 64 and "\n" not in prefix:
                        if not sender_user:
                            sender_user = prefix
                        body_text = rest

                is_self = False
                if self_username and sender_user == self_username:
                    is_self = True
                elif not is_group and sender_user and sender_user != username:
                    is_self = True

                if is_self:
                    sender_label = self_name or "我"
                elif not is_group:
                    sender_label = resolved_peer_name
                elif sender_user in contact_by_username:
                    sender_label = contact_by_username[sender_user]["display_name"]
                else:
                    sender_label = sender_user or "未知"

                revoked_info = revoke_map.get(int(server_id)) if server_id else None
                type_label, sub_type, cleaned, quote_text, extra = clean_message(
                    local_type, body_text, revoked_info=revoked_info
                )

                if include_types and type_label not in include_types:
                    continue
                if exclude_types and type_label in exclude_types:
                    continue

                dt = datetime.fromtimestamp(create_time)
                diary_dt = dt - cutoff_delta

                rec: dict[str, Any] = {
                    "local_id": local_id,
                    "server_id": server_id,
                    "timestamp": create_time,
                    "datetime": dt.strftime("%Y-%m-%d %H:%M:%S"),
                    "date": dt.strftime("%Y-%m-%d"),
                    "diary_date": diary_dt.strftime("%Y-%m-%d"),
                    "time": dt.strftime("%H:%M:%S"),
                    "is_self": is_self,
                    "sender_username": sender_user,
                    "sender": sender_label,
                    "msg_type": local_type,
                    "sub_type": sub_type,
                    "type": type_label,
                    "content": cleaned,
                    "quote": quote_text,
                    "image": None,
                    "extra": extra,
                    "session_id": "",
                }
                if keep_raw_xml:
                    rec["raw_xml"] = body_text
                # 内部媒体关联字段（导出后清理）
                if type_label in ("image", "video"):
                    rec["_raw_xml"] = body_text
                    rec["_packed"] = packed

                apply_redaction(rec, redact)
                raw_rows.append(rec)
        finally:
            conn.close()

    raw_rows.sort(key=lambda r: (r["timestamp"], r["local_id"]))
    assign_sessions(raw_rows, gap_minutes=session_gap_minutes)
    return raw_rows


def assign_sessions(messages: list[dict[str, Any]], gap_minutes: int = 30) -> None:
    """在同一 diary_date 内按沉默间隔划分对话段 session_id（YYYY-MM-DD#01）。"""
    gap_sec = max(1, gap_minutes) * 60
    last_day = None
    last_ts = 0
    seq = 0
    for m in messages:
        day = m["diary_date"]
        ts = m["timestamp"]
        if day != last_day:
            seq = 1
        elif ts - last_ts > gap_sec:
            seq += 1
        m["session_id"] = f"{day}#{seq:02d}"
        last_day = day
        last_ts = ts


def build_llm_blocks(messages: list[dict[str, Any]], merge_burst_seconds: int = 60) -> list[dict[str, Any]]:
    """生成给大模型消费的精简对话块（合并同人短时连发文本）。"""
    if merge_burst_seconds <= 0:
        merge_burst_seconds = 0
    blocks: list[dict[str, Any]] = []
    for m in messages:
        is_mergeable_text = m["type"] == "text"
        if (
            merge_burst_seconds > 0
            and is_mergeable_text
            and blocks
            and blocks[-1]["type"] == "text"
            and blocks[-1]["session_id"] == m["session_id"]
            and blocks[-1]["sender"] == m["sender"]
            and (m["timestamp"] - blocks[-1]["end_timestamp"]) <= merge_burst_seconds
        ):
            blocks[-1]["content"] += "\n" + m["content"]
            blocks[-1]["end_timestamp"] = m["timestamp"]
            blocks[-1]["end_time"] = m["time"]
            blocks[-1]["msg_count"] += 1
        else:
            item: dict[str, Any] = {
                "session_id": m["session_id"],
                "sender": m["sender"],
                "is_self": m["is_self"],
                "start_time": m["time"],
                "end_time": m["time"],
                "start_timestamp": m["timestamp"],
                "end_timestamp": m["timestamp"],
                "type": m["type"],
                "content": m["content"],
                "msg_count": 1,
            }
            if m.get("quote"):
                item["quote"] = m["quote"]
            if m.get("image"):
                item["image"] = m["image"]
            blocks.append(item)
    return blocks


def compute_day_stats(day_messages: list[dict[str, Any]]) -> dict[str, Any]:
    """计算单日互动统计指标（给网站可视化看板或日记总结参考）。"""
    hourly = [0] * 24
    self_cnt = 0
    peer_cnt = 0
    char_cnt = 0
    img_cnt = 0
    voice_cnt = 0
    video_cnt = 0
    sessions: set[str] = set()
    reply_gaps: list[int] = []
    prev_msg = None

    for m in day_messages:
        dt = datetime.fromtimestamp(m["timestamp"])
        hourly[dt.hour] += 1
        if m["is_self"]:
            self_cnt += 1
        else:
            peer_cnt += 1
        if m["type"] in ("text", "quote"):
            char_cnt += len(m.get("content") or "")
        elif m["type"] == "image":
            img_cnt += 1
        elif m["type"] == "voice":
            voice_cnt += 1
        elif m["type"] == "video":
            video_cnt += 1
        if m.get("session_id"):
            sessions.add(m["session_id"])
        if prev_msg is not None and prev_msg["is_self"] != m["is_self"]:
            gap = m["timestamp"] - prev_msg["timestamp"]
            if 0 <= gap <= 4 * 3600:
                reply_gaps.append(gap)
        prev_msg = m

    return {
        "total_messages": len(day_messages),
        "self_count": self_cnt,
        "peer_count": peer_cnt,
        "char_count": char_cnt,
        "session_count": len(sessions),
        "image_count": img_cnt,
        "voice_count": voice_cnt,
        "video_count": video_cnt,
        "avg_reply_seconds": round(sum(reply_gaps) / len(reply_gaps), 1) if reply_gaps else None,
        "first_msg_time": day_messages[0]["datetime"] if day_messages else None,
        "last_msg_time": day_messages[-1]["datetime"] if day_messages else None,
        "hourly_distribution": hourly,
    }
