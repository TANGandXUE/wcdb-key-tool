#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""wcdb_chat_export

把 wcdb-key-tool 解密后的 db_storage 目录，导出成带「发言人 + 时间」的聊天记录
（HTML / CSV / Markdown）。

配合 wcdb-key-tool 使用：先 extract --decrypt 得到 decrypted/，再运行本脚本：

    python3 wcdb_chat_export.py --db-storage decrypted --contact "对方备注名" --outdir exported

本文件同样维护在 https://github.com/songofcrossbow/wechat4-chat-export
只读本地文件，不联网、不修改任何微信数据。
"""
from __future__ import annotations

import argparse
import csv
import datetime as _dt
import hashlib
import html
import io
import os
import re
import sqlite3
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

__version__ = "1.0.0"

SELF_LABEL = "我"
SYSTEM_LABEL = "系统"
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"

try:  # zstandard 只在数据库里存在压缩消息时才真正需要
    import zstandard as _zstd
except Exception:  # pragma: no cover - 依赖缺失时在运行期提示
    _zstd = None

_zstd_dctx = _zstd.ZstdDecompressor() if _zstd is not None else None


# --------------------------------------------------------------------------
# 基础工具
# --------------------------------------------------------------------------
def open_db(path: Path) -> sqlite3.Connection:
    """以只读方式打开 sqlite 文件。"""
    if not path.exists():
        raise SystemExit(f"找不到数据库文件: {path}")
    uri = "file:" + path.resolve().as_posix() + "?mode=ro"
    try:
        return sqlite3.connect(uri, uri=True)
    except sqlite3.Error:
        return sqlite3.connect(str(path))


def _zstd_decompress(data: bytes) -> bytes:
    if _zstd_dctx is None:
        raise SystemExit(
            "该聊天记录包含 zstd 压缩的消息正文，需要先安装依赖：\n"
            "    pip install zstandard"
        )
    try:
        return _zstd_dctx.decompress(data)
    except Exception:
        # 某些帧没有写 content size，走流式解压
        with _zstd_dctx.stream_reader(io.BytesIO(data)) as reader:
            return reader.read()


def decode_content(mc) -> str:
    """message_content 可能是 str，也可能是 zstd 压缩的 bytes。"""
    if isinstance(mc, (bytes, bytearray, memoryview)):
        data = bytes(mc)
        if data[:4] == ZSTD_MAGIC:
            data = _zstd_decompress(data)
        return data.decode("utf-8", "replace")
    return mc or ""


def fmt_time(ts: int) -> str:
    if not ts:
        return ""
    if ts > 10 ** 12:  # 防御：万一某版本给的是毫秒
        ts //= 1000
    return _dt.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def clean(s: str) -> str:
    return re.sub(r"\s+", " ", (s or "")).strip()


# --------------------------------------------------------------------------
# 联系人解析
# --------------------------------------------------------------------------
def load_contacts(contact_db: Path) -> list[dict]:
    con = open_db(contact_db)
    try:
        cur = con.execute(
            "select username, alias, nick_name, remark from contact"
        )
        cols = ("username", "alias", "nick_name", "remark")
        return [dict(zip(cols, row)) for row in cur.fetchall()]
    finally:
        con.close()


def find_contact(contacts: list[dict], query: str) -> dict:
    """按 备注 > 微信号(alias) > 昵称 精确匹配；没有精确命中再做包含匹配。"""
    q = query.strip()
    for field in ("remark", "alias", "nick_name"):
        hits = [c for c in contacts if (c.get(field) or "") == q]
        if len(hits) == 1:
            return hits[0]
        if len(hits) > 1:
            raise SystemExit(_ambiguous_msg(query, hits))

    ql = q.lower()
    hits = [
        c
        for c in contacts
        if any(ql in (c.get(f) or "").lower() for f in ("remark", "alias", "nick_name"))
    ]
    if len(hits) == 1:
        return hits[0]
    if not hits:
        raise SystemExit(
            f"在 contact.db 中没有找到与「{query}」匹配的联系人。\n"
            "可以改用 --username wxid_xxx 直接指定对方 username（可用 --list-contacts 查找）。"
        )
    raise SystemExit(_ambiguous_msg(query, hits))


def _ambiguous_msg(query: str, hits: list[dict]) -> str:
    lines = [f"「{query}」匹配到 {len(hits)} 个联系人，请用 --username 精确指定："]
    for c in hits[:20]:
        lines.append(
            f"  username={c['username']}  备注={c.get('remark') or '-'}  "
            f"昵称={c.get('nick_name') or '-'}  微信号={c.get('alias') or '-'}"
        )
    return "\n".join(lines)


def load_contact_map(contact_db: Path) -> dict:
    return {c["username"]: c for c in load_contacts(contact_db)}


def display_name(c: dict | None, fallback: str) -> str:
    if not c:
        return fallback
    return c.get("remark") or c.get("nick_name") or c.get("alias") or fallback


def _msg_table_names(db_storage: Path) -> list[Path]:
    msg_dir = db_storage / "message"
    return sorted(
        msg_dir.glob("message_*.db"),
        key=lambda p: int(re.sub(r"\D", "", p.stem) or 0),
    )


def _msg_table(target_username: str) -> str:
    return "Msg_" + hashlib.md5(target_username.encode("utf-8")).hexdigest()


def detect_self_wxid(
    db_storage: Path, target_username: str, override: str | None
) -> str:
    """识别当前账号自己的 wxid。

    思路：单聊会话的发送人里，除了对方(target)和自己，只有系统消息
    （对应空 user_name）。所以「该会话里出现过的、非空且不是对方的 wxid」
    就是自己。若会话中存在多个这样的 wxid（罕见），取消息数最多的那个。
    """
    if override:
        return override
    tbl = _msg_table(target_username)
    counts: dict[str, int] = {}
    for path in _msg_table_names(db_storage):
        con = open_db(path)
        try:
            has = con.execute(
                "select 1 from sqlite_master where type='table' and name=?", (tbl,)
            ).fetchone()
            if not has:
                continue
            rows = con.execute(
                f'select real_sender_id, count(*) from "{tbl}" group by real_sender_id'
            ).fetchall()
            names = {
                rowid: (name or "")
                for rowid, name in con.execute("select rowid, user_name from Name2Id")
            }
            for rsid, n in rows:
                wxid = names.get(rsid, "")
                if wxid and wxid != target_username:
                    counts[wxid] = counts.get(wxid, 0) + n
        finally:
            con.close()

    if not counts:
        raise SystemExit(
            "无法自动识别当前账号自己的 wxid，请用 --me wxid_xxx 指定"
            "（可在 contact.db / 会话发送人里查看）。"
        )
    if len(counts) > 1:
        print(f"[提示] 会话中出现多个非对方发送人，取消息数最多的作为自己: {counts}", file=sys.stderr)
    return max(counts, key=counts.get)


# --------------------------------------------------------------------------
# 消息内容解析
# --------------------------------------------------------------------------
def _appmsg_fields(s: str) -> dict:
    try:
        root = ET.fromstring(s)
    except Exception:
        return {}
    am = root.find(".//appmsg")
    if am is None:
        return {}
    out = {}
    for k in ("title", "des", "url", "type"):
        out[k] = am.findtext(k) or ""
    return out


def _ref_summary(rtype: str, raw: str) -> str:
    """引用消息里被引用内容的可读摘要。"""
    if rtype in ("1", ""):
        return raw
    r = (raw or "").lstrip()
    if rtype == "3":
        return "[图片]"
    if rtype == "43":
        return "[视频]"
    if rtype == "34":
        return "[语音]"
    if rtype == "47":
        return "[表情]"
    if rtype == "49" or r.startswith("<"):
        f = _appmsg_fields(raw)
        if f.get("title"):
            return f"[分享] {f['title']}"
        if "<img" in raw:
            return "[图片]"
    return "[非文本消息]"


def _sysmsg_text(s: str) -> str:
    """把 XML 系统消息压成一句可读文本；纯文本系统消息原样返回。"""
    s = (s or "").strip()
    if not s.startswith("<"):
        return s or "[系统消息]"
    try:
        root = ET.fromstring(s)
    except Exception:
        m = re.search(r"<content>(.*?)</content>", s, re.S)
        return m.group(1).strip() if m else "[系统消息]"
    # 撤回
    node = root.find(".//revokemsg/content")
    if node is not None and node.text:
        return node.text.strip()
    # 其它常见 sysmsg：取 type 里带 content 的节点
    for el in root.iter():
        if el.tag == "content" and (el.text or "").strip():
            return el.text.strip()
    return "[系统消息]"


def parse_message(local_type: int, mc) -> tuple[str, str, str]:
    """返回 (类型标签, 正文, 附加说明)。

    微信 4.x 的 local_type 是 64 位整数：
      低 32 位 = 基础类型，高 32 位 = 子类型（appmsg 的 type 等）。
    """
    base = local_type & 0xFFFFFFFF
    sub = local_type >> 32
    s = decode_content(mc)

    if base == 1:
        return "文本", s, ""

    if base == 3:
        return "图片", "[图片]", ""

    if base == 47:
        return "表情", "[表情]", ""

    if base == 43:
        return "视频", "[视频]", ""

    if base == 34:
        return "语音", "[语音]", ""

    if base == 49:
        return _parse_appmsg(sub, s)

    if base in (10000, 10002):
        return "系统消息", _sysmsg_text(s.strip()), ""

    return f"未识别({base})", f"[未识别消息 类型={base}/{sub}]", ""


def _parse_appmsg(sub: int, s: str) -> tuple[str, str, str]:
    if sub == 57:  # 引用回复
        f = _appmsg_fields(s)
        content = f.get("title", "")
        extra = ""
        try:
            ref = ET.fromstring(s).find(".//refermsg")
            if ref is not None:
                rtype = ref.findtext("type") or "1"
                fromusr = ref.findtext("fromusr") or ""
                disp = ref.findtext("displayname") or ""
                rc = _ref_summary(rtype, ref.findtext("content") or "")
                who = fromusr or disp  # wxid 会在 build_records 里换成可读名称
                extra = f"引用 {who}：{rc}" if who else f"引用：{rc}"
        except Exception:
            pass
        return "引用回复", content, extra

    if sub == 4:  # 链接
        f = _appmsg_fields(s)
        extra = " | ".join(x for x in [clean(f.get("des", "")), (f.get("url") or "").strip()] if x)
        return "链接", f"[链接] {clean(f.get('title', ''))}", extra

    if sub == 6:  # 文件
        f = _appmsg_fields(s)
        return "文件", f"[文件] {clean(f.get('title', ''))}", clean(f.get("des", ""))

    if sub == 19:  # 合并转发的聊天记录
        f = _appmsg_fields(s)
        return "聊天记录", f"[聊天记录] {clean(f.get('title', ''))}", ""

    if sub == 33:  # 小程序
        f = _appmsg_fields(s)
        return "小程序", f"[小程序] {clean(f.get('title', ''))}", clean(f.get("des", ""))

    if sub == 36:  # 视频号 / 点评 / 公众号等分享卡片
        f = _appmsg_fields(s)
        return "分享", f"[分享] {clean(f.get('title', ''))}", clean(f.get("des", ""))

    if sub == 17:  # 位置共享
        f = _appmsg_fields(s)
        return "位置共享", f"[位置共享] {clean(f.get('title', '')) or '位置共享'}", ""

    if sub == 2000:  # 转账
        f = _appmsg_fields(s)
        return "转账", f"[转账] {clean(f.get('title', ''))}", clean(f.get("des", ""))

    if sub == 2001:  # 红包
        f = _appmsg_fields(s)
        return "红包", f"[红包] {clean(f.get('title', '')) or '微信红包'}", clean(f.get("des", ""))

    # 其它未细分的 appmsg：尽量给出标题
    f = _appmsg_fields(s)
    if f.get("title"):
        return "卡片消息", f"[卡片消息] {clean(f['title'])}", clean(f.get("des", ""))
    return f"未识别(49/{sub})", f"[未识别消息 类型=49/{sub}]", ""


# --------------------------------------------------------------------------
# 读取一个会话
# --------------------------------------------------------------------------
def read_chat(
    db_storage: Path,
    target_username: str,
    target_label: str,
    self_wxid: str,
    self_label: str = SELF_LABEL,
) -> list[dict]:
    """从所有 message/message_*.db 分片里读取 Msg_<md5(target)> 表。"""
    tbl = _msg_table(target_username)
    shards = _msg_table_names(db_storage)
    if not shards:
        raise SystemExit(f"在 {msg_dir} 下没有找到 message_*.db，请确认传入的是解密后的 db_storage 目录。")

    records: list[dict] = []
    seen_server: set[int] = set()
    found_any = False

    for path in shards:
        con = open_db(path)
        try:
            exists = con.execute(
                "select 1 from sqlite_master where type='table' and name=?", (tbl,)
            ).fetchone()
            if not exists:
                continue
            found_any = True
            names = {
                rowid: (name or "")
                for rowid, name in con.execute("select rowid, user_name from Name2Id")
            }
            cur = con.execute(
                'select local_id, sort_seq, server_id, local_type, real_sender_id, '
                f'create_time, message_content from "{tbl}"'
            )
            for local_id, sort_seq, server_id, local_type, rsid, create_time, mc in cur:
                if server_id:
                    if server_id in seen_server:
                        continue
                    seen_server.add(server_id)
                sender_wxid = names.get(rsid, "")
                base = local_type & 0xFFFFFFFF
                if base in (10000, 10002) or not sender_wxid:
                    sender = SYSTEM_LABEL
                elif sender_wxid == self_wxid:
                    sender = self_label
                elif sender_wxid == target_username:
                    sender = target_label
                else:
                    sender = sender_wxid  # 罕见：第三方 wxid，保留原样
                typ, content, extra = parse_message(local_type, mc)
                records.append(
                    dict(
                        sort=sort_seq or 0,
                        ts=create_time or 0,
                        local_id=local_id or 0,
                        sender=sender,
                        typ=typ,
                        content=content,
                        extra=extra,
                    )
                )
        finally:
            con.close()

    if not found_any:
        raise SystemExit(
            f"所有分片中都没有找到表 {tbl}（对方 username={target_username}）。\n"
            "可能原因：该联系人不在当前账号的电脑端聊天记录里（手机端记录未迁移到电脑），"
            "或传入的 db_storage 不对。"
        )
    records.sort(key=lambda r: (r["sort"], r["ts"], r["local_id"]))
    return records


# --------------------------------------------------------------------------
# 输出
# --------------------------------------------------------------------------
def write_csv(records: list[dict], path: Path) -> None:
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["序号", "时间", "发送人", "消息类型", "内容", "附加说明(引用/链接/摘要)"])
        for i, r in enumerate(records, 1):
            w.writerow([i, fmt_time(r["ts"]), r["sender"], r["typ"], r["content"], r["extra"]])


def write_markdown(records: list[dict], path: Path, title: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(f"# {title}\n\n")
        f.write(f"- 导出时间：{_dt.date.today().isoformat()}\n")
        f.write(f"- 时间范围：{fmt_time(records[0]['ts'])} ~ {fmt_time(records[-1]['ts'])}\n")
        f.write(f"- 消息总数：{len(records)} 条\n")
        f.write("- 说明：图片/表情/语音等只保留占位记录，不含原文件；引用回复注明了被引用内容。\n\n---\n\n")
        cur_day = None
        for r in records:
            stamp = fmt_time(r["ts"])
            day = stamp[:10]
            if day != cur_day:
                cur_day = day
                f.write(f"\n## {day}\n\n")
            t = stamp[11:]
            if r["typ"] == "系统消息":
                f.write(f"- `{t}` 〔系统消息〕 {r['content']}\n")
            else:
                line = f"`{t}` **{r['sender']}**：{r['content']}"
                if r["extra"]:
                    line += f"  \n  └ {r['extra']}"
                f.write(line + "\n\n")


def write_html(records: list[dict], path: Path, title: str) -> None:
    def esc(s: str) -> str:
        return html.escape(s).replace("\n", "<br>")

    total = len(records)
    names = {}
    for r in records:
        if r["sender"] != SYSTEM_LABEL:
            names[r["sender"]] = names.get(r["sender"], 0) + 1
    n_sys = total - sum(names.values())
    stat_txt = " · ".join(f"{k} {v} 条" for k, v in names.items())
    if n_sys:
        stat_txt += f" · 系统 {n_sys} 条"

    body: list[str] = []
    cur_day = None
    for r in records:
        stamp = fmt_time(r["ts"])
        day, t = stamp[:10], stamp[11:]
        if day != cur_day:
            cur_day = day
            body.append(f'<div class="daysep"><span>{day}</span></div>')
        if r["sender"] == SYSTEM_LABEL:
            body.append(
                f'<div class="sys"><span class="t">{t}</span> {esc(r["content"])}</div>'
            )
            continue
        side = "me" if r["sender"] == SELF_LABEL else "you"
        extra = f'<div class="extra">{esc(r["extra"])}</div>' if r["extra"] else ""
        tag = "" if r["typ"] == "文本" else f'<span class="tag">{esc(r["typ"])}</span>'
        body.append(
            f'<div class="row {side}"><div class="bubble">'
            f'<div class="meta"><b>{esc(r["sender"])}</b>'
            f'<span class="t">{stamp}</span>{tag}</div>'
            f'<div class="text">{esc(r["content"])}</div>{extra}</div></div>'
        )

    page = f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)}</title>
<style>
*{{box-sizing:border-box}}
body{{margin:0;background:#f2f3f5;font-family:-apple-system,"Segoe UI","Microsoft YaHei",sans-serif;color:#1f2329}}
.wrap{{max-width:860px;margin:0 auto;padding:0 16px 48px}}
header{{position:sticky;top:0;z-index:2;background:#fff;border-bottom:1px solid #e5e6eb;padding:14px 20px;box-shadow:0 1px 4px rgba(0,0,0,.04)}}
header h1{{font-size:18px;margin:0 0 6px}}
header .stats{{font-size:12px;color:#6b7280;line-height:1.7}}
.daysep{{text-align:center;margin:22px 0 10px}}
.daysep span{{display:inline-block;background:#e5e6eb;color:#4e5969;font-size:12px;padding:3px 10px;border-radius:10px}}
.row{{display:flex;margin:8px 0}}
.row.you{{justify-content:flex-start}}
.row.me{{justify-content:flex-end}}
.bubble{{max-width:78%;padding:8px 12px;border-radius:10px;background:#fff;box-shadow:0 1px 2px rgba(0,0,0,.06);font-size:14px;line-height:1.6}}
.row.me .bubble{{background:#d6e9ff}}
.meta{{font-size:11px;color:#6b7280;margin-bottom:2px;display:flex;gap:8px;align-items:baseline;flex-wrap:wrap}}
.meta b{{color:#1f2329;font-weight:600;font-size:12px}}
.meta .t{{color:#86909c}}
.tag{{background:#eef1f4;color:#4e5969;border-radius:4px;padding:0 5px;font-size:11px}}
.text{{white-space:pre-wrap;word-break:break-word}}
.extra{{margin-top:6px;padding:4px 8px;border-left:3px solid #c9cdd4;background:#f7f8fa;color:#4e5969;font-size:12px;border-radius:0 4px 4px 0}}
.sys{{text-align:center;font-size:12px;color:#86909c;margin:10px auto;max-width:80%}}
.sys .t{{margin-right:8px}}
</style></head><body>
<header><h1>{html.escape(title)}</h1>
<div class="stats">时间范围：{fmt_time(records[0]['ts'])} ~ {fmt_time(records[-1]['ts'])}　|　共 {total} 条　|　{stat_txt}<br>
导出时间：{_dt.date.today().isoformat()}　|　图片、表情等仅保留占位记录，不含原文件</div></header>
<div class="wrap">{''.join(body)}</div></body></html>"""
    path.write_text(page, encoding="utf-8")


# --------------------------------------------------------------------------
# 主流程
# --------------------------------------------------------------------------
def build_records(
    db_storage: Path,
    contact_query: str,
    username: str | None = None,
    me: str | None = None,
    self_label: str = SELF_LABEL,
) -> tuple[str, str, list[dict], str]:
    contact_db = db_storage / "contact" / "contact.db"
    contacts = load_contacts(contact_db)
    cmap = {c["username"]: c for c in contacts}

    if username:
        target = cmap.get(username)
        if not target:
            raise SystemExit(f"contact.db 里没有 username={username} 的联系人。")
    else:
        if not contact_query:
            raise SystemExit("请用 --contact 指定对方备注名，或用 --username 指定 wxid。")
        target = find_contact(contacts, contact_query)

    target_username = target["username"]
    target_label = display_name(target, target_username)
    self_wxid = detect_self_wxid(db_storage, target_username, me)
    records = read_chat(db_storage, target_username, target_label, self_wxid, self_label)
    if not records:
        raise SystemExit("该会话没有任何消息。")
    # 把引用回复里的 fromusr（wxid）替换成可读的发送人名称
    for r in records:
        if not r["extra"]:
            continue
        r["extra"] = _humanize_extra(r["extra"], self_wxid, target_username, target_label, self_label)
    return target_username, target_label, records, self_wxid


def _humanize_extra(extra: str, self_wxid: str, target_username: str, target_label: str, self_label: str) -> str:
    """把引用内容里的 wxid 前缀换成「我」/对方名称。"""
    if not extra.startswith("引用 "):
        return extra
    rest = extra[3:]
    for uid, name in ((self_wxid, self_label), (target_username, target_label)):
        if uid and rest.startswith(uid + "："):
            return "引用 " + name + "：" + rest[len(uid) + 1 :]
    return extra


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="wechat4_export",
        description="把微信 4.x 已解密数据库中的单聊记录导出为 HTML / CSV / Markdown（含发言人和时间）。",
    )
    ap.add_argument("--db-storage", required=False, help="解密后的 db_storage 目录路径（wcdb-key-tool decrypt 的 --output）")
    ap.add_argument("--contact", help="对方备注名 / 昵称 / 微信号（与 contact.db 匹配）")
    ap.add_argument("--username", help="直接指定对方 wxid（跳过 --contact 查找）")
    ap.add_argument("--me", help="当前账号自己的 wxid（默认从数据目录名推断，一般不用填）")
    ap.add_argument("--outdir", default="export", help="输出目录（默认 ./export）")
    ap.add_argument("--formats", default="html,csv,md", help="输出格式，逗号分隔：html,csv,md")
    ap.add_argument("--list-contacts", action="store_true", help="只列出 contact.db 中的联系人（排查用）")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = ap.parse_args(argv)

    if not args.db_storage:
        ap.error("缺少 --db-storage 参数（解密后的 db_storage 目录）")
    db_storage = Path(args.db_storage)

    if args.list_contacts:
        for c in load_contacts(db_storage / "contact" / "contact.db"):
            print(f"{c['username']}\t{c.get('remark') or '-'}\t{c.get('nick_name') or '-'}\t{c.get('alias') or '-'}")
        return 0

    target_username, target_label, records, self_wxid = build_records(
        db_storage, args.contact or "", args.username, args.me
    )

    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    formats = [f.strip().lower() for f in args.formats.split(",") if f.strip()]
    title = f"与{target_label}的微信聊天记录"
    written = []
    if "csv" in formats:
        p = outdir / f"{target_label}_聊天记录.csv"
        write_csv(records, p)
        written.append(p)
    if "md" in formats:
        p = outdir / f"{target_label}_聊天记录.md"
        write_markdown(records, p, title)
        written.append(p)
    if "html" in formats:
        p = outdir / f"{target_label}_聊天记录.html"
        write_html(records, p, title)
        written.append(p)

    by_type: dict[str, int] = {}
    by_sender: dict[str, int] = {}
    for r in records:
        by_type[r["typ"]] = by_type.get(r["typ"], 0) + 1
        by_sender[r["sender"]] = by_sender.get(r["sender"], 0) + 1
    print(f"联系人: {target_label} (username={target_username})")
    print(f"消息总数: {len(records)}  时间范围: {fmt_time(records[0]['ts'])} ~ {fmt_time(records[-1]['ts'])}")
    print("发送人分布: " + "，".join(f"{k}={v}" for k, v in by_sender.items()))
    print("消息类型分布: " + "，".join(f"{k}={v}" for k, v in by_type.items()))
    for p in written:
        print(f"已生成: {p}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
