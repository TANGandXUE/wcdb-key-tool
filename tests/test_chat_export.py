# -*- coding: utf-8 -*-
"""用合成数据库对 wcdb_chat_export.py 做端到端测试（不依赖真实微信数据）。

运行：
    python tests/test_export.py
"""
from __future__ import annotations

import csv
import hashlib
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "wcdb_chat_export.py"
sys.path.insert(0, str(ROOT))

import wcdb_chat_export as W  # noqa: E402

SELF = "wxid_meself_1234"
TARGET = "wxid_target1"
TARGET_TABLE = "Msg_" + hashlib.md5(TARGET.encode()).hexdigest()

MSG_DDL = """
CREATE TABLE "{tbl}"(
  local_id INTEGER PRIMARY KEY, server_id INTEGER, local_type INTEGER, sort_seq INTEGER,
  real_sender_id INTEGER, create_time INTEGER, status INTEGER, upload_status INTEGER,
  download_status INTEGER, server_seq INTEGER, origin_source INTEGER, source BLOB,
  message_content TEXT, compress_content TEXT, packed_info_data BLOB,
  WCDB_CT_message_content INTEGER, WCDB_CT_source INTEGER
);
"""


def _make_db(path: Path, ddl: list[str], inserts: list[tuple]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    for s in ddl:
        if isinstance(s, tuple):
            con.execute(*s)
        else:
            con.execute(s)
    for sql, args in inserts:
        con.execute(sql, args)
    con.commit()
    con.close()


def build_fixture(base: Path) -> Path:
    db = base / "wxid_meself_1234_ab12" / "db_storage"
    # ---- contact.db ----
    _make_db(
        db / "contact" / "contact.db",
        [
            "CREATE TABLE contact(username TEXT, alias TEXT, nick_name TEXT, remark TEXT)"
        ],
        [
            ("insert into contact values (?,?,?,?)", (SELF, "me_alias", "我自己", "")),
            ("insert into contact values (?,?,?,?)", (TARGET, "xiaoming", "小明昵称", "小明")),
        ],
    )
    # ---- message_0.db：主分片 ----
    n2i0 = [
        "CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY, is_session INTEGER)",
        ("insert into Name2Id(rowid,user_name,is_session) values (1,?,0)", (SELF,)),
        ("insert into Name2Id(rowid,user_name,is_session) values (2,?,1)", (TARGET,)),
        ("insert into Name2Id(rowid,user_name,is_session) values (3,'',0)", ()),
        MSG_DDL.format(tbl=TARGET_TABLE),
    ]
    quote_xml = (
        '<?xml version="1.0"?><msg><appmsg><title>好的</title><type>57</type>'
        "<refermsg><type>1</type><fromusr>" + TARGET + "</fromusr>"
        "<displayname>小明</displayname><content>明天几点见</content></refermsg>"
        "</appmsg></msg>"
    )
    link_xml = (
        '<msg><appmsg><title>一篇文章</title><des>摘要</des>'
        "<url>https://example.com/a</url><type>4</type></appmsg></msg>"
    )
    rows = [
        # (local_id, server_id, local_type, sort_seq, real_sender_id, create_time, content)
        (1, 9001, 10000, 1700000000000, 3, 1700000000, "以上是打招呼的消息"),
        (2, 9002, 1, 1700000001000, 2, 1700000001, "你好"),
        (3, 9003, 1, 1700000002000, 1, 1700000002, "你好呀"),
        (4, 9004, (57 << 32) | 49, 1700000003000, 1, 1700000003, quote_xml),
        (5, 9005, 3, 1700000004000, 2, 1700000004, "<img aeskey='x'/>"),
        (6, 9006, 47, 1700000005000, 1, 1700000005, "<msg><emoji type='2'/></msg>"),
        (7, 9007, (4 << 32) | 49, 1700000006000, 2, 1700000006, link_xml),
        (8, 9008, 10000, 1700000007000, 3, 1700000007,
         '<sysmsg type="revokemsg"><revokemsg><content>"小明" 撤回了一条消息</content></revokemsg></sysmsg>'),
    ]
    ins = []
    for lid, sid, lt, ss, rs, ts, mc in rows:
        ins.append((
            f'insert into "{TARGET_TABLE}"(local_id,server_id,local_type,sort_seq,real_sender_id,create_time,message_content) '
            "values (?,?,?,?,?,?,?)",
            (lid, sid, lt, ss, rs, ts, mc),
        ))
    # 压缩正文（需要 zstandard）
    try:
        import zstandard  # noqa: F401
        comp = W._zstd.ZstdCompressor().compress("压缩消息".encode("utf-8"))
        ins.append((
            f'insert into "{TARGET_TABLE}"(local_id,server_id,local_type,sort_seq,real_sender_id,create_time,message_content,WCDB_CT_message_content) '
            "values (?,?,?,?,?,?,?,?)",
            (9, 9009, 1, 1700000008000, 2, 1700000008, comp, 4),
        ))
        has_zstd = True
    except Exception:
        has_zstd = False
    _make_db(db / "message" / "message_0.db", n2i0, ins)

    # ---- message_1.db：第二个分片，包含同一会话的后续消息 + 一个无关会话 ----
    other_tbl = "Msg_" + hashlib.md5(b"wxid_someone_else").hexdigest()
    n2i1 = [
        "CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY, is_session INTEGER)",
        ("insert into Name2Id(rowid,user_name,is_session) values (1,?,0)", (SELF,)),
        ("insert into Name2Id(rowid,user_name,is_session) values (2,?,1)", (TARGET,)),
        MSG_DDL.format(tbl=TARGET_TABLE),
        MSG_DDL.format(tbl=other_tbl),
    ]
    ins1 = [
        (
            f'insert into "{TARGET_TABLE}"(local_id,server_id,local_type,sort_seq,real_sender_id,create_time,message_content) '
            "values (?,?,?,?,?,?,?)",
            (1, 9010, 1, 1700000009000, 2, 1700000009, "分片二的消息"),
        ),
        (
            f'insert into "{other_tbl}"(local_id,server_id,local_type,sort_seq,real_sender_id,create_time,message_content) '
            "values (?,?,?,?,?,?,?)",
            (1, 9011, 1, 1700000010000, 1, 1700000010, "别人的消息"),
        ),
    ]
    _make_db(db / "message" / "message_1.db", n2i1, ins1)
    return db


class ParseTests(unittest.TestCase):
    def test_placeholder_types(self):
        self.assertEqual(W.parse_message(3, "<img/>"), ("图片", "[图片]", ""))
        self.assertEqual(W.parse_message(47, "<msg/>"), ("表情", "[表情]", ""))
        self.assertEqual(W.parse_message(1, "hi"), ("文本", "hi", ""))

    def test_quote(self):
        xml = (
            '<msg><appmsg><title>好的</title><type>57</type><refermsg><type>1</type>'
            "<fromusr>wxid_a</fromusr><content>原文</content></refermsg></appmsg></msg>"
        )
        typ, content, extra = W.parse_message((57 << 32) | 49, xml)
        self.assertEqual(typ, "引用回复")
        self.assertEqual(content, "好的")
        self.assertEqual(extra, "引用 wxid_a：原文")

    def test_xml_system_message(self):
        xml = '<sysmsg type="revokemsg"><revokemsg><content>你撤回了一条消息</content></revokemsg></sysmsg>'
        self.assertEqual(W.parse_message(10000, xml), ("系统消息", "你撤回了一条消息", ""))


class EndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="wechat4_export_test_"))
        cls.db = build_fixture(cls.tmp)
        cls.out = cls.tmp / "out"
        env = dict(os.environ)
        # 让子进程能找到 zstandard（如果装在本地 pylibs 里）
        extra = ROOT.parent / "wechat_export" / "work" / "pylibs"
        if extra.exists():
            env["PYTHONPATH"] = str(extra) + os.pathsep + env.get("PYTHONPATH", "")
        cls.env = env
        r = subprocess.run(
            [sys.executable, str(SCRIPT), "--db-storage", str(cls.db),
             "--contact", "小明", "--outdir", str(cls.out)],
            capture_output=True, text=True, encoding="utf-8", errors="replace", env=cls.env,
        )
        cls.res = r
        cls.has_zstd = "消息总数: 10" in r.stdout

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_exit_code(self):
        self.assertEqual(self.res.returncode, 0, self.res.stdout + self.res.stderr)
        self.assertIn("消息总数: 10" if self.has_zstd else "消息总数: 9", self.res.stdout)

    def test_outputs_exist(self):
        for ext in ("html", "csv", "md"):
            p = self.out / f"小明_聊天记录.{ext}"
            self.assertTrue(p.exists() and p.stat().st_size > 0, f"missing {p}")

    def test_csv_content(self):
        with open(self.out / "小明_聊天记录.csv", encoding="utf-8-sig", newline="") as f:
            rows = list(csv.DictReader(f))
        self.assertEqual(len(rows), 10 if self.has_zstd else 9)
        self.assertEqual(rows[0]["发送人"], "系统")
        self.assertEqual(rows[0]["内容"], "以上是打招呼的消息")
        self.assertEqual(rows[1]["发送人"], "小明")
        self.assertEqual(rows[2]["发送人"], "我")
        # 引用被换成了可读名字
        self.assertEqual(rows[3]["消息类型"], "引用回复")
        self.assertEqual(rows[3]["内容"], "好的")
        self.assertEqual(rows[3]["附加说明(引用/链接/摘要)"], "引用 小明：明天几点见")
        self.assertEqual(rows[4]["内容"], "[图片]")
        self.assertEqual(rows[5]["内容"], "[表情]")
        self.assertEqual(rows[6]["消息类型"], "链接")
        self.assertIn("一篇文章", rows[6]["内容"])
        self.assertIn("https://example.com/a", rows[6]["附加说明(引用/链接/摘要)"])
        self.assertEqual(rows[7]["内容"], '"小明" 撤回了一条消息')
        idx = 8
        if self.has_zstd:
            self.assertEqual(rows[8]["内容"], "压缩消息")
            idx = 9
        # 分片 2 的消息排在最后（时间更晚）
        self.assertEqual(rows[idx]["内容"], "分片二的消息")
        self.assertEqual(rows[idx]["发送人"], "小明")
        # 时间格式
        self.assertRegex(rows[1]["时间"], r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")

    def test_md_content(self):
        md = (self.out / "小明_聊天记录.md").read_text(encoding="utf-8")
        self.assertIn("**我**：你好呀", md)
        self.assertIn("**小明**：你好", md)
        self.assertIn("└ 引用 小明：明天几点见", md)
        self.assertIn("〔系统消息〕", md)

    def test_html_content(self):
        html = (self.out / "小明_聊天记录.html").read_text(encoding="utf-8")
        self.assertIn("与小明", html)
        self.assertIn("你好呀", html)
        self.assertIn("[图片]", html)
        self.assertEqual(html.count('class="row me"'), 3)   # 2 条文本 + 1 条表情
        self.assertEqual(html.count('class="row you"'), 5 if self.has_zstd else 4)

    def test_lookup_by_alias_and_nick(self):
        for q in ("xiaoming", "小明昵称"):
            r = subprocess.run(
                [sys.executable, str(SCRIPT), "--db-storage", str(self.db),
                 "--contact", q, "--outdir", str(self.tmp / ("out_" + q)), "--formats", "csv"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", env=self.env,
            )
            self.assertEqual(r.returncode, 0, r.stderr)

    def test_list_contacts(self):
        r = subprocess.run(
            [sys.executable, str(SCRIPT), "--db-storage", str(self.db), "--list-contacts"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", env=self.env,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("小明", r.stdout)

    def test_unknown_contact_fails_cleanly(self):
        r = subprocess.run(
            [sys.executable, str(SCRIPT), "--db-storage", str(self.db),
             "--contact", "不存在的人", "--outdir", str(self.tmp / "none")],
            capture_output=True, text=True, encoding="utf-8", errors="replace", env=self.env,
        )
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("没有找到", r.stderr + r.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
