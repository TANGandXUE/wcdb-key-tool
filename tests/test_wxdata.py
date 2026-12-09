"""wxdata 自动化单元测试套件（离线构造测试夹具，不涉及真实隐私数据）。"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import hashlib
import hmac as hmac_mod
import json
import os
import sqlite3
import struct
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import wcdb_key_tool_windows as _wcdb
from wxdata.cleaner import (
    assign_sessions,
    build_llm_blocks,
    clean_message,
    compute_day_stats,
    extract_and_clean_messages,
)
from wxdata.exporters import export_all_formats
from wxdata.sns import extract_sns_moments, parse_sns_xml
from wxdata.state import load_state, save_state
from wxdata.sync import merge_encrypted_wal, parse_committed_wal_frames


def _aes_cbc_encrypt_raw(key: bytes, iv: bytes, data: bytes) -> bytes:
    """使用 Windows CNG bcrypt.dll 做无 padding AES-256-CBC 加密以构造真实 SQLCipher4 夹具。"""
    bcrypt = _wcdb._bcrypt
    h_alg = wt.HANDLE()
    assert bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(h_alg), "AES", None, 0) == 0
    try:
        mode = "ChainingModeCBC\x00".encode("utf-16-le")
        assert bcrypt.BCryptSetProperty(h_alg, "ChainingMode", mode, len(mode), 0) == 0
        h_key = wt.HANDLE()
        assert bcrypt.BCryptGenerateSymmetricKey(h_alg, ctypes.byref(h_key), None, 0, key, len(key), 0) == 0
        try:
            iv_buf = ctypes.create_string_buffer(iv, len(iv))
            out_buf = ctypes.create_string_buffer(len(data))
            rlen = ctypes.c_ulong(0)
            assert bcrypt.BCryptEncrypt(
                h_key, data, len(data), None, iv_buf, len(iv), out_buf, len(out_buf), ctypes.byref(rlen), 0
            ) == 0
            return out_buf.raw[: rlen.value]
        finally:
            bcrypt.BCryptDestroyKey(h_key)
    finally:
        bcrypt.BCryptCloseAlgorithmProvider(h_alg, 0)


def _encrypt_sqlcipher4_page(plain_page: bytes, pgno: int, enc_key: bytes, db_salt: bytes, iv: bytes) -> bytes:
    assert len(plain_page) == 4096
    mac_salt = bytes(b ^ 0x3A for b in db_salt)
    mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, mac_salt, 2, dklen=32)

    if pgno == 1:
        body = _aes_cbc_encrypt_raw(enc_key, iv, plain_page[16:4016])
        hmac_input = body + iv
        hm = hmac_mod.new(mac_key, hmac_input, hashlib.sha512)
        hm.update(struct.pack("<I", 1))
        return db_salt + body + iv + hm.digest()
    else:
        body = _aes_cbc_encrypt_raw(enc_key, iv, plain_page[:4016])
        hmac_input = body + iv
        hm = hmac_mod.new(mac_key, hmac_input, hashlib.sha512)
        hm.update(struct.pack("<I", pgno))
        return body + iv + hm.digest()


def _make_reserved80_sqlite_bytes(setup_sql: list[str]) -> bytes:
    """构造带 SQLCipher4 reserve_size=80 的标准 SQLite 文件字节流。"""
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, "t.db")
        c = sqlite3.connect(p)
        c.execute("PRAGMA page_size=4096")
        for s in setup_sql:
            c.execute(s)
        c.commit()
        c.close()
        with open(p, "rb") as f:
            raw = bytearray(f.read())

    raw[20] = 80
    n_pages = len(raw) // 4096
    for pg in range(n_pages):
        base = pg * 4096
        hdr_off = 100 if pg == 0 else 0
        ptype = raw[base + hdr_off]
        if ptype not in (0x02, 0x05, 0x0A, 0x0D):
            continue
        hdr_sz = 12 if ptype in (0x02, 0x05) else 8
        ncells = struct.unpack_from(">H", raw, base + hdr_off + 3)[0]
        cell_start = struct.unpack_from(">H", raw, base + hdr_off + 5)[0]
        if cell_start == 0:
            cell_start = 65536
        block_len = 4096 - cell_start
        new_start = cell_start - 80
        raw[base + new_start: base + new_start + block_len] = raw[base + cell_start: base + 4096]
        raw[base + 4016: base + 4096] = b"\x00" * 80
        struct.pack_into(">H", raw, base + hdr_off + 5, new_start)
        ptr_base = base + hdr_off + hdr_sz
        for i in range(ncells):
            ptr = struct.unpack_from(">H", raw, ptr_base + i * 2)[0]
            struct.pack_into(">H", raw, ptr_base + i * 2, ptr - 80)
    return bytes(raw)


class TestSqlcipherWalMerge(unittest.TestCase):
    def test_wal_merge_committed_vs_uncommitted_and_old_salt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # 1. 创建带 reserve=80 的原始 SQLite（含表 items 与第1条记录）
            base_bytes = _make_reserved80_sqlite_bytes([
                "CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)",
                "INSERT INTO items VALUES (1, 'from_base')",
            ])
            base_pages = len(base_bytes) // 4096

            # 2. 修改并插入第2条记录得到 updated.db，用于提取变化后的页面
            upd_db = os.path.join(td, "upd.db")
            with open(upd_db, "wb") as f:
                f.write(base_bytes)
            conn = sqlite3.connect(upd_db)
            conn.execute("INSERT INTO items VALUES (2, 'from_wal_commit')")
            conn.commit()
            conn.close()
            with open(upd_db, "rb") as f:
                upd_bytes = f.read()
            upd_pages = len(upd_bytes) // 4096

            # 3. 加密 base.db 为 SQLCipher4 密文文件
            enc_key = hashlib.sha256(b"unit-test-key").digest()
            db_salt = b"\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff\x00"
            iv = b"\x01" * 16
            enc_base = b"".join(
                _encrypt_sqlcipher4_page(base_bytes[i * 4096: (i + 1) * 4096], i + 1, enc_key, db_salt, iv)
                for i in range(base_pages)
            )
            enc_db_path = os.path.join(td, "enc.db")
            with open(enc_db_path, "wb") as f:
                f.write(enc_base)

            # 4. 解密主库到 plain.db
            plain_out = os.path.join(td, "plain.db")
            self.assertTrue(_wcdb._decrypt_database(enc_db_path, plain_out, enc_key))

            # 5. 构造加密 WAL：包含 upd_bytes 的全部变更页（commit），外加 1 个未提交脏页 & 1 个旧盐值帧
            s1, s2 = 0xAABBCCDD, 0x11223344
            wal_hdr = struct.pack(">IIIIIIII", 0x377F0682, 3007000, 4096, 1, s1, s2, 0, 0)
            wal_buf = bytearray(wal_hdr)

            changed = [i + 1 for i in range(upd_pages) if i >= base_pages or upd_bytes[i * 4096:(i + 1) * 4096] != base_bytes[i * 4096:(i + 1) * 4096]]
            self.assertTrue(len(changed) >= 1)
            for idx, pgno in enumerate(changed):
                db_sz = upd_pages if idx == len(changed) - 1 else 0
                fhdr = struct.pack(">IIIIII", pgno, db_sz, s1, s2, 0, 0)
                epage = _encrypt_sqlcipher4_page(upd_bytes[(pgno - 1) * 4096: pgno * 4096], pgno, enc_key, db_salt, iv)
                wal_buf.extend(fhdr + epage)

            # 追加未提交脏页（db_sz=0，且用损坏页数据，绝不应被应用）
            wal_buf.extend(struct.pack(">IIIIII", 2, 0, s1, s2, 0, 0) + b"\xff" * 4096)
            # 追加旧 checkpoint 盐值帧（即使 db_sz>0 也绝不应被应用）
            wal_buf.extend(struct.pack(">IIIIII", 2, upd_pages, s1 ^ 1, s2, 0, 0) + b"\xee" * 4096)

            wal_path = os.path.join(td, "enc.db-wal")
            with open(wal_path, "wb") as f:
                f.write(wal_buf)

            frames, committed_pages = parse_committed_wal_frames(bytes(wal_buf))
            self.assertEqual(len(frames), len(changed))
            self.assertEqual(committed_pages, upd_pages)

            applied = merge_encrypted_wal(wal_path, plain_out, enc_key, db_salt)
            self.assertEqual(applied, len(changed))

            conn = sqlite3.connect(plain_out)
            try:
                self.assertEqual(conn.execute("PRAGMA quick_check").fetchone()[0], "ok")
                rows = conn.execute("SELECT id, val FROM items ORDER BY id").fetchall()
            finally:
                conn.close()
            self.assertEqual(rows, [(1, "from_base"), (2, "from_wal_commit")])


class TestCleanerAndExporters(unittest.TestCase):
    def _make_sample_decrypted_env(self, td: str) -> tuple[str, str]:
        decrypted = os.path.join(td, "decrypted")
        os.makedirs(os.path.join(decrypted, "contact"), exist_ok=True)
        os.makedirs(os.path.join(decrypted, "message"), exist_ok=True)

        cconn = sqlite3.connect(os.path.join(decrypted, "contact", "contact.db"))
        cconn.execute("CREATE TABLE contact (username TEXT, remark TEXT, nick_name TEXT, alias TEXT)")
        cconn.execute("INSERT INTO contact VALUES ('wxid_gf', '宝贝', '小美', 'gf_alias')")
        cconn.execute("INSERT INTO contact VALUES ('wxid_me', '', '我', 'me_alias')")
        cconn.commit()
        cconn.close()

        mconn = sqlite3.connect(os.path.join(decrypted, "message", "message_0.db"))
        mconn.execute("CREATE TABLE Name2Id (user_name TEXT PRIMARY KEY)")
        mconn.execute("INSERT INTO Name2Id VALUES ('wxid_me')")
        mconn.execute("INSERT INTO Name2Id VALUES ('wxid_gf')")
        tbl = "Msg_" + hashlib.md5(b"wxid_gf").hexdigest()
        mconn.execute(f"""
            CREATE TABLE "{tbl}" (
                local_id INTEGER PRIMARY KEY AUTOINCREMENT,
                server_id INTEGER,
                local_type INTEGER,
                create_time INTEGER,
                real_sender_id INTEGER,
                message_content TEXT,
                packed_info_data BLOB,
                WCDB_CT_message_content INTEGER
            )
        """)

        ts1 = int(datetime(2026, 12, 8, 23, 30, 0).timestamp())
        ts2 = int(datetime(2026, 12, 9, 1, 30, 0).timestamp())   # 凌晨1:30，在 04:00 日切下应归属 2026-12-08
        ts3 = int(datetime(2026, 12, 9, 1, 30, 15).timestamp())  # 15秒后连发
        ts4 = int(datetime(2026, 12, 9, 10, 0, 0).timestamp())   # 次日上午

        quote_xml = "<msg><appmsg><title>好呀</title><refermsg><displayname>我</displayname><type>1</type><content>明天吃火锅吗</content><svrid>1001</svrid></refermsg></appmsg></msg>"
        transfer_xml = "<msg><appmsg><wcpayinfo><feedesc>￥520.00</feedesc><pay_memo>七夕快乐</pay_memo></wcpayinfo></appmsg></msg>"

        mconn.executemany(
            f'INSERT INTO "{tbl}" (server_id, local_type, create_time, real_sender_id, message_content, packed_info_data, WCDB_CT_message_content) VALUES (?, ?, ?, ?, ?, NULL, NULL)',
            [
                (1001, 1, ts1, 1, "明天吃火锅吗，验证码 884512 手机号 13812345678"),
                (1002, (57 << 32) | 49, ts2, 2, quote_xml),
                (1003, 1, ts3, 2, "顺便买奶茶"),
                (1004, (2000 << 32) | 49, ts4, 1, transfer_xml),
            ],
        )
        mconn.commit()
        mconn.close()
        return decrypted, tbl

    def test_cutoff_sessions_llm_blocks_redaction_and_incremental(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            decrypted, _ = self._make_sample_decrypted_env(td)
            msg_dbs = [os.path.join(decrypted, "message", "message_0.db")]
            contact = {"username": "wxid_gf", "remark": "宝贝", "nick_name": "小美", "alias": "gf_alias", "display_name": "宝贝"}
            c_map = {"wxid_gf": contact}

            msgs = extract_and_clean_messages(
                msg_dbs,
                contact,
                c_map,
                "wxid_me",
                decrypted_dir=decrypted,
                day_cutoff="04:00",
                session_gap_minutes=30,
                redact="strict",
            )
            self.assertEqual(len(msgs), 4)
            # 凌晨1:30 归入 2026-12-08
            self.assertEqual(msgs[1]["diary_date"], "2026-12-08")
            self.assertEqual(msgs[1]["date"], "2026-12-09")
            # 脱敏校验
            self.assertIn("[验证码已脱敏]", msgs[0]["content"])
            self.assertIn("138****5678", msgs[0]["content"])
            self.assertEqual(msgs[3]["extra"]["amount"], "[已脱敏]")
            # 会话分段：23:30 -> 01:30 间隔2小时应分为2个session
            self.assertEqual(msgs[0]["session_id"], "2026-12-08#01")
            self.assertEqual(msgs[1]["session_id"], "2026-12-08#02")
            self.assertEqual(msgs[3]["diary_date"], "2026-12-09")

            # LLM 连发合并块
            day_msgs = [m for m in msgs if m["diary_date"] == "2026-12-08"]
            stats = compute_day_stats(day_msgs)
            self.assertEqual(stats["total_messages"], 3)
            self.assertEqual(stats["session_count"], 2)

            blocks = build_llm_blocks(
                [
                    {"session_id": "s1", "sender": "宝贝", "is_self": False, "time": "01:30:00", "timestamp": 100, "type": "text", "content": "A"},
                    {"session_id": "s1", "sender": "宝贝", "is_self": False, "time": "01:30:10", "timestamp": 110, "type": "text", "content": "B"},
                ],
                merge_burst_seconds=60,
            )
            self.assertEqual(len(blocks), 1)
            self.assertEqual(blocks[0]["content"], "A\nB")
            self.assertEqual(blocks[0]["msg_count"], 2)

            # 多格式导出 + 增量幂等性校验
            out_dir = os.path.join(td, "exports")
            meta = {
                "contact_username": "wxid_gf",
                "contact_display_name": "宝贝",
                "exported_at": "2026-12-09 14:30:00",
                "total_messages": len(msgs),
                "exported_images": 0,
            }
            res1 = export_all_formats(
                out_dir, meta, msgs,
                formats={"db", "json", "jsonl", "md"},
                split_mode="both",
                with_stats=True,
                merge_burst_seconds=60,
                incremental=True,
            )
            self.assertEqual(res1["updated_dates"], ["2026-12-08", "2026-12-09"])
            self.assertTrue(os.path.exists(os.path.join(out_dir, "chat.db")))
            self.assertTrue(os.path.exists(os.path.join(out_dir, "chat.json")))
            self.assertTrue(os.path.exists(os.path.join(out_dir, "chat.jsonl")))
            self.assertTrue(os.path.exists(os.path.join(out_dir, "chat_all.md")))
            self.assertTrue(os.path.exists(os.path.join(out_dir, "daily", "index.json")))
            self.assertTrue(os.path.exists(os.path.join(out_dir, "daily", "2026-12-08.json")))
            self.assertTrue(os.path.exists(os.path.join(out_dir, "daily", "2026-12-08.jsonl")))
            self.assertTrue(os.path.exists(os.path.join(out_dir, "daily", "2026-12-08.md")))

            # 第二次增量：无变动，updated_dates 应为空
            res2 = export_all_formats(
                out_dir, meta, msgs,
                formats={"db", "json", "jsonl", "md"},
                split_mode="both",
                with_stats=True,
                merge_burst_seconds=60,
                prev_day_hashes=res1["day_hashes"],
                incremental=True,
            )
            self.assertEqual(res2["updated_dates"], [])


class TestSnsAndCliJsonOutput(unittest.TestCase):
    def test_sns_xml_parse_and_export(self) -> None:
        xml = """
        <SnsDataItem>
          <b_deleted>0</b_deleted>
          <TimelineObject>
            <username>wxid_gf</username>
            <nickname>小美</nickname>
            <createTime>1765242000</createTime>
            <contentDesc>今天天气真好</contentDesc>
            <location city="上海市" poiName="外滩" latitude="31.23" longitude="121.49" />
            <ContentObject>
              <mediaList>
                <media><type>2</type><url>https://example.com/1.jpg</url><thumb>https://example.com/t.jpg</thumb><description>pic</description></media>
              </mediaList>
            </ContentObject>
          </TimelineObject>
          <comment_user_list>
            <item><username>wxid_me</username><nickname>我</nickname><content>好看！</content></item>
          </comment_user_list>
        </SnsDataItem>
        """
        post = parse_sns_xml(xml, 123456, "wxid_gf")
        self.assertEqual(post["username"], "wxid_gf")
        self.assertEqual(post["text"], "今天天气真好")
        self.assertEqual(post["location"]["poiname"], "外滩")
        self.assertEqual(len(post["media"]), 1)
        self.assertEqual(len(post["comments"]), 1)

    def test_appmsg_miniprogram_emoji_and_voip_parsing(self) -> None:
        t1, _, c1, _, _ = clean_message((8 << 32) | 49, "<msg><appmsg><title></title></appmsg></msg>")
        self.assertEqual((t1, c1), ("emoji", "[表情]"))

        mp_xml = "<msg><appmsg><title>美团点餐</title><sourcedisplayname>美团外卖</sourcedisplayname></appmsg></msg>"
        t2, _, c2, _, e2 = clean_message((33 << 32) | 49, mp_xml)
        self.assertEqual(t2, "miniprogram")
        self.assertIn("美团外卖", c2)
        self.assertEqual(e2["title"], "美团点餐")

        voip_xml = "<voipmsg><VoIPBubbleMsg><msg>通话时长 05:20</msg></VoIPBubbleMsg><duration>320</duration><room_type>1</room_type></voipmsg>"
        t3, _, c3, _, e3 = clean_message(50, voip_xml)
        self.assertEqual(t3, "voip")
        self.assertEqual(c3, "[语音通话] 通话时长 05:20")
        self.assertEqual(e3["duration_s"], 320)

    def test_cli_schema_and_json_output_envelope(self) -> None:
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        proc = subprocess.run(
            [sys.executable, os.path.join(root, "wxdata.py"), "schema", "--json-output"],
            capture_output=True, text=True, cwd=root,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        lines = [ln for ln in proc.stdout.strip().splitlines() if ln.strip()]
        self.assertEqual(len(lines), 1)
        payload = json.loads(lines[0])
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["command"], "schema")
        self.assertIn("sns", payload["data"]["commands"])


if __name__ == "__main__":
    unittest.main()
