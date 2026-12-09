"""Layer 1: 实时采集、按需快速解密与 SQLCipher4 加密 WAL 帧合并。"""
from __future__ import annotations

import hashlib
import hmac as hmac_mod
import json
import os
import re
import shutil
import sqlite3
import struct
import tempfile
import time
from typing import Any

import wcdb_key_tool_windows as _wcdb
from wxdata import atomic_write_text
from wxdata.keystore import ensure_db_keys, ensure_image_keys, infer_account_dir, infer_wxid

PAGE_SZ = _wcdb.PAGE_SZ
SALT_SZ = _wcdb.SALT_SZ
KEY_SZ = _wcdb.KEY_SZ
HMAC_SZ = _wcdb.HMAC_SZ
RESERVE_SZ = _wcdb.RESERVE_SZ

WAL_MAGIC_LE = 0x377F0682
WAL_MAGIC_BE = 0x377F0683
WAL_HEADER_SZ = 32
WAL_FRAME_HEADER_SZ = 24

_CORE_REL_PATTERNS = (
    re.compile(r"^contact[/\\]contact\.db$", re.IGNORECASE),
    re.compile(r"^message[/\\]message_\d+\.db$", re.IGNORECASE),
    re.compile(r"^hardlink[/\\]hardlink\.db$", re.IGNORECASE),
    re.compile(r"^message[/\\]media_\d+\.db$", re.IGNORECASE),
    re.compile(r"^general[/\\]general\.db$", re.IGNORECASE),
    re.compile(r"^sns[/\\]sns\.db$", re.IGNORECASE),
)


def is_core_db(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/")
    return any(p.match(norm) for p in _CORE_REL_PATTERNS)


def verify_wal_page_hmac(enc_page: bytes, pgno: int, mac_key: bytes) -> bool:
    """校验 SQLCipher4 WAL 帧内加密页的 HMAC-SHA512。"""
    if len(enc_page) != PAGE_SZ:
        return False
    start = SALT_SZ if pgno == 1 else 0
    hmac_data = enc_page[start: PAGE_SZ - RESERVE_SZ + _wcdb.IV_SZ]
    stored_hmac = enc_page[PAGE_SZ - HMAC_SZ: PAGE_SZ]
    hm = hmac_mod.new(mac_key, hmac_data, hashlib.sha512)
    hm.update(struct.pack("<I", pgno))
    return hm.digest() == stored_hmac


def parse_committed_wal_frames(wal_data: bytes) -> tuple[list[tuple[int, bytes]], int]:
    """按 SQLite WAL 规范解析已提交事务帧，跳过旧 checkpoint 盐值帧与未提交尾部帧。

    Returns:
        ([(pgno, enc_page_4096), ...], committed_db_pages)
    """
    if len(wal_data) < WAL_HEADER_SZ:
        return [], 0

    magic, _fmt, pgsz, _ckpt, s1, s2, _c1, _c2 = struct.unpack_from(">IIIIIIII", wal_data, 0)
    if magic not in (WAL_MAGIC_LE, WAL_MAGIC_BE) or pgsz != PAGE_SZ:
        return [], 0

    frame_stride = WAL_FRAME_HEADER_SZ + pgsz
    offset = WAL_HEADER_SZ

    committed_frames: list[tuple[int, bytes]] = []
    pending_tx: list[tuple[int, bytes]] = []
    committed_db_pages = 0

    while offset + frame_stride <= len(wal_data):
        pgno, db_sz, fs1, fs2, _fc1, _fc2 = struct.unpack_from(">IIIIII", wal_data, offset)
        enc_page = wal_data[offset + WAL_FRAME_HEADER_SZ: offset + frame_stride]
        offset += frame_stride

        if (fs1, fs2) != (s1, s2) or pgno < 1:
            # 遇上旧 checkpoint 残留帧直接停止，防止把旧页覆盖到新库上
            break

        pending_tx.append((pgno, enc_page))
        if db_sz > 0:
            committed_frames.extend(pending_tx)
            pending_tx.clear()
            committed_db_pages = db_sz

    return committed_frames, committed_db_pages


def merge_encrypted_wal(
    wal_path: str,
    plain_db_path: str,
    enc_key: bytes,
    db_salt: bytes,
) -> int:
    """将加密的 -wal 中有效已提交帧逐页解密并覆盖写入明文 SQLite 文件。"""
    if not os.path.exists(wal_path) or os.path.getsize(wal_path) <= WAL_HEADER_SZ:
        return 0

    with open(wal_path, "rb") as f:
        wal_data = f.read()

    frames, committed_db_pages = parse_committed_wal_frames(wal_data)
    if not frames:
        return 0

    mac_salt = bytes(b ^ 0x3A for b in db_salt)
    mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, mac_salt, 2, dklen=KEY_SZ)

    # 同一页号在 WAL 中多次出现时，按顺序后写覆盖前写，先做 HMAC 校验
    applied = 0
    with open(plain_db_path, "r+b") as fp:
        for pgno, enc_page in frames:
            if not verify_wal_page_hmac(enc_page, pgno, mac_key):
                raise RuntimeError(f"WAL frame HMAC 校验失败 (pgno={pgno})")
            dec_page = _wcdb._decrypt_page(enc_key, enc_page, pgno)
            fp.seek((pgno - 1) * PAGE_SZ)
            fp.write(dec_page)
            applied += 1
        if committed_db_pages > 0:
            fp.flush()
            fp.truncate(committed_db_pages * PAGE_SZ)

    return applied


def _copy_readonly_snapshot(src_path: str, dst_path: str) -> bool:
    if not os.path.exists(src_path):
        return False
    os.makedirs(os.path.dirname(dst_path), exist_ok=True)
    with open(src_path, "rb") as fin, open(dst_path, "wb") as fout:
        shutil.copyfileobj(fin, fout, length=1024 * 1024)
    return True


def _decrypt_db_with_wal_snapshot(
    src_db: str,
    out_plain_db: str,
    enc_key: bytes,
    include_wal: bool = True,
) -> dict[str, Any]:
    """只读快照拷贝 .db 与 -wal，完成主库解密、WAL 合并、SQLite 完整性检查后原子落盘。"""
    with tempfile.TemporaryDirectory(prefix="wxdata_snap_") as tmpdir:
        snap_db = os.path.join(tmpdir, "src.db")
        snap_wal = os.path.join(tmpdir, "src.db-wal")
        tmp_out = os.path.join(tmpdir, "plain.db")

        _copy_readonly_snapshot(src_db, snap_db)
        has_wal = include_wal and _copy_readonly_snapshot(src_db + "-wal", snap_wal)

        with open(snap_db, "rb") as fin:
            page1 = fin.read(PAGE_SZ)
        if len(page1) < PAGE_SZ:
            raise RuntimeError(f"数据库文件过小: {src_db}")
        db_salt = page1[:SALT_SZ]

        if not _wcdb._decrypt_database(snap_db, tmp_out, enc_key):
            raise RuntimeError(f"主数据库解密或 HMAC 校验失败: {src_db}")

        wal_frames_applied = 0
        if has_wal:
            wal_frames_applied = merge_encrypted_wal(snap_wal, tmp_out, enc_key, db_salt)

        # 验证 SQLite 完整性
        conn = sqlite3.connect(tmp_out)
        try:
            chk = conn.execute("PRAGMA quick_check").fetchone()
            if not chk or chk[0] != "ok":
                raise RuntimeError(f"SQLite quick_check 异常: {chk}")
        finally:
            conn.close()

        os.makedirs(os.path.dirname(os.path.abspath(out_plain_db)), exist_ok=True)
        stage_path = out_plain_db + ".tmp"
        shutil.copyfile(tmp_out, stage_path)
        os.replace(stage_path, out_plain_db)

    return {
        "wal_present": has_wal,
        "wal_frames_applied": wal_frames_applied,
        "output_bytes": os.path.getsize(out_plain_db),
    }


def _file_fingerprint(db_path: str, include_wal: bool) -> dict[str, Any]:
    st = os.stat(db_path)
    fp: dict[str, Any] = {"db_mtime": st.st_mtime_ns, "db_size": st.st_size, "wal_mtime": 0, "wal_size": 0}
    wal = db_path + "-wal"
    if include_wal and os.path.exists(wal):
        wst = os.stat(wal)
        fp["wal_mtime"] = wst.st_mtime_ns
        fp["wal_size"] = wst.st_size
    return fp


def _load_manifest(path: str) -> dict[str, Any]:
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {}


def sync_databases(
    db_dir: str | None = None,
    decrypted_dir: str = "decrypted",
    *,
    scope: str = "core",
    include_wal: bool = True,
    force_rescan_keys: bool = False,
    force_decrypt: bool = False,
    check_image_keys: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """同步并解密微信数据库（支持 core/all 范围与 WAL 实时合并）。"""
    t0 = time.time()
    resolved_db_dir = db_dir or _wcdb.auto_detect_db_dir()
    if not resolved_db_dir or not os.path.isdir(resolved_db_dir):
        raise RuntimeError("未能找到微信 db_storage 目录，请指定 --db-dir 或检查微信是否已登录")

    db_files, _salt_to_dbs = _wcdb.collect_db_files(resolved_db_dir)
    if scope == "core":
        target_files = [item for item in db_files if is_core_db(item[0])]
    elif scope == "all":
        target_files = db_files
    else:
        raise ValueError(f"不支持的 scope: {scope}")

    required_rels = [item[0] for item in target_files]
    wxid, ks, rescanned = ensure_db_keys(
        resolved_db_dir,
        force_rescan=force_rescan_keys,
        required_rels=required_rels,
    )
    db_keys = ks.get("db_keys") or {}

    image_keys_status = None
    if check_image_keys:
        acc_dir = infer_account_dir(resolved_db_dir) or ""
        attach_dir = os.path.join(acc_dir, "msg", "attach")
        xor_k, aes_k = ensure_image_keys(attach_dir, wxid, force_rescan=force_rescan_keys)
        image_keys_status = {
            "xor_key": f"0x{xor_k:02x}" if xor_k is not None else None,
            "aes_key_present": bool(aes_k),
        }

    manifest_path = os.path.join(decrypted_dir, ".sync_manifest.json")
    manifest = _load_manifest(manifest_path)

    updated: list[dict[str, Any]] = []
    skipped: list[str] = []
    failed: list[dict[str, str]] = []
    total_wal_frames = 0

    for rel, src_path, _sz, _salt, _page1 in target_files:
        key_info = _wcdb._get_key_info(db_keys, rel)
        if not key_info or "enc_key" not in key_info:
            failed.append({"db": rel, "error": "missing_key"})
            continue

        out_path = os.path.join(decrypted_dir, rel)
        fp = _file_fingerprint(src_path, include_wal)
        prev_fp = manifest.get(rel)

        if not force_decrypt and os.path.exists(out_path) and prev_fp == fp:
            skipped.append(rel)
            continue

        if dry_run:
            updated.append({"db": rel, "dry_run": True, "wal_size": fp["wal_size"]})
            continue

        try:
            enc_key = bytes.fromhex(key_info["enc_key"])
            info = _decrypt_db_with_wal_snapshot(src_path, out_path, enc_key, include_wal=include_wal)
            total_wal_frames += info["wal_frames_applied"]
            manifest[rel] = fp
            updated.append({"db": rel, **info})
        except Exception as exc:
            failed.append({"db": rel, "error": str(exc)})

    if not dry_run and updated:
        atomic_write_text(manifest_path, json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")

    return {
        "wxid": wxid,
        "db_dir": resolved_db_dir,
        "decrypted_dir": os.path.abspath(decrypted_dir),
        "scope": scope,
        "include_wal": include_wal,
        "rescanned_keys": rescanned,
        "total_targets": len(target_files),
        "updated_count": len(updated),
        "skipped_count": len(skipped),
        "failed_count": len(failed),
        "total_wal_frames_applied": total_wal_frames,
        "updated": updated,
        "skipped": skipped,
        "failed": failed,
        "image_keys": image_keys_status,
        "duration_ms": int((time.time() - t0) * 1000),
    }
