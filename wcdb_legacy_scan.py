#!/usr/bin/env python3
"""wcdb_legacy_scan — 微信 4.0.x（旧版）进程内存原始密钥扫描

旧版微信在进程内存中以明文缓存 ``x'<64 hex enc_key><32 hex salt>'``，
因此不需要 hook / 断点，直接扫描内存即可取到 enc_key。

本模块不做平台相关的内存读取，只提供：

- SQLCipher4 page-1 HMAC 校验（verify_enc_key）
- 数据库文件与 salt 收集（collect_db_files）
- 对任意内存区域执行十六进制材料扫描（scan_hex_material）

各平台脚本负责列出可读内存区域并提供 read_mem(addr, size) 回调。

注意：微信 4.1+ 已不再在内存中缓存该明文材料，本模块只对旧版本有效。

https://github.com/TANGandXUE/wcdb-key-tool
"""
from __future__ import annotations

import hashlib
import hmac as hmac_mod
import os
import re
import struct
from typing import Callable, Iterable

# ============================================================
# Constants（与主脚本保持一致）
# ============================================================
PAGE_SZ = 4096
KEY_SZ = 32
SALT_SZ = 16
IV_SZ = 16
HMAC_SZ = 64
RESERVE_SZ = 80  # IV(16) + HMAC(64)

# 内存中匹配 x'<hex>'，至少 96 个 hex（32B enc_key + 16B salt）
DEFAULT_HEX_RE = re.compile(rb"x'([0-9a-fA-F]{64,192})'")
DEFAULT_MIN_HEX_LEN = 96

# 每个区域读取分块大小，保证 16KB 的材料不会跨块丢失
DEFAULT_CHUNK_SZ = 1 << 20
DEFAULT_OVERLAP = 512


# ============================================================
# HMAC Verification
# ============================================================

def verify_enc_key(enc_key: bytes, db_page1: bytes) -> bool:
    """通过 HMAC-SHA512 校验 page 1 验证 enc_key 是否正确。

    SQLCipher4 参数：
    - MAC salt = DB salt XOR 0x3A
    - MAC key = PBKDF2(enc_key, mac_salt, iterations=2, sha512, 32B)
    - HMAC 范围: page1[16:4032]
    - 存储的 HMAC: page1[4032:4096] (64B SHA512)
    """
    salt = db_page1[:SALT_SZ]
    mac_salt = bytes(b ^ 0x3A for b in salt)
    mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, mac_salt, 2, dklen=KEY_SZ)
    hmac_data = db_page1[SALT_SZ: PAGE_SZ - 80 + 16]
    stored_hmac = db_page1[PAGE_SZ - 64: PAGE_SZ]
    hm = hmac_mod.new(mac_key, hmac_data, hashlib.sha512)
    hm.update(struct.pack("<I", 1))
    return hm.digest() == stored_hmac


# ============================================================
# DB File Collection
# ============================================================

def collect_db_files(db_dir: str) -> tuple[list, dict]:
    """遍历 db_dir 收集所有 .db 文件及其 salt。

    Returns:
        db_files: [(rel_path, abs_path, size, salt_hex, page1_bytes), ...]
        salt_to_dbs: {salt_hex: [rel_path, ...]}
    """
    db_files: list = []
    salt_to_dbs: dict[str, list[str]] = {}
    for root, _dirs, files in os.walk(db_dir):
        for name in files:
            if not name.endswith(".db") or name.endswith("-wal") or name.endswith("-shm"):
                continue
            path = os.path.join(root, name)
            size = os.path.getsize(path)
            if size < PAGE_SZ:
                continue
            with open(path, "rb") as f:
                page1 = f.read(PAGE_SZ)
            rel = os.path.relpath(path, db_dir)
            salt = page1[:SALT_SZ].hex()
            db_files.append((rel, path, size, salt, page1))
            salt_to_dbs.setdefault(salt, []).append(rel)
    return db_files, salt_to_dbs


# ============================================================
# Memory Scanning
# ============================================================

def _match_hex_material(
    match: re.Match,
    db_files: list,
    salt_to_dbs: dict,
    key_map: dict,
    remaining_salts: set,
    print_fn: Callable[..., None],
    min_hex_len: int,
    prefix: str,
) -> None:
    hex_str = match.group(1)
    if len(hex_str) < min_hex_len or len(hex_str) % 2:
        return
    salt_hex = hex_str[-SALT_SZ * 2:].decode().lower()
    if salt_hex not in remaining_salts:
        return
    enc_key = bytes.fromhex(hex_str[:KEY_SZ * 2].decode())
    for _rel, _path, _sz, s, page1 in db_files:
        if s == salt_hex and verify_enc_key(enc_key, page1):
            key_map[salt_hex] = enc_key.hex()
            remaining_salts.discard(salt_hex)
            print_fn(f"{prefix}  命中 salt {salt_hex}: {[db for db in salt_to_dbs[salt_hex]]}")
            break


def scan_hex_material(
    regions_iter: Iterable[tuple],
    read_mem: Callable[[int, int], bytes],
    db_files: list,
    salt_to_dbs: dict,
    key_map: dict,
    remaining_salts: set,
    print_fn: Callable[..., None] = print,
    min_hex_len: int = DEFAULT_MIN_HEX_LEN,
    hex_re: re.Pattern = DEFAULT_HEX_RE,
    chunk_sz: int = DEFAULT_CHUNK_SZ,
    overlap: int = DEFAULT_OVERLAP,
    prefix: str = "[*]",
) -> dict:
    """扫描可读内存区域，查找并校验微信 4.0.x 明文缓存的原始密钥。

    Args:
        regions_iter: 可迭代的 (start, size) 地址范围。
        read_mem: read_mem(addr, size) -> bytes，读取失败应返回 b"" 或抛异常。
                   短读（返回少于 size）表示区域末尾。
        db_files / salt_to_dbs: collect_db_files() 的返回值。
        key_map: 原地写入 {salt_hex: enc_key_hex}。
        remaining_salts: 原地剔除已命中的 salt，全部命中后可提前停止。
        print_fn: 输出函数。
        min_hex_len: 最小 hex 长度（默认 96）。
        hex_re: 匹配 x'<hex>' 的正则。
        chunk_sz / overlap: 分块读取参数。
        prefix: 日志前缀。

    Returns:
        key_map（与入参同一个 dict）。
    """
    for start, size in regions_iter:
        if not remaining_salts:
            break
        offset = 0
        while offset < size:
            to_read = min(chunk_sz, size - offset)
            try:
                data = read_mem(start + offset, to_read)
            except Exception:
                break
            if not data:
                break
            for match in hex_re.finditer(data):
                _match_hex_material(
                    match, db_files, salt_to_dbs, key_map, remaining_salts,
                    print_fn, min_hex_len, prefix,
                )
                if not remaining_salts:
                    return key_map
            if len(data) < to_read:
                break  # 区域末尾（不可读页）
            offset += max(1, to_read - overlap)
    return key_map


def pending_salts(salt_to_dbs: dict, key_map: dict) -> set:
    """返回尚未找到密钥的 salt 集合。"""
    return {s for s in salt_to_dbs if s not in key_map}
