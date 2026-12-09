"""多账号隔离密钥持久化存储与读取（DB 密钥 + 图片 XOR/AES 密钥）。"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import glob
import json
import os
import re
import struct
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

import wcdb_key_tool_windows as _wcdb
from wxdata import atomic_write_text

ACCOUNTS_DIR = os.path.join(os.path.expanduser("~"), ".wcdb-key-tool", "accounts")
LEGACY_IMAGE_KEY_FILE = os.path.join(os.path.expanduser("~"), ".wcdb-key-tool", "image-keys.json")
V2_MAGIC = b"\x07\x08V2\x08\x07"
V1_MAGIC = b"\x07\x08V1\x08\x07"


def infer_account_dir(db_dir: str | None) -> str | None:
    if not db_dir:
        return None
    p = Path(db_dir)
    return str(p.parent) if p.name.lower() == "db_storage" else str(p)


def infer_wxid(db_dir: str | None) -> str:
    acc_dir = infer_account_dir(db_dir)
    if not acc_dir:
        return "default"
    folder = Path(acc_dir).name
    m = re.match(r"^(wxid_[a-zA-Z0-9]+)_[0-9a-fA-F]{4}$", folder)
    if m:
        return m.group(1)
    return folder or "default"


def account_keystore_path(wxid: str) -> str:
    safe = re.sub(r"[^a-zA-Z0-9_.-]+", "_", wxid or "default")
    return os.path.join(ACCOUNTS_DIR, f"{safe}.json")


def load_account_keystore(wxid: str) -> dict[str, Any]:
    path = account_keystore_path(wxid)
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {
        "wxid": wxid,
        "db_dir": "",
        "account_dir": "",
        "db_keys": {},
        "image_xor_key": None,
        "image_aes_key": None,
        "updated_at": "",
    }


def save_account_keystore(wxid: str, data: dict[str, Any]) -> str:
    path = account_keystore_path(wxid)
    payload = dict(data)
    payload["wxid"] = wxid
    payload["updated_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    atomic_write_text(path, json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def migrate_legacy_keys(wxid: str, db_dir: str, legacy_keys_file: str = "all_keys.json") -> dict[str, Any]:
    """若存在旧版 all_keys.json 或 image-keys.json，自动迁移到账号隔离密钥库。"""
    ks = load_account_keystore(wxid)
    changed = False

    if not ks.get("db_dir") and db_dir:
        ks["db_dir"] = db_dir
        ks["account_dir"] = infer_account_dir(db_dir) or ""
        changed = True

    if os.path.exists(legacy_keys_file):
        try:
            with open(legacy_keys_file, "r", encoding="utf-8") as f:
                legacy = json.load(f)
            legacy_db_dir = legacy.get("_db_dir", "")
            if not legacy_db_dir or os.path.normcase(os.path.abspath(legacy_db_dir)) == os.path.normcase(os.path.abspath(db_dir)):
                clean_keys = {k: v for k, v in legacy.items() if not k.startswith("_") and isinstance(v, dict)}
                if clean_keys and not ks.get("db_keys"):
                    ks["db_keys"] = clean_keys
                    changed = True
        except Exception:
            pass

    if os.path.exists(LEGACY_IMAGE_KEY_FILE):
        try:
            with open(LEGACY_IMAGE_KEY_FILE, "r", encoding="utf-8") as f:
                img = json.load(f)
            if ks.get("image_xor_key") is None and img.get("xor_key") is not None:
                ks["image_xor_key"] = int(img["xor_key"])
                changed = True
            if not ks.get("image_aes_key") and img.get("aes_key"):
                ks["image_aes_key"] = str(img["aes_key"])
                changed = True
        except Exception:
            pass

    if changed:
        save_account_keystore(wxid, ks)
    return ks


def verify_db_keys_against_files(db_keys: dict[str, Any], db_dir: str, rel_paths: list[str] | None = None) -> tuple[bool, list[str]]:
    """用实际 .db 文件 Page 1 的 HMAC 验证缓存密钥是否完整且有效。"""
    db_files, _ = _wcdb.collect_db_files(db_dir)
    if not db_files:
        return False, []
    missing: list[str] = []
    for rel, _path, _sz, _salt, page1 in db_files:
        if rel_paths is not None and rel not in rel_paths:
            continue
        entry = _wcdb._get_key_info(db_keys, rel)
        if not entry or "enc_key" not in entry:
            missing.append(rel)
            continue
        try:
            if not _wcdb.verify_enc_key(bytes.fromhex(entry["enc_key"]), page1):
                missing.append(rel)
        except Exception:
            missing.append(rel)
    return len(missing) == 0, missing


def ensure_db_keys(
    db_dir: str,
    *,
    force_rescan: bool = False,
    legacy_keys_file: str = "all_keys.json",
    required_rels: list[str] | None = None,
) -> tuple[str, dict[str, Any], bool]:
    """确保目标 db_dir 的数据库密钥可用；必要时调用 wcdb_key_tool_windows 扫描。

    Returns:
        (wxid, keystore_dict, rescanned_bool)
    """
    wxid = infer_wxid(db_dir)
    ks = migrate_legacy_keys(wxid, db_dir, legacy_keys_file=legacy_keys_file)
    db_keys = ks.get("db_keys") or {}

    if not force_rescan and db_keys:
        ok, _missing = verify_db_keys_against_files(db_keys, db_dir, rel_paths=required_rels)
        if ok:
            return wxid, ks, False

    # 扫描微信进程内存获取最新密钥（输出暂存到临时文件）
    tmp_out = os.path.join(ACCOUNTS_DIR, f".scan_{wxid}.json")
    os.makedirs(ACCOUNTS_DIR, exist_ok=True)
    try:
        key_map = _wcdb._scan_memory_raw_key(db_dir, tmp_out)
        if os.path.exists(tmp_out):
            with open(tmp_out, "r", encoding="utf-8") as f:
                scanned = json.load(f)
            ks["db_keys"] = {k: v for k, v in scanned.items() if not k.startswith("_")}
            ks["db_dir"] = db_dir
            ks["account_dir"] = infer_account_dir(db_dir) or ""
            save_account_keystore(wxid, ks)
            # 同步更新 all_keys.json 保持兼容
            if legacy_keys_file:
                atomic_write_text(legacy_keys_file, json.dumps(scanned, indent=2, ensure_ascii=False) + "\n")
        return wxid, ks, bool(key_map)
    finally:
        if os.path.exists(tmp_out):
            try:
                os.unlink(tmp_out)
            except OSError:
                pass


# ============================================================
# Image XOR / AES Key Extraction & Verification (Win64 safe)
# ============================================================

def detect_xor_key(dat_files: list[str]) -> int | None:
    """从 V2/V1 .dat 尾部或老式纯 XOR .dat 头部推算单字节 XOR 密钥。"""
    votes: Counter[int] = Counter()
    for p in dat_files[:200]:
        try:
            with open(p, "rb") as f:
                data = f.read()
        except OSError:
            continue
        if len(data) >= 32 and data[:6] in (V2_MAGIC, V1_MAGIC):
            _aes_sz, xor_sz = struct.unpack_from("<II", data, 6)
            if xor_sz >= 2:
                k1 = data[-2] ^ 0xFF
                k2 = data[-1] ^ 0xD9
                if k1 == k2:
                    votes[k1] += 1
        elif len(data) >= 4:
            for m0, m1 in ((0xFF, 0xD8), (0x89, 0x50)):
                k1, k2 = data[0] ^ m0, data[1] ^ m1
                if k1 == k2:
                    votes[k1] += 1
    return votes.most_common(1)[0][0] if votes else None


def _setup_bcrypt_ecb():
    bcrypt = _wcdb._bcrypt
    bcrypt.BCryptDestroyKey.argtypes = [wt.HANDLE]
    bcrypt.BCryptCloseAlgorithmProvider.argtypes = [wt.HANDLE, ctypes.c_ulong]
    return bcrypt


def verify_image_aes_key(dat_files: list[str], aes_key: str) -> bool:
    if sys.platform != "win32" or not aes_key or len(aes_key) < 16:
        return False
    bcrypt = _setup_bcrypt_ecb()
    h_alg = wt.HANDLE()
    if bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(h_alg), "AES", None, 0) != 0:
        return False
    try:
        mode = "ChainingModeECB\x00".encode("utf-16-le")
        if bcrypt.BCryptSetProperty(h_alg, "ChainingMode", mode, len(mode), 0) != 0:
            return False
        h_key = wt.HANDLE()
        key16 = aes_key[:16].encode("ascii")
        if bcrypt.BCryptGenerateSymmetricKey(h_alg, ctypes.byref(h_key), None, 0, key16, 16, 0) != 0:
            return False
        try:
            for p in dat_files[:50]:
                try:
                    with open(p, "rb") as f:
                        data = f.read(32)
                except OSError:
                    continue
                if len(data) >= 31 and data[:6] in (V2_MAGIC, V1_MAGIC):
                    out = ctypes.create_string_buffer(16)
                    rlen = ctypes.c_ulong(0)
                    if bcrypt.BCryptDecrypt(h_key, data[15:31], 16, None, None, 0, out, 16, ctypes.byref(rlen), 0) == 0:
                        raw = out.raw[:16]
                        if raw[:3] == b"\xff\xd8\xff" or raw[:4] in (b"\x89PNG", b"GIF8", b"RIFF", b"wxgf"):
                            return True
            return False
        finally:
            bcrypt.BCryptDestroyKey(h_key)
    finally:
        bcrypt.BCryptCloseAlgorithmProvider(h_alg, 0)


def scan_image_aes_key_memory(dat_files: list[str], xor_key: int) -> str | None:
    """只读扫描 Weixin.exe 进程内存查找并校验图片 AES 密钥。"""
    if sys.platform != "win32":
        return None
    samples: list[bytes] = []
    for p in dat_files:
        try:
            with open(p, "rb") as f:
                data = f.read()
        except OSError:
            continue
        if (
            len(data) >= 40
            and data[:6] in (V2_MAGIC, V1_MAGIC)
            and (data[-2] ^ 0xFF) == xor_key
            and (data[-1] ^ 0xD9) == xor_key
        ):
            samples.append(data[15:31])
            if len(samples) >= 3:
                break
    if not samples:
        return None

    bcrypt = _setup_bcrypt_ecb()
    h_alg = wt.HANDLE()
    if bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(h_alg), "AES", None, 0) != 0:
        return None
    mode = "ChainingModeECB\x00".encode("utf-16-le")
    bcrypt.BCryptSetProperty(h_alg, "ChainingMode", mode, len(mode), 0)

    def _try_key(key16: bytes, block16: bytes) -> bytes:
        hk = wt.HANDLE()
        if bcrypt.BCryptGenerateSymmetricKey(h_alg, ctypes.byref(hk), None, 0, key16, 16, 0) != 0:
            return b""
        try:
            out = ctypes.create_string_buffer(16)
            rlen = ctypes.c_ulong(0)
            if bcrypt.BCryptDecrypt(hk, block16, 16, None, None, 0, out, 16, ctypes.byref(rlen), 0) != 0:
                return b""
            return out.raw[:16]
        finally:
            bcrypt.BCryptDestroyKey(hk)

    class MBI(ctypes.Structure):
        _fields_ = [
            ("BaseAddress", ctypes.c_uint64), ("AllocationBase", ctypes.c_uint64),
            ("AllocationProtect", wt.DWORD), ("_pad1", wt.DWORD),
            ("RegionSize", ctypes.c_uint64), ("State", wt.DWORD),
            ("Protect", wt.DWORD), ("Type", wt.DWORD), ("_pad2", wt.DWORD),
        ]

    kernel32 = ctypes.windll.kernel32
    kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    kernel32.OpenProcess.restype = wt.HANDLE
    kernel32.CloseHandle.argtypes = [wt.HANDLE]
    kernel32.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_uint64, ctypes.POINTER(MBI), ctypes.c_size_t]
    kernel32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]

    readable = {0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80}
    pat = re.compile(rb"(?<![0-9a-zA-Z])[0-9a-f]{32}(?![0-9a-zA-Z])")
    seen: set[bytes] = set()
    found: str | None = None

    try:
        pids = _wcdb._get_pids_windows()
    except RuntimeError:
        bcrypt.BCryptCloseAlgorithmProvider(h_alg, 0)
        return None

    try:
        for pid, _mem in pids:
            if found:
                break
            h = kernel32.OpenProcess(0x0010 | 0x0400, False, pid)
            if not h:
                continue
            try:
                addr, mbi = 0, MBI()
                while addr < 0x7FFFFFFFFFFF and not found:
                    if kernel32.VirtualQueryEx(h, ctypes.c_uint64(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
                        break
                    if mbi.State == 0x1000 and mbi.Protect in readable and 0 < mbi.RegionSize < 100 * 1024 * 1024:
                        buf = ctypes.create_string_buffer(mbi.RegionSize)
                        n = ctypes.c_size_t(0)
                        if kernel32.ReadProcessMemory(h, ctypes.c_uint64(mbi.BaseAddress), buf, mbi.RegionSize, ctypes.byref(n)):
                            raw = buf.raw[: n.value]
                            for m in pat.finditer(raw):
                                full_hex = m.group(0)
                                k16 = full_hex[:16]
                                if k16 in seen:
                                    continue
                                seen.add(k16)
                                if _try_key(k16, samples[0])[:3] == b"\xff\xd8\xff":
                                    if all(_try_key(k16, s)[:3] == b"\xff\xd8\xff" for s in samples[1:]):
                                        found = full_hex.decode("ascii")
                                        break
                    nxt = mbi.BaseAddress + mbi.RegionSize
                    if nxt <= addr:
                        break
                    addr = nxt
            finally:
                kernel32.CloseHandle(h)
    finally:
        bcrypt.BCryptCloseAlgorithmProvider(h_alg, 0)

    return found


def ensure_image_keys(
    attach_dir: str,
    wxid: str = "default",
    *,
    cli_xor: str | None = None,
    cli_aes: str | None = None,
    force_rescan: bool = False,
) -> tuple[int | None, str | None]:
    """获取并校验图片 XOR 和 AES 密钥，结果持久化到账号隔离密钥库。"""
    ks = load_account_keystore(wxid)
    if ks.get("image_xor_key") is None or not ks.get("image_aes_key"):
        # 尝试从 legacy image-keys.json 迁移
        if os.path.exists(LEGACY_IMAGE_KEY_FILE):
            try:
                with open(LEGACY_IMAGE_KEY_FILE, "r", encoding="utf-8") as f:
                    img = json.load(f)
                if ks.get("image_xor_key") is None and img.get("xor_key") is not None:
                    ks["image_xor_key"] = int(img["xor_key"])
                if not ks.get("image_aes_key") and img.get("aes_key"):
                    ks["image_aes_key"] = str(img["aes_key"])
            except Exception:
                pass

    dat_files = glob.glob(os.path.join(attach_dir, "*", "*", "Img", "*.dat")) if os.path.isdir(attach_dir) else []

    xor_key: int | None = None
    if cli_xor is not None:
        xor_key = int(cli_xor, 16)
    elif not force_rescan and ks.get("image_xor_key") is not None:
        xor_key = int(ks["image_xor_key"])
    elif dat_files:
        xor_key = detect_xor_key(dat_files)

    aes_key: str | None = cli_aes or (None if force_rescan else ks.get("image_aes_key"))
    if aes_key and dat_files:
        if not verify_image_aes_key(dat_files, aes_key):
            aes_key = None

    if not aes_key and dat_files and xor_key is not None:
        aes_key = scan_image_aes_key_memory(dat_files, xor_key)

    if xor_key is not None or aes_key:
        ks["image_xor_key"] = xor_key
        ks["image_aes_key"] = aes_key
        save_account_keystore(wxid, ks)

    return xor_key, aes_key
