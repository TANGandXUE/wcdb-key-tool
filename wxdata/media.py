"""Layer 2: 微信媒体解密与 Web 化管道（.dat 图片 + .wxgf 转码 + 缩略图 + 语音 + 视频）。"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import glob
import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import struct
import subprocess
import tempfile
from typing import Any

import wcdb_key_tool_windows as _wcdb
from wxdata import atomic_write_bytes, atomic_write_text
from wxdata.keystore import V1_MAGIC, V2_MAGIC

try:
    from PIL import Image, ImageOps
except ImportError:
    Image = None
    ImageOps = None


def find_ffmpeg() -> str | None:
    """查找系统 ffmpeg 可执行文件（兼容 PATH 与 WinGet 安装目录）。"""
    path = shutil.which("ffmpeg")
    if path:
        return path
    local_app = os.environ.get("LOCALAPPDATA", "")
    candidates = [
        os.path.join(local_app, "Microsoft", "WinGet", "Links", "ffmpeg.exe"),
    ]
    pkg_glob = os.path.join(local_app, "Microsoft", "WinGet", "Packages", "Gyan.FFmpeg*", "*", "bin", "ffmpeg.exe")
    candidates.extend(glob.glob(pkg_glob))
    candidates.extend(glob.glob(r"C:\Program Files\ffmpeg*\bin\ffmpeg.exe"))
    for c in candidates:
        if c and os.path.isfile(c):
            return c
    return None


def find_silk_decoder() -> str | None:
    """查找 SILK v3 解码器（silk_v3_decoder.exe）。"""
    path = shutil.which("silk_v3_decoder")
    if path:
        return path
    candidates = [
        os.path.join(os.path.expanduser("~"), ".wcdb-key-tool", "bin", "silk_v3_decoder.exe"),
        os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin", "silk_v3_decoder.exe"),
    ]
    for c in candidates:
        if c and os.path.isfile(c):
            return c
    return None


def check_media_deps() -> dict[str, Any]:
    pil_ver = None
    if Image is not None:
        pil_ver = getattr(Image, "__version__", "installed")
    return {
        "ffmpeg": find_ffmpeg(),
        "pillow": pil_ver,
        "silk_decoder": find_silk_decoder(),
    }


class AesEcbDecryptor:
    """基于 Windows 原生 bcrypt.dll 的 AES-128-ECB 解密器（零第三方依赖，Win64 HANDLE 安全）。"""

    def __init__(self, key16: bytes) -> None:
        self._bcrypt = _wcdb._bcrypt
        self._bcrypt.BCryptDestroyKey.argtypes = [wt.HANDLE]
        self._bcrypt.BCryptCloseAlgorithmProvider.argtypes = [wt.HANDLE, ctypes.c_ulong]

        self._h_alg = wt.HANDLE()
        status = self._bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(self._h_alg), "AES", None, 0)
        if status != 0:
            raise RuntimeError(f"BCryptOpenAlgorithmProvider failed: {status:#x}")
        mode = "ChainingModeECB\x00".encode("utf-16-le")
        status = self._bcrypt.BCryptSetProperty(self._h_alg, "ChainingMode", mode, len(mode), 0)
        if status != 0:
            self._bcrypt.BCryptCloseAlgorithmProvider(self._h_alg, 0)
            raise RuntimeError(f"BCryptSetProperty failed: {status:#x}")
        self._h_key = wt.HANDLE()
        status = self._bcrypt.BCryptGenerateSymmetricKey(
            self._h_alg, ctypes.byref(self._h_key), None, 0, key16, len(key16), 0
        )
        if status != 0:
            self._bcrypt.BCryptCloseAlgorithmProvider(self._h_alg, 0)
            raise RuntimeError(f"BCryptGenerateSymmetricKey failed: {status:#x}")

    def decrypt(self, data: bytes) -> bytes:
        if not data:
            return b""
        out = ctypes.create_string_buffer(len(data))
        rlen = ctypes.c_ulong(0)
        status = self._bcrypt.BCryptDecrypt(
            self._h_key, data, len(data), None, None, 0, out, len(out), ctypes.byref(rlen), 0
        )
        if status != 0:
            raise RuntimeError(f"BCryptDecrypt failed: {status:#x}")
        raw = out.raw[: rlen.value]
        if raw:
            pad = raw[-1]
            if 1 <= pad <= 16 and raw.endswith(bytes([pad]) * pad):
                raw = raw[:-pad]
        return raw

    def close(self) -> None:
        if getattr(self, "_h_key", None):
            self._bcrypt.BCryptDestroyKey(self._h_key)
            self._h_key = None
        if getattr(self, "_h_alg", None):
            self._bcrypt.BCryptCloseAlgorithmProvider(self._h_alg, 0)
            self._h_alg = None


def detect_image_ext(data: bytes) -> str:
    if data.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return ".gif"
    if data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return ".webp"
    if data.startswith(b"BM"):
        return ".bmp"
    if data.startswith(b"wxgf"):
        return ".wxgf"
    return ".bin"


def decrypt_dat_bytes(data: bytes, xor_key: int, aes_dec: AesEcbDecryptor | None) -> tuple[bytes, str]:
    """解密微信 .dat 字节流（兼容 V2/V1 AES+XOR 与老版纯 XOR）。"""
    if len(data) >= 16 and data[:6] in (V2_MAGIC, V1_MAGIC):
        if aes_dec is None:
            raise RuntimeError("遇到 V2/V1 加密图片，但缺少 AES 密钥")
        aes_sz, xor_sz = struct.unpack_from("<II", data, 6)
        header_len = 15
        aes_padded = aes_sz + (16 - (aes_sz % 16))
        aes_enc = data[header_len: header_len + aes_padded]
        aes_plain = aes_dec.decrypt(aes_enc)[:aes_sz]

        mid_start = header_len + aes_padded
        mid_end = len(data) - xor_sz
        mid_plain = data[mid_start:mid_end] if mid_end > mid_start else b""

        xor_tail = data[mid_end:] if xor_sz > 0 else b""
        if xor_tail:
            table = bytes(i ^ xor_key for i in range(256))
            xor_plain = xor_tail.translate(table)
        else:
            xor_plain = b""
        plain = aes_plain + mid_plain + xor_plain
    else:
        table = bytes(i ^ xor_key for i in range(256))
        plain = data.translate(table)

    return plain, detect_image_ext(plain)


def decrypt_dat_file(dat_path: str, xor_key: int, aes_dec: AesEcbDecryptor | None) -> tuple[bytes, str]:
    with open(dat_path, "rb") as f:
        return decrypt_dat_bytes(f.read(), xor_key, aes_dec)


def extract_hevc_from_wxgf(data: bytes) -> bytes | None:
    """从微信 .wxgf 容器中提取标准 HEVC Annex-B 码流。"""
    if not data.startswith(b"wxgf"):
        return None
    idx = data.find(b"\x00\x00\x00\x01\x40\x01", 8)
    if idx == -1:
        idx = data.find(b"\x00\x00\x00\x01", 8)
    if idx == -1:
        return None
    return data[idx:]


def transcode_wxgf(
    wxgf_bytes: bytes,
    target_fmt: str = "webp",
    quality: int = 82,
    ffmpeg_path: str | None = None,
) -> tuple[bytes, str, bool]:
    """将 .wxgf 转为浏览器可直接渲染的格式（webp/jpg/png）。

    Returns:
        (output_bytes, ext_with_dot, transcoded_bool)
    """
    if target_fmt == "none":
        return wxgf_bytes, ".wxgf", False

    ff = ffmpeg_path or find_ffmpeg()
    hevc = extract_hevc_from_wxgf(wxgf_bytes)
    if not ff or not hevc:
        return wxgf_bytes, ".wxgf", False

    fmt = target_fmt.lower()
    if fmt not in ("webp", "jpg", "jpeg", "png"):
        fmt = "webp"
    ext = ".jpg" if fmt in ("jpg", "jpeg") else f".{fmt}"

    with tempfile.TemporaryDirectory(prefix="wxdata_wxgf_") as td:
        in_hevc = os.path.join(td, "stream.hevc")
        out_img = os.path.join(td, f"out{ext}")
        with open(in_hevc, "wb") as f:
            f.write(hevc)

        cmd = [ff, "-y", "-loglevel", "error", "-f", "hevc", "-i", in_hevc]
        if ext == ".webp":
            cmd.extend(["-c:v", "libwebp", "-q:v", str(quality), "-loop", "0"])
        elif ext == ".jpg":
            q_scale = max(2, min(31, int(round((100 - quality) * 0.28 + 2))))
            cmd.extend(["-frames:v", "1", "-q:v", str(q_scale)])
        else:
            cmd.extend(["-frames:v", "1"])
        cmd.append(out_img)

        proc = subprocess.run(
            cmd,
            capture_output=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            timeout=30,
        )
        if proc.returncode == 0 and os.path.exists(out_img) and os.path.getsize(out_img) > 0:
            with open(out_img, "rb") as f:
                return f.read(), ext, True

    return wxgf_bytes, ".wxgf", False


def inspect_image_size(img_bytes: bytes) -> tuple[int | None, int | None]:
    if Image is None:
        return None, None
    try:
        with Image.open(io.BytesIO(img_bytes)) as im:
            im = ImageOps.exif_transpose(im)
            return im.width, im.height
    except Exception:
        return None, None


def optimize_image_for_web(
    img_bytes: bytes,
    ext: str,
    *,
    max_width: int = 1600,
    thumb_width: int = 480,
    webp_quality: int = 82,
) -> tuple[bytes, str, bytes | None, str | None, int | None, int | None]:
    """用 Pillow 对图片执行方向矫正、尺寸限制及 WebP 缩略图生成。

    Returns:
        (main_bytes, main_ext, thumb_bytes, thumb_ext, width, height)
    """
    if Image is None or ext in (".wxgf", ".bin"):
        return img_bytes, ext, None, None, None, None

    try:
        with Image.open(io.BytesIO(img_bytes)) as raw_im:
            is_animated = getattr(raw_im, "is_animated", False) and getattr(raw_im, "n_frames", 1) > 1
            if is_animated:
                return img_bytes, ext, None, None, raw_im.width, raw_im.height

            im = ImageOps.exif_transpose(raw_im)
            if im.mode not in ("RGB", "RGBA"):
                im = im.convert("RGBA" if "A" in im.getbands() else "RGB")

            orig_w, orig_h = im.width, im.height
            main_bytes = img_bytes
            main_ext = ext
            out_w, out_h = orig_w, orig_h

            if max_width > 0 and orig_w > max_width:
                ratio = max_width / float(orig_w)
                new_h = max(1, int(round(orig_h * ratio)))
                resized = im.resize((max_width, new_h), Image.Resampling.LANCZOS)
                buf = io.BytesIO()
                if resized.mode == "RGBA" and ext == ".jpg":
                    resized.save(buf, format="WEBP", quality=webp_quality)
                    main_ext = ".webp"
                elif ext == ".png":
                    resized.save(buf, format="PNG", optimize=True)
                elif ext == ".webp":
                    resized.save(buf, format="WEBP", quality=webp_quality)
                else:
                    resized.convert("RGB").save(buf, format="JPEG", quality=max(60, min(95, webp_quality + 5)), optimize=True)
                    main_ext = ".jpg"
                main_bytes = buf.getvalue()
                out_w, out_h = resized.width, resized.height

            thumb_bytes = None
            thumb_ext = None
            if thumb_width > 0:
                if im.width > thumb_width:
                    ratio = thumb_width / float(im.width)
                    th = max(1, int(round(im.height * ratio)))
                    t_im = im.resize((thumb_width, th), Image.Resampling.LANCZOS)
                else:
                    t_im = im
                tbuf = io.BytesIO()
                t_im.save(tbuf, format="WEBP", quality=webp_quality)
                thumb_bytes = tbuf.getvalue()
                thumb_ext = ".webp"

            return main_bytes, main_ext, thumb_bytes, thumb_ext, out_w, out_h
    except Exception:
        return img_bytes, ext, None, None, None, None


# ============================================================
# Indexes for Disk Images, Videos, Voices
# ============================================================

def build_disk_image_index(attach_dir: str, quality: str = "best") -> dict[str, list[str]]:
    """索引 msg\\attach\\*\\*\\Img\\*.dat 并按指定清晰度策略排序。"""
    index: dict[str, list[str]] = {}
    if not attach_dir or not os.path.isdir(attach_dir):
        return index
    for p in glob.glob(os.path.join(attach_dir, "*", "*", "Img", "*.dat")):
        stem = os.path.splitext(os.path.basename(p))[0].lower()
        base = re.sub(r"_(t|h|c|b)$", "", stem)
        index.setdefault(base, []).append(p)

    def _rank_best(path: str) -> tuple[int, int]:
        name = os.path.basename(path).lower()
        if name.endswith("_h.dat"):
            tier = 0
        elif not re.search(r"_(t|c|b)\.dat$", name):
            tier = 1
        elif name.endswith("_c.dat"):
            tier = 2
        else:
            tier = 3
        try:
            sz = -os.path.getsize(path)
        except OSError:
            sz = 0
        return (tier, sz)

    def _rank_original(path: str) -> tuple[int, int]:
        name = os.path.basename(path).lower()
        if name.endswith("_h.dat"):
            tier = 0
        elif not re.search(r"_(t|c|b)\.dat$", name):
            tier = 1
        else:
            tier = 9
        return (tier, -os.path.getsize(path) if os.path.exists(path) else 0)

    def _rank_thumb(path: str) -> tuple[int, int]:
        name = os.path.basename(path).lower()
        tier = 0 if name.endswith("_t.dat") else (1 if name.endswith("_c.dat") else 2)
        return (tier, os.path.getsize(path) if os.path.exists(path) else 0)

    rank_fn = _rank_thumb if quality == "thumb" else (_rank_original if quality == "original" else _rank_best)
    for paths in index.values():
        paths.sort(key=rank_fn)
    return index


def find_image_dat_for_msg(raw_xml: str, packed: bytes | None, disk_index: dict[str, list[str]]) -> str | None:
    for key in re.findall(r'(?:md5|originsourcemd5)="([0-9a-fA-F]{32})"', raw_xml or ""):
        k = key.lower()
        if k in disk_index:
            return disk_index[k][0]
    if packed:
        for pm in re.findall(rb"[0-9a-fA-F]{32}", packed):
            k = pm.decode("ascii").lower()
            if k in disk_index:
                return disk_index[k][0]
    return None


def build_video_index(account_dir: str, decrypted_dir: str) -> tuple[dict[str, str], dict[str, tuple[str | None, str | None]]]:
    """索引视频文件与封面图。

    Returns:
        (md5_to_mp4_path, stem_to_pair[(mp4_path, thumb_jpg_path)])
    """
    md5_to_mp4: dict[str, str] = {}
    stem_map: dict[str, list[str]] = {}
    video_dir = os.path.join(account_dir, "msg", "video")
    if os.path.isdir(video_dir):
        for p in glob.glob(os.path.join(video_dir, "*", "*")):
            if not os.path.isfile(p):
                continue
            fname = os.path.basename(p).lower()
            stem = re.sub(r"_thumb$", "", os.path.splitext(fname)[0])
            stem_map.setdefault(stem, []).append(p)

    hardlink_db = os.path.join(decrypted_dir, "hardlink", "hardlink.db")
    if os.path.exists(hardlink_db) and os.path.isdir(video_dir):
        conn = sqlite3.connect(hardlink_db)
        try:
            dir_map = dict(conn.execute("SELECT rowid, username FROM dir2id").fetchall())
            for md5, fname, d1 in conn.execute("SELECT md5, file_name, dir1 FROM video_hardlink_info_v4"):
                if not md5 or not fname:
                    continue
                d1n = dir_map.get(d1, str(d1))
                p = os.path.join(video_dir, d1n, fname)
                if os.path.exists(p) and fname.lower().endswith(".mp4"):
                    md5_to_mp4[md5.lower()] = p
                    stem = os.path.splitext(fname.lower())[0]
                    stem_map.setdefault(stem, []).append(p)
        finally:
            conn.close()

    stem_pair: dict[str, tuple[str | None, str | None]] = {}
    for stem, paths in stem_map.items():
        mp4 = next((p for p in paths if p.lower().endswith(".mp4")), None)
        jpg = next((p for p in paths if p.lower().endswith((".jpg", ".jpeg", ".png"))), None)
        stem_pair[stem] = (mp4, jpg)

    return md5_to_mp4, stem_pair


def find_video_files_for_msg(
    raw_xml: str,
    packed: bytes | None,
    md5_to_mp4: dict[str, str],
    stem_pair: dict[str, tuple[str | None, str | None]],
) -> tuple[str | None, str | None]:
    tokens = re.findall(r'(?:md5|newmd5|rawmd5|originsourcemd5)="([0-9a-fA-F]{32})"', raw_xml or "")
    if packed:
        tokens.extend(pm.decode("ascii") for pm in re.findall(rb"[0-9a-fA-F]{32}", packed))

    mp4_path = None
    thumb_path = None
    for tok in tokens:
        k = tok.lower()
        if not mp4_path and k in md5_to_mp4:
            mp4_path = md5_to_mp4[k]
            stem = os.path.splitext(os.path.basename(mp4_path).lower())[0]
            if stem in stem_pair and not thumb_path:
                thumb_path = stem_pair[stem][1]
        if k in stem_pair:
            m, t = stem_pair[k]
            if m and not mp4_path:
                mp4_path = m
            if t and not thumb_path:
                thumb_path = t
    return mp4_path, thumb_path


def transcode_silk(
    silk_bytes: bytes,
    target_fmt: str = "mp3",
    *,
    sample_rate: int = 24000,
    bitrate: str = "64k",
    ffmpeg_path: str | None = None,
    silk_decoder_path: str | None = None,
) -> tuple[bytes, str, bool]:
    """将微信 SILK_V3 语音转为浏览器和 Whisper 通用的 .mp3 / .wav。

    Returns:
        (output_bytes, ext_with_dot, transcoded_bool)
    """
    orig_ext = ".silk" if b"SILK" in silk_bytes[:16] else ".aud"
    fmt = (target_fmt or "none").lower()
    if fmt == "none" or orig_ext != ".silk":
        return silk_bytes, orig_ext, False

    dec_exe = silk_decoder_path or find_silk_decoder()
    ff = ffmpeg_path or find_ffmpeg()
    if not dec_exe or not ff:
        return silk_bytes, orig_ext, False

    if fmt not in ("mp3", "wav"):
        fmt = "mp3"
    out_ext = f".{fmt}"

    with tempfile.TemporaryDirectory(prefix="wxdata_silk_") as td:
        in_silk = os.path.join(td, "in.silk")
        mid_pcm = os.path.join(td, "mid.pcm")
        out_aud = os.path.join(td, f"out{out_ext}")
        with open(in_silk, "wb") as f:
            f.write(silk_bytes)

        r1 = subprocess.run(
            [dec_exe, in_silk, mid_pcm, str(sample_rate)],
            capture_output=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            timeout=30,
        )
        if r1.returncode != 0 or not os.path.exists(mid_pcm) or os.path.getsize(mid_pcm) == 0:
            return silk_bytes, orig_ext, False

        cmd = [
            ff, "-y", "-loglevel", "error",
            "-f", "s16le", "-ar", str(sample_rate), "-ac", "1",
            "-i", mid_pcm,
        ]
        if out_ext == ".mp3":
            cmd.extend(["-b:a", bitrate])
        cmd.append(out_aud)

        r2 = subprocess.run(
            cmd,
            capture_output=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            timeout=30,
        )
        if r2.returncode == 0 and os.path.exists(out_aud) and os.path.getsize(out_aud) > 0:
            with open(out_aud, "rb") as f:
                return f.read(), out_ext, True

    return silk_bytes, orig_ext, False


def build_voice_index(decrypted_dir: str) -> dict[int, bytes]:
    """从 media_*.db 的 VoiceInfo 表读取语音 BLOB（svr_id -> bytes）。"""
    voices: dict[int, bytes] = {}
    for p in sorted(glob.glob(os.path.join(decrypted_dir, "message", "media_*.db"))):
        conn = sqlite3.connect(p)
        try:
            exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='VoiceInfo'"
            ).fetchone()
            if not exists:
                continue
            for svr_id, local_id, blob in conn.execute("SELECT svr_id, local_id, voice_data FROM VoiceInfo"):
                if blob:
                    if svr_id:
                        voices[int(svr_id)] = bytes(blob)
                    if local_id:
                        voices[-int(local_id)] = bytes(blob)
        finally:
            conn.close()
    return voices


def export_media_for_messages(
    messages: list[dict[str, Any]],
    *,
    out_dir: str,
    account_dir: str | None,
    decrypted_dir: str,
    wxid: str,
    export_images: bool = True,
    export_voices: bool = False,
    export_videos: bool = False,
    image_quality: str = "best",
    image_naming: str = "datetime",
    wxgf_convert: str = "webp",
    voice_convert: str = "mp3",
    web_optimize: bool = False,
    max_width: int = 1600,
    thumb_width: int = 480,
    webp_quality: int = 82,
    xor_key: int | None = None,
    aes_key: str | None = None,
    existing_index: dict[str, dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """统一处理消息中的图片、语音与视频导出，更新每条消息的 media 字段并输出 media_index。"""
    ffmpeg_path = find_ffmpeg()
    silk_decoder_path = find_silk_decoder()
    index_by_id: dict[str, dict[str, Any]] = dict(existing_index or {})
    existing_by_msg: dict[tuple[str, int], dict[str, Any]] = {}
    for item in index_by_id.values():
        sid = item.get("msg_server_id")
        if sid:
            existing_by_msg[(item.get("type", ""), int(sid))] = item

    img_stats = {"exported": 0, "skipped_cached": 0, "transcoded_wxgf": 0, "needs_transcode": 0, "failed": 0}
    voice_stats = {"exported": 0, "skipped_cached": 0, "transcoded_mp3": 0, "needs_transcode": 0, "missing": 0}
    video_stats = {"exported_mp4": 0, "exported_thumb": 0, "skipped_cached": 0, "missing": 0}

    # --- 1. Images ---
    if export_images and account_dir:
        attach_dir = os.path.join(account_dir, "msg", "attach")
        img_msgs = [m for m in messages if m["type"] == "image"]
        if img_msgs and os.path.isdir(attach_dir):
            from wxdata.keystore import ensure_image_keys

            resolved_xor, resolved_aes = (xor_key, aes_key)
            if resolved_xor is None or not resolved_aes:
                kx, ka = ensure_image_keys(attach_dir, wxid)
                resolved_xor = resolved_xor if resolved_xor is not None else kx
                resolved_aes = resolved_aes or ka

            if resolved_xor is not None:
                disk_index = build_disk_image_index(attach_dir, quality=image_quality)
                img_dir = os.path.join(out_dir, "images")
                thumb_dir = os.path.join(out_dir, "images", "thumbs")
                os.makedirs(img_dir, exist_ok=True)

                aes_dec = AesEcbDecryptor(resolved_aes[:16].encode("ascii")) if resolved_aes else None
                try:
                    for m in img_msgs:
                        sid = int(m["server_id"]) if m.get("server_id") else 0
                        cached = existing_by_msg.get(("image", sid)) if sid else None
                        if cached and not cached.get("needs_transcode"):
                            c_rel = cached.get("rel_path")
                            c_thumb = cached.get("thumb_path")
                            rel_ok = bool(c_rel and os.path.exists(os.path.join(out_dir, c_rel)))
                            thumb_ok = (not web_optimize) or (not c_thumb) or os.path.exists(os.path.join(out_dir, c_thumb))
                            if rel_ok and thumb_ok:
                                m["image"] = c_rel
                                extra = m.setdefault("extra", {})
                                if cached.get("md5"):
                                    extra["image_md5"] = cached["md5"]
                                if c_thumb:
                                    extra["thumb_path"] = c_thumb
                                if cached.get("width") and cached.get("height"):
                                    extra["width"] = cached["width"]
                                    extra["height"] = cached["height"]
                                img_stats["skipped_cached"] += 1
                                continue

                        dat_path = find_image_dat_for_msg(m.get("_raw_xml", ""), m.get("_packed"), disk_index)
                        if not dat_path:
                            img_stats["failed"] += 1
                            continue
                        try:
                            plain, orig_ext = decrypt_dat_file(dat_path, resolved_xor, aes_dec)
                            md5_hex = hashlib.md5(plain).hexdigest()
                            needs_transcode = False
                            final_bytes, final_ext = plain, orig_ext

                            if orig_ext == ".wxgf":
                                final_bytes, final_ext, ok = transcode_wxgf(
                                    plain, target_fmt=wxgf_convert, quality=webp_quality, ffmpeg_path=ffmpeg_path
                                )
                                if ok:
                                    img_stats["transcoded_wxgf"] += 1
                                elif wxgf_convert != "none":
                                    needs_transcode = True
                                    img_stats["needs_transcode"] += 1

                            thumb_bytes = None
                            thumb_ext = None
                            width, height = None, None
                            if web_optimize:
                                final_bytes, final_ext, thumb_bytes, thumb_ext, width, height = optimize_image_for_web(
                                    final_bytes,
                                    final_ext,
                                    max_width=max_width,
                                    thumb_width=thumb_width,
                                    webp_quality=webp_quality,
                                )
                            else:
                                width, height = inspect_image_size(final_bytes)

                            base_name = (
                                md5_hex
                                if image_naming == "md5"
                                else f"{m['date']}_{m['time'].replace(':', '')}_{m['local_id']}"
                            )
                            fname = f"{base_name}{final_ext}"
                            rel_path = f"images/{fname}"
                            dst_path = os.path.join(img_dir, fname)

                            if image_naming == "md5" and os.path.exists(dst_path):
                                img_stats["skipped_cached"] += 1
                            else:
                                atomic_write_bytes(dst_path, final_bytes)
                                img_stats["exported"] += 1

                            rel_thumb = None
                            if thumb_bytes and thumb_ext:
                                os.makedirs(thumb_dir, exist_ok=True)
                                tfname = f"{base_name}{thumb_ext}"
                                rel_thumb = f"images/thumbs/{tfname}"
                                atomic_write_bytes(os.path.join(thumb_dir, tfname), thumb_bytes)

                            m["image"] = rel_path
                            extra = m.setdefault("extra", {})
                            extra["image_md5"] = md5_hex
                            if rel_thumb:
                                extra["thumb_path"] = rel_thumb
                            if width and height:
                                extra["width"] = width
                                extra["height"] = height
                            if needs_transcode:
                                extra["needs_transcode"] = True

                            media_id = f"img_{m['server_id'] or m['local_id']}_{md5_hex[:8]}"
                            prev = index_by_id.get(media_id, {})
                            index_by_id[media_id] = {
                                "id": media_id,
                                "md5": md5_hex,
                                "type": "image",
                                "rel_path": rel_path,
                                "thumb_path": rel_thumb,
                                "original_ext": orig_ext.lstrip("."),
                                "ext": final_ext.lstrip("."),
                                "width": width,
                                "height": height,
                                "size_bytes": len(final_bytes),
                                "date": m["date"],
                                "diary_date": m["diary_date"],
                                "timestamp": m["timestamp"],
                                "sender": m["sender"],
                                "msg_server_id": m["server_id"],
                                "needs_transcode": needs_transcode,
                                "ai_caption": prev.get("ai_caption"),
                                "ai_tags": prev.get("ai_tags", []),
                            }
                        except Exception:
                            img_stats["failed"] += 1
                finally:
                    if aes_dec:
                        aes_dec.close()

    # --- 2. Voices ---
    if export_voices:
        voice_msgs = [m for m in messages if m["type"] == "voice"]
        if voice_msgs:
            voice_map = build_voice_index(decrypted_dir)
            voice_dir = os.path.join(out_dir, "voices")
            os.makedirs(voice_dir, exist_ok=True)
            for m in voice_msgs:
                sid = int(m["server_id"]) if m.get("server_id") else 0
                cached = existing_by_msg.get(("voice", sid)) if sid else None
                if cached and not cached.get("needs_transcode"):
                    c_rel = cached.get("rel_path")
                    if c_rel and os.path.exists(os.path.join(out_dir, c_rel)):
                        m.setdefault("extra", {})["audio_path"] = c_rel
                        voice_stats["skipped_cached"] += 1
                        continue

                blob = voice_map.get(int(m["server_id"] or 0)) or voice_map.get(-int(m["local_id"]))
                if not blob:
                    voice_stats["missing"] += 1
                    continue
                md5_hex = hashlib.md5(blob).hexdigest()
                orig_ext = ".silk" if b"SILK" in blob[:16] else ".aud"
                out_bytes, ext, converted = transcode_silk(
                    blob,
                    target_fmt=voice_convert,
                    ffmpeg_path=ffmpeg_path,
                    silk_decoder_path=silk_decoder_path,
                )
                needs_transcode = (voice_convert != "none" and orig_ext == ".silk" and not converted)
                if converted:
                    voice_stats["transcoded_mp3"] += 1
                elif needs_transcode:
                    voice_stats["needs_transcode"] += 1

                fname = f"{m['date']}_{m['time'].replace(':', '')}_{m['local_id']}{ext}"
                rel_path = f"voices/{fname}"
                atomic_write_bytes(os.path.join(voice_dir, fname), out_bytes)
                m.setdefault("extra", {})["audio_path"] = rel_path
                voice_stats["exported"] += 1

                media_id = f"voice_{m['server_id'] or m['local_id']}"
                prev = index_by_id.get(media_id, {})
                index_by_id[media_id] = {
                    "id": media_id,
                    "md5": md5_hex,
                    "type": "voice",
                    "rel_path": rel_path,
                    "thumb_path": None,
                    "original_ext": orig_ext.lstrip("."),
                    "ext": ext.lstrip("."),
                    "width": None,
                    "height": None,
                    "size_bytes": len(out_bytes),
                    "date": m["date"],
                    "diary_date": m["diary_date"],
                    "timestamp": m["timestamp"],
                    "sender": m["sender"],
                    "msg_server_id": m["server_id"],
                    "needs_transcode": needs_transcode,
                    "ai_caption": prev.get("ai_caption"),
                    "ai_tags": prev.get("ai_tags", []),
                }

    # --- 3. Videos ---
    if export_videos and account_dir:
        video_msgs = [m for m in messages if m["type"] == "video"]
        if video_msgs:
            md5_to_mp4, stem_pair = build_video_index(account_dir, decrypted_dir)
            video_dir = os.path.join(out_dir, "videos")
            os.makedirs(video_dir, exist_ok=True)
            for m in video_msgs:
                sid = int(m["server_id"]) if m.get("server_id") else 0
                cached = existing_by_msg.get(("video", sid)) if sid else None
                if cached:
                    c_rel = cached.get("rel_path")
                    c_thumb = cached.get("thumb_path")
                    if c_rel and os.path.exists(os.path.join(out_dir, c_rel)):
                        if c_rel.endswith(".mp4"):
                            m.setdefault("extra", {})["video_path"] = c_rel
                        if c_thumb and os.path.exists(os.path.join(out_dir, c_thumb)):
                            m.setdefault("extra", {})["thumb_path"] = c_thumb
                        video_stats["skipped_cached"] += 1
                        continue

                mp4_src, jpg_src = find_video_files_for_msg(
                    m.get("_raw_xml", ""), m.get("_packed"), md5_to_mp4, stem_pair
                )
                if not mp4_src and not jpg_src:
                    video_stats["missing"] += 1
                    continue
                base_name = f"{m['date']}_{m['time'].replace(':', '')}_{m['local_id']}"
                rel_vid = None
                rel_cover = None
                size_bytes = 0
                md5_hex = ""
                if mp4_src and os.path.exists(mp4_src):
                    with open(mp4_src, "rb") as f:
                        vdata = f.read()
                    md5_hex = hashlib.md5(vdata).hexdigest()
                    vname = (f"{md5_hex}.mp4") if image_naming == "md5" else f"{base_name}.mp4"
                    rel_vid = f"videos/{vname}"
                    atomic_write_bytes(os.path.join(video_dir, vname), vdata)
                    size_bytes = len(vdata)
                    m.setdefault("extra", {})["video_path"] = rel_vid
                    video_stats["exported_mp4"] += 1
                if jpg_src and os.path.exists(jpg_src):
                    with open(jpg_src, "rb") as f:
                        tdata = f.read()
                    if not md5_hex:
                        md5_hex = hashlib.md5(tdata).hexdigest()
                    tname = (f"{md5_hex}_thumb.jpg") if image_naming == "md5" else f"{base_name}_thumb.jpg"
                    rel_cover = f"videos/{tname}"
                    atomic_write_bytes(os.path.join(video_dir, tname), tdata)
                    m.setdefault("extra", {})["thumb_path"] = rel_cover
                    video_stats["exported_thumb"] += 1

                media_id = f"video_{m['server_id'] or m['local_id']}"
                prev = index_by_id.get(media_id, {})
                index_by_id[media_id] = {
                    "id": media_id,
                    "md5": md5_hex,
                    "type": "video",
                    "rel_path": rel_vid or rel_cover,
                    "thumb_path": rel_cover,
                    "original_ext": "mp4" if rel_vid else "jpg",
                    "ext": "mp4" if rel_vid else "jpg",
                    "width": None,
                    "height": None,
                    "size_bytes": size_bytes,
                    "date": m["date"],
                    "diary_date": m["diary_date"],
                    "timestamp": m["timestamp"],
                    "sender": m["sender"],
                    "msg_server_id": m["server_id"],
                    "needs_transcode": False,
                    "ai_caption": prev.get("ai_caption"),
                    "ai_tags": prev.get("ai_tags", []),
                }

    items = sorted(index_by_id.values(), key=lambda x: (x["timestamp"], x["id"]))
    return items, {
        "images": img_stats,
        "voices": voice_stats,
        "videos": video_stats,
        "total_media_items": len(items),
    }


def write_media_index(out_dir: str, items: list[dict[str, Any]]) -> str:
    path = os.path.join(out_dir, "media_index.json")
    payload = {
        "total": len(items),
        "items": items,
    }
    atomic_write_text(path, json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    return path


def load_media_index(out_dir: str) -> dict[str, dict[str, Any]]:
    path = os.path.join(out_dir, "media_index.json")
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return {item["id"]: item for item in data.get("items", []) if isinstance(item, dict) and "id" in item}
    except Exception:
        return {}
