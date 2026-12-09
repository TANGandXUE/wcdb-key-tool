#!/usr/bin/env python3
"""wxdata.py — 微信 4.x 实时采集与结构化清洗统一 CLI（Layer 1 & Layer 2）。

专为 AI Agent 编排与批处理设计：
  - 支持 --json-output 机器模式（stdout 输出单行标准 JSON，日志走 stderr）
  - Layer 1 (sync): 多账号密钥隔离缓存 + 只读快照 + SQLCipher4 WAL 实时解密合并
  - Layer 2 (export / media / sns): 水位线增量同步、按天/全量拆分、日切、分段、脱敏、
    .wxgf 自动转 WebP/JPG、缩略图、语音/视频及朋友圈导出

Usage:
    python wxdata.py status --json-output
    python wxdata.py sync --scope core --include-wal --json-output
    python wxdata.py contacts --json-output
    python wxdata.py init --contact "昵称" --day-cutoff 04:00 --web-optimize
    python wxdata.py export --incremental --json-output
    python wxdata.py sns --user "自己,对方" --formats json,md --json-output
    python wxdata.py schema
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import sys
import time
from datetime import datetime, timedelta
from typing import Any

import wcdb_key_tool_windows as _wcdb
from wxdata import (
    EXIT_ARG_ERROR,
    EXIT_DEP_ERROR,
    EXIT_ERROR,
    EXIT_KEY_ERROR,
    EXIT_OK,
    __version__,
)
from wxdata.cleaner import (
    count_messages_for_username,
    extract_and_clean_messages,
    find_message_dbs,
    load_contacts,
    resolve_contact,
)
from wxdata.config import DEFAULT_CONFIG, load_config, save_config
from wxdata.exporters import export_all_formats, strip_internal_fields
from wxdata.keystore import (
    account_keystore_path,
    ensure_db_keys,
    ensure_image_keys,
    infer_account_dir,
    infer_wxid,
    load_account_keystore,
    migrate_legacy_keys,
    verify_db_keys_against_files,
)
from wxdata.media import (
    check_media_deps,
    export_media_for_messages,
    load_media_index,
    write_media_index,
)
from wxdata.sns import export_sns, extract_sns_moments
from wxdata.state import load_state, save_state
from wxdata.sync import sync_databases

EXIT_CODE_DESCRIPTIONS = {
    EXIT_OK: "成功",
    EXIT_ERROR: "通用运行时错误",
    EXIT_ARG_ERROR: "命令行参数或配置错误",
    EXIT_KEY_ERROR: "密钥缺失、校验失败或微信未运行/未登录",
    EXIT_DEP_ERROR: "必需的外部依赖或已解密数据库缺失",
}


class CliError(RuntimeError):
    def __init__(self, message: str, exit_code: int = EXIT_ERROR, error_code: str = "RUNTIME_ERROR") -> None:
        super().__init__(message)
        self.exit_code = exit_code
        self.error_code = error_code


def _log(msg: str, args: argparse.Namespace) -> None:
    if getattr(args, "quiet", False):
        return
    stream = sys.stderr if getattr(args, "json_output", False) else sys.stdout
    print(msg, file=stream, flush=True)


def _sanitize_dirname(name: str) -> str:
    return re.sub(r'[<>:"/\\|?*]+', "_", name).strip() or "contact"


def _parse_date_range(
    since: str | None,
    until: str | None,
    last_days: int | None,
) -> tuple[int | None, int | None]:
    if last_days is not None and not since:
        since = (datetime.now() - timedelta(days=max(0, last_days - 1))).strftime("%Y-%m-%d")
    since_ts = int(datetime.strptime(since, "%Y-%m-%d").timestamp()) if since else None
    until_ts = int(datetime.strptime(until + " 23:59:59", "%Y-%m-%d %H:%M:%S").timestamp()) if until else None
    return since_ts, until_ts


def _resolve_contact_from_args_or_cfg(
    args: argparse.Namespace,
    cfg: dict[str, Any],
    contacts: list[dict[str, str]],
    msg_dbs: list[str],
) -> tuple[dict[str, str], int]:
    query = getattr(args, "contact", None) or (cfg.get("contact") or {}).get("username") or (cfg.get("contact") or {}).get("display_name")
    if not query:
        raise CliError("未指定目标联系人，请传 --contact 或先运行 wxdata.py init", EXIT_ARG_ERROR, "MISSING_CONTACT")
    try:
        return resolve_contact(contacts, msg_dbs, query)
    except LookupError as exc:
        raise CliError(str(exc), EXIT_ARG_ERROR, "CONTACT_RESOLUTION_FAILED") from exc


def _resolve_out_dir(args: argparse.Namespace, cfg: dict[str, Any], display_name: str) -> str:
    if getattr(args, "out", None):
        return args.out
    base_out = cfg.get("out_dir") or "exports"
    return os.path.join(base_out, _sanitize_dirname(display_name))


# ============================================================
# Subcommand Handlers
# ============================================================

def handle_init(args: argparse.Namespace, cfg: dict[str, Any]) -> dict[str, Any]:
    db_dir = getattr(args, "db_dir", None) or cfg.get("db_dir") or _wcdb.auto_detect_db_dir() or ""
    if not db_dir or not os.path.isdir(db_dir):
        raise CliError("未能检测到微信 db_storage 目录，请传 --db-dir 手动指定", EXIT_DEP_ERROR, "DB_DIR_NOT_FOUND")

    wxid = infer_wxid(db_dir)
    acc_dir = infer_account_dir(db_dir) or ""
    decrypted_dir = getattr(args, "decrypted_dir", None) or cfg.get("decrypted_dir") or "decrypted"

    contact_info = dict(cfg.get("contact") or {})
    if getattr(args, "contact", None):
        contact_db = os.path.join(decrypted_dir, "contact", "contact.db")
        msg_dbs = find_message_dbs(decrypted_dir)
        if os.path.exists(contact_db) and msg_dbs:
            contacts = load_contacts(contact_db)
            target, cnt = resolve_contact(contacts, msg_dbs, args.contact)
            contact_info = {
                "username": target["username"],
                "display_name": target["display_name"],
                "message_count": cnt,
            }
        else:
            contact_info = {"username": "", "display_name": args.contact}

    new_cfg = dict(cfg)
    new_cfg["account_wxid"] = wxid
    new_cfg["account_dir"] = acc_dir
    new_cfg["db_dir"] = db_dir
    new_cfg["decrypted_dir"] = decrypted_dir
    new_cfg["contact"] = contact_info

    for field in (
        "self_name", "peer_name", "out_dir", "day_cutoff", "session_gap_minutes",
        "merge_burst_seconds", "split_mode", "redact", "wxgf_convert", "voice_convert",
        "image_quality", "image_naming", "max_width", "thumb_width", "webp_quality",
    ):
        val = getattr(args, field, None)
        if val is not None:
            new_cfg[field] = val

    if getattr(args, "formats", None):
        new_cfg["formats"] = [x.strip().lower() for x in args.formats.split(",") if x.strip()]
    if getattr(args, "web_optimize", None) is not None:
        new_cfg["web_optimize"] = bool(args.web_optimize)
    if getattr(args, "export_voices", None) is not None:
        new_cfg["export_voices"] = bool(args.export_voices)
    if getattr(args, "export_videos", None) is not None:
        new_cfg["export_videos"] = bool(args.export_videos)

    cfg_path = getattr(args, "config", None) or "config.json"
    if not args.dry_run:
        saved_path = save_config(new_cfg, cfg_path)
    else:
        saved_path = os.path.abspath(cfg_path)

    return {"config_path": saved_path, "config": new_cfg, "dry_run": args.dry_run}


def handle_sync(args: argparse.Namespace, cfg: dict[str, Any]) -> dict[str, Any]:
    db_dir = getattr(args, "db_dir", None) or cfg.get("db_dir") or None
    decrypted_dir = getattr(args, "decrypted_dir", None) or cfg.get("decrypted_dir") or "decrypted"
    try:
        res = sync_databases(
            db_dir=db_dir,
            decrypted_dir=decrypted_dir,
            scope=args.scope,
            include_wal=args.include_wal,
            force_rescan_keys=args.force_rescan_keys,
            force_decrypt=args.force_decrypt,
            check_image_keys=args.check_image_keys,
            dry_run=args.dry_run,
        )
    except RuntimeError as exc:
        msg = str(exc)
        code = EXIT_KEY_ERROR if ("密钥" in msg or "Weixin.exe" in msg) else EXIT_ERROR
        raise CliError(msg, code, "SYNC_FAILED") from exc

    if res["failed_count"] > 0 and res["updated_count"] == 0 and res["skipped_count"] == 0:
        raise CliError("所有目标数据库同步失败", EXIT_KEY_ERROR, "SYNC_ALL_FAILED")
    return res


def handle_contacts(args: argparse.Namespace, cfg: dict[str, Any]) -> dict[str, Any]:
    decrypted_dir = getattr(args, "decrypted_dir", None) or cfg.get("decrypted_dir") or "decrypted"
    contact_db = os.path.join(decrypted_dir, "contact", "contact.db")
    if not os.path.exists(contact_db):
        raise CliError(f"未找到联系人数据库: {contact_db}，请先执行 wxdata.py sync", EXIT_DEP_ERROR, "MISSING_DECRYPTED_DB")

    msg_dbs = find_message_dbs(decrypted_dir)
    if not msg_dbs:
        raise CliError(f"未找到消息数据库: {decrypted_dir}\\message\\message_*.db", EXIT_DEP_ERROR, "MISSING_DECRYPTED_DB")

    contacts = load_contacts(contact_db)
    kw = (getattr(args, "query", None) or "").strip().lower()
    rows = []
    for c in contacts:
        if kw and not (
            kw in c["remark"].lower()
            or kw in c["nick_name"].lower()
            or kw in c["alias"].lower()
            or kw in c["username"].lower()
        ):
            continue
        cnt = count_messages_for_username(msg_dbs, c["username"])
        if cnt > 0 or args.include_empty:
            rows.append({**c, "message_count": cnt})

    rows.sort(key=lambda x: x["message_count"], reverse=True)
    if args.limit and args.limit > 0:
        rows = rows[: args.limit]

    if not args.json_output:
        _log(f"共找到 {len(rows)} 个联系人/群聊：\n", args)
        for item in rows:
            _log(
                f"  [{item['message_count']:5d} 条] {item['display_name']} "
                f"(备注={item['remark']!r}, 昵称={item['nick_name']!r}, id={item['username']})",
                args,
            )

    return {"total": len(rows), "contacts": rows}


def handle_export(args: argparse.Namespace, cfg: dict[str, Any]) -> dict[str, Any]:
    if getattr(args, "sync", False):
        _log("[*] 正在同步最新微信数据库（含 WAL）...", args)
        handle_sync(
            argparse.Namespace(
                db_dir=getattr(args, "db_dir", None),
                decrypted_dir=getattr(args, "decrypted_dir", None),
                scope="core",
                include_wal=True,
                force_rescan_keys=False,
                force_decrypt=False,
                check_image_keys=False,
                dry_run=args.dry_run,
            ),
            cfg,
        )

    decrypted_dir = getattr(args, "decrypted_dir", None) or cfg.get("decrypted_dir") or "decrypted"
    contact_db = os.path.join(decrypted_dir, "contact", "contact.db")
    if not os.path.exists(contact_db):
        raise CliError(f"未找到 {contact_db}，请先运行 wxdata.py sync", EXIT_DEP_ERROR, "MISSING_DECRYPTED_DB")
    msg_dbs = find_message_dbs(decrypted_dir)
    if not msg_dbs:
        raise CliError(f"未找到 {decrypted_dir}\\message\\message_*.db", EXIT_DEP_ERROR, "MISSING_DECRYPTED_DB")

    contacts = load_contacts(contact_db)
    contact_by_username = {c["username"]: c for c in contacts}
    target, total_in_db = _resolve_contact_from_args_or_cfg(args, cfg, contacts, msg_dbs)

    db_dir = getattr(args, "db_dir", None) or cfg.get("db_dir") or _wcdb.auto_detect_db_dir() or ""
    account_dir = getattr(args, "account_dir", None) or cfg.get("account_dir") or infer_account_dir(db_dir) or ""
    wxid = cfg.get("account_wxid") or infer_wxid(db_dir)

    day_cutoff = args.day_cutoff if args.day_cutoff is not None else cfg.get("day_cutoff", "00:00")
    session_gap = args.session_gap_minutes if args.session_gap_minutes is not None else int(cfg.get("session_gap_minutes", 30))
    merge_burst = args.merge_burst_seconds if args.merge_burst_seconds is not None else int(cfg.get("merge_burst_seconds", 0))
    self_name = args.self_name if args.self_name is not None else cfg.get("self_name", "我")
    peer_name = args.peer_name if args.peer_name is not None else (cfg.get("peer_name") or target["display_name"])
    redact = args.redact if args.redact is not None else cfg.get("redact", "none")
    keep_raw_xml = args.keep_raw_xml if args.keep_raw_xml is not None else bool(cfg.get("keep_raw_xml", False))
    with_stats = args.with_stats if args.with_stats is not None else bool(cfg.get("with_stats", True))

    fmt_raw = args.formats or ",".join(cfg.get("formats", ["db", "json", "jsonl", "md"]))
    formats = {f.strip().lower() for f in fmt_raw.split(",") if f.strip()}
    valid_formats = {"db", "json", "jsonl", "md"}
    if not formats or not formats.issubset(valid_formats):
        raise CliError(f"无效的 formats: {fmt_raw}，支持: db,json,jsonl,md", EXIT_ARG_ERROR, "INVALID_FORMATS")

    split_mode = args.split_mode or cfg.get("split_mode", "both")
    if split_mode not in ("all", "daily", "both"):
        raise CliError(f"无效的 split-mode: {split_mode}", EXIT_ARG_ERROR, "INVALID_SPLIT_MODE")

    include_types = {t.strip() for t in args.include_types.split(",") if t.strip()} if args.include_types else None
    exclude_types = {t.strip() for t in args.exclude_types.split(",") if t.strip()} if args.exclude_types else None

    since_ts, until_ts = _parse_date_range(args.since, args.until, args.last_days)
    target_dates = {d.strip() for d in args.dates.split(",") if d.strip()} if args.dates else None

    out_dir = _resolve_out_dir(args, cfg, target["display_name"])
    state_path = args.state_file or os.path.join(out_dir, "state.json")
    state = load_state(state_path)

    incremental = bool(args.incremental and not args.full)

    messages = extract_and_clean_messages(
        msg_dbs,
        target,
        contact_by_username,
        wxid,
        decrypted_dir=decrypted_dir,
        since_ts=since_ts,
        until_ts=until_ts,
        day_cutoff=day_cutoff,
        session_gap_minutes=session_gap,
        self_name=self_name,
        peer_name=peer_name,
        include_types=include_types,
        exclude_types=exclude_types,
        redact=redact,
        keep_raw_xml=keep_raw_xml,
    )

    if target_dates:
        messages = [m for m in messages if m["diary_date"] in target_dates]

    prev_max_ts = int(state.get("max_timestamp") or 0)
    prev_max_sid = int(state.get("max_server_id") or 0)
    if incremental and (prev_max_sid > 0 or prev_max_ts > 0):
        new_msgs = [
            m for m in messages
            if (m.get("server_id") and int(m["server_id"]) > prev_max_sid)
            or (not m.get("server_id") and int(m["timestamp"]) > prev_max_ts)
        ]
    else:
        new_msgs = messages

    export_images = args.export_images if args.export_images is not None else bool(cfg.get("export_images", True))
    export_voices = args.export_voices if args.export_voices is not None else bool(cfg.get("export_voices", False))
    export_videos = args.export_videos if args.export_videos is not None else bool(cfg.get("export_videos", False))
    image_quality = args.image_quality or cfg.get("image_quality", "best")
    image_naming = args.image_naming or cfg.get("image_naming", "datetime")
    wxgf_convert = args.wxgf_convert or cfg.get("wxgf_convert", "webp")
    voice_convert = getattr(args, "voice_convert", None) or cfg.get("voice_convert", "mp3")
    web_optimize = args.web_optimize if args.web_optimize is not None else bool(cfg.get("web_optimize", False))
    max_width = args.max_width if args.max_width is not None else int(cfg.get("max_width", 1600))
    thumb_width = args.thumb_width if args.thumb_width is not None else int(cfg.get("thumb_width", 480))
    webp_quality = args.webp_quality if args.webp_quality is not None else int(cfg.get("webp_quality", 82))
    cli_xor = int(args.xor_key, 16) if args.xor_key else None
    cli_aes = args.aes_key

    if args.dry_run:
        dates_preview = sorted({m["diary_date"] for m in new_msgs})
        return {
            "dry_run": True,
            "contact": target["display_name"],
            "contact_username": target["username"],
            "total_messages_in_scope": len(messages),
            "new_messages": len(new_msgs),
            "candidate_updated_dates": dates_preview,
            "out_dir": os.path.abspath(out_dir),
        }

    existing_media = load_media_index(out_dir) if incremental else {}
    media_items, media_stats = export_media_for_messages(
        messages,
        out_dir=out_dir,
        account_dir=account_dir,
        decrypted_dir=decrypted_dir,
        wxid=wxid,
        export_images=export_images,
        export_voices=export_voices,
        export_videos=export_videos,
        image_quality=image_quality,
        image_naming=image_naming,
        wxgf_convert=wxgf_convert,
        voice_convert=voice_convert,
        web_optimize=web_optimize,
        max_width=max_width,
        thumb_width=thumb_width,
        webp_quality=webp_quality,
        xor_key=cli_xor,
        aes_key=cli_aes,
        existing_index=existing_media,
    )

    media_index_path = None
    if media_items:
        media_index_path = write_media_index(out_dir, media_items)

    meta = {
        "contact_username": target["username"],
        "contact_display_name": peer_name,
        "contact_remark": target["remark"],
        "contact_nick_name": target["nick_name"],
        "self_name": self_name,
        "self_username": wxid,
        "day_cutoff": day_cutoff,
        "redact": redact,
        "exported_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "total_messages": len(messages),
        "exported_images": media_stats["images"]["exported"] + media_stats["images"]["skipped_cached"],
        "date_range": [messages[0]["diary_date"], messages[-1]["diary_date"]] if messages else [],
    }

    export_res = export_all_formats(
        out_dir,
        meta,
        messages,
        formats=formats,
        split_mode=split_mode,
        with_stats=with_stats,
        merge_burst_seconds=merge_burst,
        prev_day_hashes=state.get("day_hashes") if incremental else None,
        incremental=incremental,
        media_items=media_items,
    )

    if media_index_path:
        export_res["artifacts"].append(media_index_path)

    # 更新水位线状态
    max_sid = max([int(m["server_id"]) for m in messages if m.get("server_id")] or [prev_max_sid])
    max_ts = max([int(m["timestamp"]) for m in messages] or [prev_max_ts])
    new_media_ids = [it["id"] for it in media_items if it["id"] not in set(state.get("exported_media_ids", []))]
    state.update({
        "contact_username": target["username"],
        "max_server_id": max_sid,
        "max_timestamp": max_ts,
        "total_messages": len(messages),
        "day_hashes": export_res["day_hashes"],
        "exported_media_ids": [it["id"] for it in media_items],
    })
    save_state(state_path, state)

    _log(
        f"[+] 导出完成: {peer_display_msg(target, peer_name)} | 总计 {len(messages)} 条 (新增 {len(new_msgs)} 条) | "
        f"更新日期 {len(export_res['updated_dates'])} 天 | 媒体 {len(media_items)} 项 -> {out_dir}",
        args,
    )

    return {
        "contact_username": target["username"],
        "contact_display_name": peer_name,
        "total_in_db": total_in_db,
        "total_messages": len(messages),
        "new_messages": len(new_msgs),
        "updated_dates": export_res["updated_dates"],
        "total_days": export_res["total_days"],
        "new_media_count": len(new_media_ids),
        "media": media_stats,
        "artifacts": [os.path.abspath(p) for p in export_res["artifacts"]],
        "state_file": os.path.abspath(state_path),
        "out_dir": os.path.abspath(out_dir),
    }


def peer_display_msg(target: dict[str, str], peer_name: str) -> str:
    return f"{peer_name} ({target['username']})"


def handle_media(args: argparse.Namespace, cfg: dict[str, Any]) -> dict[str, Any]:
    # 独立媒体重导出：强制关闭增量以重新生成全部媒体与 media_index.json
    export_args = argparse.Namespace(**vars(args))
    export_args.sync = False
    export_args.incremental = False
    export_args.full = True
    export_args.formats = "json"
    export_args.split_mode = "daily"
    export_args.since = getattr(args, "since", None)
    export_args.until = getattr(args, "until", None)
    export_args.last_days = getattr(args, "last_days", None)
    export_args.dates = getattr(args, "dates", None)
    export_args.state_file = None
    export_args.day_cutoff = None
    export_args.session_gap_minutes = None
    export_args.merge_burst_seconds = None
    export_args.self_name = None
    export_args.peer_name = None
    export_args.redact = None
    export_args.keep_raw_xml = None
    export_args.with_stats = False
    export_args.include_types = "image,voice,video"
    export_args.exclude_types = None
    export_args.export_images = args.export_images if args.export_images is not None else True
    export_args.export_voices = args.export_voices if args.export_voices is not None else True
    export_args.export_videos = args.export_videos if args.export_videos is not None else True
    return handle_export(export_args, cfg)


def handle_sns(args: argparse.Namespace, cfg: dict[str, Any]) -> dict[str, Any]:
    decrypted_dir = getattr(args, "decrypted_dir", None) or cfg.get("decrypted_dir") or "decrypted"
    sns_db = os.path.join(decrypted_dir, "sns", "sns.db")
    if not os.path.exists(sns_db):
        raise CliError(f"未找到朋友圈库 {sns_db}，请先运行 wxdata.py sync --scope core", EXIT_DEP_ERROR, "MISSING_SNS_DB")

    contact_db = os.path.join(decrypted_dir, "contact", "contact.db")
    user_filter: set[str] | None = None
    if args.user:
        contacts = load_contacts(contact_db) if os.path.exists(contact_db) else []
        user_filter = set()
        for tok in [t.strip() for t in args.user.split(",") if t.strip()]:
            matched = [
                c["username"] for c in contacts
                if tok.lower() in (
                    c["username"].lower(), c["remark"].lower(), c["nick_name"].lower(), c["alias"].lower()
                )
            ]
            if matched:
                user_filter.update(matched)
            else:
                user_filter.add(tok)

    since_ts, until_ts = _parse_date_range(args.since, args.until, args.last_days)
    day_cutoff = args.day_cutoff if args.day_cutoff is not None else cfg.get("day_cutoff", "00:00")
    redact = args.redact if args.redact is not None else cfg.get("redact", "none")

    posts = extract_sns_moments(
        decrypted_dir=decrypted_dir,
        users=user_filter,
        since_ts=since_ts,
        until_ts=until_ts,
        day_cutoff=day_cutoff,
        redact=redact,
        include_deleted=args.include_deleted,
    )

    out_dir = args.out or os.path.join(cfg.get("out_dir") or "exports", "sns")
    if args.dry_run:
        return {
            "dry_run": True,
            "total_moments": len(posts),
            "out_dir": os.path.abspath(out_dir),
        }

    formats = {f.strip().lower() for f in (args.formats or "json,md").split(",") if f.strip()}
    res = export_sns(out_dir, posts, formats=formats, split_mode=args.split_mode)
    _log(f"[+] 朋友圈导出完成: {res['total']} 条动态 ({res['days']} 天) -> {out_dir}", args)
    return {
        "total_moments": res["total"],
        "days": res["days"],
        "out_dir": os.path.abspath(out_dir),
        "artifacts": [os.path.abspath(p) for p in res["artifacts"]],
    }


def handle_status(args: argparse.Namespace, cfg: dict[str, Any]) -> dict[str, Any]:
    db_dir = getattr(args, "db_dir", None) or cfg.get("db_dir") or _wcdb.auto_detect_db_dir() or ""
    wxid = cfg.get("account_wxid") or (infer_wxid(db_dir) if db_dir else "default")
    decrypted_dir = getattr(args, "decrypted_dir", None) or cfg.get("decrypted_dir") or "decrypted"

    if db_dir and os.path.isdir(db_dir):
        ks = migrate_legacy_keys(wxid, db_dir)
        db_files, _ = _wcdb.collect_db_files(db_dir)
        ok, missing = verify_db_keys_against_files(ks.get("db_keys") or {}, db_dir)
    else:
        ks = load_account_keystore(wxid)
        db_files = []
        ok, missing = False, []

    decrypted_dbs = []
    if os.path.isdir(decrypted_dir):
        for r, _dirs, files in os.walk(decrypted_dir):
            for f in files:
                if f.endswith(".db"):
                    decrypted_dbs.append(os.path.relpath(os.path.join(r, f), decrypted_dir))

    deps = check_media_deps()
    contact_name = (cfg.get("contact") or {}).get("display_name") or (cfg.get("contact") or {}).get("username")
    state_info = None
    if contact_name:
        sp = os.path.join(cfg.get("out_dir") or "exports", _sanitize_dirname(contact_name), "state.json")
        if os.path.exists(sp):
            state_info = load_state(sp)

    data = {
        "version": __version__,
        "wxid": wxid,
        "db_dir": db_dir,
        "total_source_dbs": len(db_files),
        "keystore_path": account_keystore_path(wxid),
        "db_keys_valid": ok,
        "missing_db_keys": missing,
        "image_xor_key": f"0x{ks['image_xor_key']:02x}" if ks.get("image_xor_key") is not None else None,
        "image_aes_key_cached": bool(ks.get("image_aes_key")),
        "decrypted_dir": os.path.abspath(decrypted_dir),
        "decrypted_db_count": len(decrypted_dbs),
        "dependencies": deps,
        "config_contact": cfg.get("contact"),
        "state": state_info,
    }
    if not args.json_output:
        _log(json.dumps(data, indent=2, ensure_ascii=False), args)
    return data


def handle_schema(_args: argparse.Namespace, _cfg: dict[str, Any]) -> dict[str, Any]:
    schema = {
        "tool": "wxdata",
        "version": __version__,
        "exit_codes": {str(k): v for k, v in EXIT_CODE_DESCRIPTIONS.items()},
        "json_output_envelope": {
            "status": "ok | error",
            "command": "subcommand name",
            "error_code": "null | ERROR_CODE_STRING",
            "error": "null | error message",
            "data": "object",
            "duration_ms": "integer",
        },
        "commands": {
            "init": {
                "description": "初始化或更新 config.json 绑定账号、目标联系人与默认清洗参数",
                "flags": ["--contact", "--db-dir", "--decrypted-dir", "--self-name", "--peer-name", "--out-dir", "--day-cutoff", "--session-gap-minutes", "--merge-burst-seconds", "--formats", "--split-mode", "--redact", "--wxgf-convert", "--voice-convert", "--web-optimize", "--max-width", "--thumb-width", "--webp-quality", "--image-quality", "--image-naming", "--export-voices", "--export-videos"],
            },
            "sync": {
                "description": "Layer 1: 刷新密钥、只读快照解密核心或全部微信数据库（含加密 WAL 帧合并）",
                "flags": ["--scope core|all", "--include-wal / --no-wal", "--force-rescan-keys", "--force-decrypt", "--check-image-keys", "--db-dir", "--decrypted-dir"],
            },
            "contacts": {
                "description": "列出或检索有聊天记录的联系人",
                "flags": ["--query", "--limit", "--include-empty", "--decrypted-dir"],
            },
            "export": {
                "description": "Layer 2: 增量或全量清洗导出聊天记录与媒体（DB/JSON/JSONL/MD）",
                "flags": ["--contact", "--incremental / --full", "--since", "--until", "--last-days", "--dates", "--state-file", "--formats", "--split-mode all|daily|both", "--day-cutoff", "--session-gap-minutes", "--merge-burst-seconds", "--include-types", "--exclude-types", "--keep-raw-xml", "--self-name", "--peer-name", "--redact none|basic|strict", "--with-stats / --no-stats", "--export-images / --no-images", "--export-voices", "--export-videos", "--image-quality best|original|thumb", "--image-naming datetime|md5", "--wxgf-convert webp|jpg|png|none", "--voice-convert mp3|wav|none", "--web-optimize", "--max-width", "--thumb-width", "--webp-quality", "--xor-key", "--aes-key", "--sync", "--out"],
            },
            "media": {
                "description": "Layer 2: 独立重导出指定联系人的图片、语音与视频并更新 media_index.json",
                "flags": ["--contact", "--out", "--export-images / --no-images", "--export-voices / --no-voices", "--export-videos / --no-videos", "--wxgf-convert", "--voice-convert", "--web-optimize", "--max-width", "--thumb-width", "--webp-quality", "--image-quality", "--image-naming"],
            },
            "sns": {
                "description": "Layer 2: 导出并清洗微信朋友圈（sns.db）",
                "flags": ["--user", "--since", "--until", "--last-days", "--day-cutoff", "--redact", "--include-deleted", "--formats", "--split-mode", "--out"],
            },
            "status": {
                "description": "检查密钥缓存健康度、已解密库、ffmpeg/Pillow 依赖与增量水位线",
                "flags": ["--db-dir", "--decrypted-dir"],
            },
            "schema": {
                "description": "输出 CLI 自发现 JSON Schema",
                "flags": [],
            },
        },
        "global_flags": ["--config", "--json-output", "--dry-run", "--quiet", "--verbose"],
    }
    return schema


# ============================================================
# Argument Parser
# ============================================================

def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", default=argparse.SUPPRESS, help="配置文件路径（默认 config.json）")
    common.add_argument("--json-output", action="store_true", default=argparse.SUPPRESS, help="机器模式：stdout 仅输出单行 JSON")
    common.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="仅预览操作范围，不写文件")
    common.add_argument("--quiet", "-q", action="store_true", default=argparse.SUPPRESS, help="静默日志")
    common.add_argument("--verbose", "-v", action="store_true", default=argparse.SUPPRESS, help="详细日志")

    parser = argparse.ArgumentParser(
        prog="wxdata.py",
        description="微信 4.x 实时采集与结构化清洗引擎（Layer 1 & Layer 2）",
        parents=[common],
    )
    parser.set_defaults(config=None, json_output=False, dry_run=False, quiet=False, verbose=False)
    sub = parser.add_subparsers(dest="command", metavar="command")
    sub.required = True

    # init
    p_init = sub.add_parser("init", parents=[common], help="初始化 config.json 默认配置")
    p_init.add_argument("--contact", help="目标联系人昵称/备注/wxid")
    p_init.add_argument("--db-dir", help="微信 db_storage 目录")
    p_init.add_argument("--decrypted-dir", help="解密输出目录")
    p_init.add_argument("--self-name", help="自己显示称呼（如 我）")
    p_init.add_argument("--peer-name", help="对方显示称呼")
    p_init.add_argument("--out-dir", help="导出根目录")
    p_init.add_argument("--day-cutoff", help="日记日切时间 HH:MM（如 04:00）")
    p_init.add_argument("--session-gap-minutes", type=int, help="对话分段沉默阈值（分钟）")
    p_init.add_argument("--merge-burst-seconds", type=int, help="LLM 视图同人连发合并窗口（秒）")
    p_init.add_argument("--formats", help="导出格式，逗号分隔 db,json,jsonl,md")
    p_init.add_argument("--split-mode", choices=["all", "daily", "both"])
    p_init.add_argument("--redact", choices=["none", "basic", "strict"])
    p_init.add_argument("--wxgf-convert", choices=["webp", "jpg", "png", "none"])
    p_init.add_argument("--voice-convert", choices=["mp3", "wav", "none"])
    p_init.add_argument("--web-optimize", action=argparse.BooleanOptionalAction, default=None)
    p_init.add_argument("--max-width", type=int)
    p_init.add_argument("--thumb-width", type=int)
    p_init.add_argument("--webp-quality", type=int)
    p_init.add_argument("--image-quality", choices=["best", "original", "thumb"])
    p_init.add_argument("--image-naming", choices=["datetime", "md5"])
    p_init.add_argument("--export-voices", action=argparse.BooleanOptionalAction, default=None)
    p_init.add_argument("--export-videos", action=argparse.BooleanOptionalAction, default=None)

    # sync
    p_sync = sub.add_parser("sync", parents=[common], help="Layer 1: 解密并实时合并 WAL 数据库")
    p_sync.add_argument("--db-dir", help="微信 db_storage 目录")
    p_sync.add_argument("--decrypted-dir", help="明文数据库输出目录")
    p_sync.add_argument("--scope", choices=["core", "all"], default="core", help="同步范围：core（核心库）或 all（全部）")
    p_sync.add_argument("--include-wal", action=argparse.BooleanOptionalAction, default=True, help="是否合并加密 -wal 日志")
    p_sync.add_argument("--force-rescan-keys", action="store_true", help="强制重新扫描微信进程内存刷新密钥")
    p_sync.add_argument("--force-decrypt", action="store_true", help="忽略文件指纹缓存强制全量重解密")
    p_sync.add_argument("--check-image-keys", action="store_true", help="同时校验/刷新图片 XOR+AES 密钥")

    # contacts
    p_contacts = sub.add_parser("contacts", parents=[common], help="列出或搜索联系人")
    p_contacts.add_argument("--query", "-Q", help="按备注/昵称/微信号/wxid 过滤")
    p_contacts.add_argument("--limit", type=int, default=0, help="最多返回条数")
    p_contacts.add_argument("--include-empty", action="store_true", help="包含无聊天记录的联系人")
    p_contacts.add_argument("--decrypted-dir", help="已解密数据库目录")

    # export
    p_exp = sub.add_parser("export", parents=[common], help="Layer 2: 清洗并导出聊天记录与媒体")
    p_exp.add_argument("--contact", help="目标联系人昵称/备注/微信号/wxid")
    p_exp.add_argument("--db-dir", help="微信 db_storage 目录")
    p_exp.add_argument("--account-dir", help="微信账号根目录")
    p_exp.add_argument("--decrypted-dir", help="已解密数据库目录")
    p_exp.add_argument("--out", help="输出目录")
    p_exp.add_argument("--sync", action="store_true", help="导出前先执行 sync 刷新最新消息")
    p_exp.add_argument("--incremental", action="store_true", default=True, help="增量模式（默认开启，可被 --full 覆盖）")
    p_exp.add_argument("--full", action="store_true", help="强制全量重导并重写所有日期")
    p_exp.add_argument("--state-file", help="自定义水位线状态文件路径")
    p_exp.add_argument("--since", help="起始日期 YYYY-MM-DD")
    p_exp.add_argument("--until", help="结束日期 YYYY-MM-DD")
    p_exp.add_argument("--last-days", type=int, help="仅导出最近 N 天")
    p_exp.add_argument("--dates", help="仅导出指定日期列表，逗号分隔 YYYY-MM-DD")
    p_exp.add_argument("--formats", help="输出格式，逗号分隔: db,json,jsonl,md")
    p_exp.add_argument("--split-mode", choices=["all", "daily", "both"], help="全量/按天拆分策略")
    p_exp.add_argument("--day-cutoff", help="日记日切时间 HH:MM（如 04:00）")
    p_exp.add_argument("--session-gap-minutes", type=int, help="对话分段间隔阈值（分钟）")
    p_exp.add_argument("--merge-burst-seconds", type=int, help="在按天 JSON 生成 llm_blocks 合并连发消息的秒数")
    p_exp.add_argument("--include-types", help="只保留指定类型（逗号分隔）")
    p_exp.add_argument("--exclude-types", help="排除指定类型（逗号分隔，如 system,voip）")
    p_exp.add_argument("--keep-raw-xml", action=argparse.BooleanOptionalAction, default=None)
    p_exp.add_argument("--self-name", help="自己显示称呼")
    p_exp.add_argument("--peer-name", help="对方显示称呼")
    p_exp.add_argument("--redact", choices=["none", "basic", "strict"], help="敏感信息脱敏等级")
    p_exp.add_argument("--with-stats", action=argparse.BooleanOptionalAction, default=None, help="生成每日互动统计")
    p_exp.add_argument("--export-images", action=argparse.BooleanOptionalAction, default=None)
    p_exp.add_argument("--no-images", action="store_false", dest="export_images", help="不导出图片")
    p_exp.add_argument("--export-voices", action=argparse.BooleanOptionalAction, default=None)
    p_exp.add_argument("--export-videos", action=argparse.BooleanOptionalAction, default=None)
    p_exp.add_argument("--image-quality", choices=["best", "original", "thumb"])
    p_exp.add_argument("--image-naming", choices=["datetime", "md5"])
    p_exp.add_argument("--wxgf-convert", choices=["webp", "jpg", "png", "none"])
    p_exp.add_argument("--voice-convert", choices=["mp3", "wav", "none"])
    p_exp.add_argument("--web-optimize", action=argparse.BooleanOptionalAction, default=None)
    p_exp.add_argument("--max-width", type=int)
    p_exp.add_argument("--thumb-width", type=int)
    p_exp.add_argument("--webp-quality", type=int)
    p_exp.add_argument("--xor-key", help="手动指定图片 XOR 密钥")
    p_exp.add_argument("--aes-key", help="手动指定图片 AES 密钥")

    # media
    p_med = sub.add_parser("media", parents=[common], help="Layer 2: 独立导出图片/语音/视频并生成 media_index.json")
    p_med.add_argument("--contact", help="目标联系人")
    p_med.add_argument("--db-dir")
    p_med.add_argument("--account-dir")
    p_med.add_argument("--decrypted-dir")
    p_med.add_argument("--out")
    p_med.add_argument("--since")
    p_med.add_argument("--until")
    p_med.add_argument("--last-days", type=int)
    p_med.add_argument("--dates")
    p_med.add_argument("--export-images", action=argparse.BooleanOptionalAction, default=None)
    p_med.add_argument("--export-voices", action=argparse.BooleanOptionalAction, default=None)
    p_med.add_argument("--export-videos", action=argparse.BooleanOptionalAction, default=None)
    p_med.add_argument("--image-quality", choices=["best", "original", "thumb"])
    p_med.add_argument("--image-naming", choices=["datetime", "md5"])
    p_med.add_argument("--wxgf-convert", choices=["webp", "jpg", "png", "none"])
    p_med.add_argument("--voice-convert", choices=["mp3", "wav", "none"])
    p_med.add_argument("--web-optimize", action=argparse.BooleanOptionalAction, default=None)
    p_med.add_argument("--max-width", type=int)
    p_med.add_argument("--thumb-width", type=int)
    p_med.add_argument("--webp-quality", type=int)
    p_med.add_argument("--xor-key")
    p_med.add_argument("--aes-key")

    # sns
    p_sns = sub.add_parser("sns", parents=[common], help="Layer 2: 导出朋友圈（sns.db）")
    p_sns.add_argument("--user", help="按用户过滤（逗号分隔备注/昵称/wxid）")
    p_sns.add_argument("--since")
    p_sns.add_argument("--until")
    p_sns.add_argument("--last-days", type=int)
    p_sns.add_argument("--day-cutoff", help="日记日切时间 HH:MM")
    p_sns.add_argument("--redact", choices=["none", "basic", "strict"])
    p_sns.add_argument("--include-deleted", action="store_true", help="包含已标记删除的朋友圈")
    p_sns.add_argument("--formats", default="json,md", help="输出格式 db,json,jsonl,md")
    p_sns.add_argument("--split-mode", choices=["all", "daily", "both"], default="all")
    p_sns.add_argument("--decrypted-dir")
    p_sns.add_argument("--out", help="输出目录（默认 exports/sns）")

    # status
    p_status = sub.add_parser("status", parents=[common], help="检查环境依赖、密钥缓存与同步状态")
    p_status.add_argument("--db-dir")
    p_status.add_argument("--decrypted-dir")

    # schema
    sub.add_parser("schema", parents=[common], help="输出所有子命令与参数的 JSON Schema")

    return parser


def main() -> int:
    t0 = time.time()
    parser = build_parser()
    try:
        args = parser.parse_args()
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_ARG_ERROR

    cfg = load_config(args.config)
    handlers = {
        "init": handle_init,
        "sync": handle_sync,
        "contacts": handle_contacts,
        "export": handle_export,
        "media": handle_media,
        "sns": handle_sns,
        "status": handle_status,
        "schema": handle_schema,
    }

    cmd = args.command
    real_stdout = sys.stdout
    try:
        if args.json_output:
            with contextlib.redirect_stdout(sys.stderr):
                data = handlers[cmd](args, cfg)
        else:
            data = handlers[cmd](args, cfg)
        if args.json_output or cmd == "schema":
            envelope = {
                "status": "ok",
                "command": cmd,
                "error_code": None,
                "error": None,
                "data": data,
                "duration_ms": int((time.time() - t0) * 1000),
            }
            print(json.dumps(envelope if args.json_output else data, ensure_ascii=False), file=real_stdout, flush=True)
        return EXIT_OK
    except CliError as exc:
        if args.json_output:
            envelope = {
                "status": "error",
                "command": cmd,
                "error_code": exc.error_code,
                "error": str(exc),
                "data": None,
                "duration_ms": int((time.time() - t0) * 1000),
            }
            print(json.dumps(envelope, ensure_ascii=False), file=real_stdout, flush=True)
        else:
            print(f"[ERROR] ({exc.error_code}) {exc}", file=sys.stderr, flush=True)
        return exc.exit_code
    except Exception as exc:
        if args.json_output:
            envelope = {
                "status": "error",
                "command": cmd,
                "error_code": "UNEXPECTED_ERROR",
                "error": str(exc),
                "data": None,
                "duration_ms": int((time.time() - t0) * 1000),
            }
            print(json.dumps(envelope, ensure_ascii=False), file=real_stdout, flush=True)
        else:
            print(f"[ERROR] {exc}", file=sys.stderr, flush=True)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
