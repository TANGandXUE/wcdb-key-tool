# `wxdata.py` — AI Agent 编排与数据清洗使用手册

本文档面向 **AI Agent / 自动化调度脚本** 与开发者，说明如何使用 `wxdata.py` 完成微信 4.x 数据的 **Layer 1（实时采集与 WAL 解密）** 与 **Layer 2（增量清洗、多格式导出、Web 媒体转码、朋友圈提取）**，并对接上游服务器项目（AI 日记生成、情侣网站实时更新等）。

---

## 1. 一键自发现（Schema）

AI Agent 可随时执行以下命令获取本工具完整的子命令、参数、输出包装结构与退出码定义：

```powershell
python wxdata.py schema
```

---

## 2. 标准自动化流水线（推荐编排顺序）

### 首次初始化（只需执行一次）
```powershell
# 1) 查看环境、密钥缓存与依赖状态
python wxdata.py status --json-output

# 2) 解密核心库（包含加密 WAL 实时帧合并）
python wxdata.py sync --scope core --include-wal --check-image-keys --json-output

# 3) 搜索并确认目标联系人
python wxdata.py contacts --query "备注或昵称" --json-output

# 4) 固化默认配置到 config.json（后续调度无需反复传长参数）
python wxdata.py init `
  --contact "目标联系人备注或wxid" `
  --self-name "我" `
  --peer-name "她" `
  --day-cutoff 04:00 `
  --session-gap-minutes 30 `
  --merge-burst-seconds 60 `
  --formats db,json,jsonl,md `
  --split-mode both `
  --redact basic `
  --wxgf-convert webp `
  --voice-convert mp3 `
  --web-optimize `
  --export-voices `
  --export-videos `
  --json-output
```

### 日常实时增量调度（定时或 AI 触发）
```powershell
# Step 1: 实时解密核心库（自动读取 .db + -wal 有效事务帧，未改动库自动跳过）
python wxdata.py sync --scope core --include-wal --json-output

# Step 2: 增量导出聊天记录与新增媒体
python wxdata.py export --incremental --json-output

# Step 3（可选）: 导出朋友圈动态
python wxdata.py sns --user "自己wxid,对方wxid" --formats json,md --split-mode both --json-output
```

> **编排逻辑**：解析 `export --incremental --json-output` 返回的 `data.updated_dates`（例如 `["2026-12-09"]`）与 `data.new_media_count`。若 `updated_dates` 为空，服务器无需调用大模型重新总结；否则仅读取 `daily/<date>.json` 与 `media_index.json` 上传并触发当日日记生成。

---

## 3. `--json-output` 契约与退出码

开启 `--json-output` 后：
- **所有人类可读日志**自动输出到 `stderr`；
- **`stdout` 仅输出一行标准 JSON**：

```json
{
  "status": "ok",
  "command": "export",
  "error_code": null,
  "error": null,
  "data": {
    "contact_username": "wxid_xxx",
    "contact_display_name": "她",
    "total_messages": 12480,
    "new_messages": 18,
    "updated_dates": ["2026-12-09"],
    "total_days": 320,
    "new_media_count": 3,
    "artifacts": [".../chat.db", ".../daily/index.json", ".../media_index.json"],
    "state_file": ".../state.json",
    "out_dir": ".../exports/她"
  },
  "duration_ms": 420
}
```

### 退出码约定
| Exit Code | 含义 | Agent 建议动作 |
|---|---|---|
| `0` | 成功 | 解析 `stdout` JSON |
| `1` | 通用运行时错误 | 查看 `error` 字段并重试或上报 |
| `2` | 参数或配置错误 | 调用 `wxdata.py schema` 校验参数 |
| `3` | 密钥缺失/校验失败或微信未运行 | 提示用户打开/登录微信后运行 `sync --force-rescan-keys` |
| `4` | 依赖或已解密数据库缺失 | 先运行 `wxdata.py sync` |

---

## 4. 全子命令与参数速查

### 全局参数（所有子命令均可使用）
- `--config <path>`：指定配置文件（默认 `config.json`）
- `--json-output`：机器模式（stdout 单行 JSON）
- `--dry-run`：仅预览将处理的数据量与日期范围，不落盘
- `--quiet` / `--verbose`：日志级别控制

### `sync`（Layer 1 采集）
- `--scope core|all`：`core` 仅解核心 6 类库（`contact`、`message_*`、`hardlink`、`media_*`、`general`、`sns`）；`all` 解全部 20 个库
- `--include-wal / --no-wal`：合并解密 SQLCipher4 加密 `-wal`（默认开启，实现秒级实时性）
- `--force-rescan-keys`：强制重新扫描 `Weixin.exe` 内存刷新密钥
- `--force-decrypt`：忽略文件指纹缓存全量重解密
- `--check-image-keys`：同步校验并持久化缓存图片 XOR/AES 密钥至 `~/.wcdb-key-tool/accounts/<wxid>.json`

### `export`（Layer 2 清洗与导出）
- **对象与范围**：`--contact`、`--incremental` / `--full`、`--since YYYY-MM-DD`、`--until YYYY-MM-DD`、`--last-days N`、`--dates d1,d2`、`--state-file`、`--sync`、`--out`
- **格式与拆分**：
  - `--formats db,json,jsonl,md`（支持任选组合）
  - `--split-mode all|daily|both`（全量单文件 / 仅按天文件 / 两者兼输出）
- **清洗与语义增强**：
  - `--day-cutoff HH:MM`（如 `04:00`，凌晨 00:00–04:00 归属前一天日记）
  - `--session-gap-minutes N`（默认 `30`，自动生成 `session_id`）
  - `--merge-burst-seconds N`（如 `60`，在 `daily/*.json` 额外生成合并连发短句的 `llm_blocks`，省 Token 且不破坏原始 `messages`）
  - `--include-types` / `--exclude-types`（如 `--exclude-types system,voip`）
  - `--self-name` / `--peer-name`（自定义双方称呼）
  - `--redact none|basic|strict`（`basic` 打码验证码/手机号/身份证/银行卡；`strict` 额外隐藏转账金额与精确经纬度）
  - `--with-stats / --no-stats`（生成每日互动统计）
  - `--keep-raw-xml`（保留原始 XML 便于深度分析）
- **媒体导出与 Web 兼容**：
  - `--export-images / --no-images`、`--export-voices`、`--export-videos`
  - `--image-quality best|original|thumb`、`--image-naming datetime|md5`
  - `--wxgf-convert webp|jpg|png|none`（调用 `ffmpeg` 将微信 `.wxgf` HEVC 转为浏览器原生格式）
  - `--voice-convert mp3|wav|none`（调用原生 `silk_v3_decoder.exe` + `ffmpeg` 将微信 `.silk` 语音转为浏览器和 Whisper 通用的 `.mp3`/`.wav`，默认 `mp3`）
  - `--web-optimize` + `--max-width 1600` + `--thumb-width 480` + `--webp-quality 82`

### `media`（独立媒体管道）
- 与 `export` 共享所有媒体参数，只重新扫描图像/语音/视频消息并更新 `images/`、`images/thumbs/`、`voices/`、`videos/` 及 `media_index.json`。

### `sns`（朋友圈 `sns.db` 提取）
- `--user`（逗号分隔备注/昵称/wxid）、`--since`、`--until`、`--last-days`、`--day-cutoff`、`--redact`、`--include-deleted`、`--formats db,json,jsonl,md`、`--split-mode all|daily|both`、`--out`

---

## 5. 输出目录结构说明

```text
exports/<联系人名称>/
├── chat.db               # 清洗后标准 SQLite（含 meta / messages / days / media 表）
├── chat.json             # 全量结构化 JSON
├── chat.jsonl            # 全量流式 JSON Lines
├── chat_all.md           # 全量 Markdown
├── media_index.json      # 媒体索引（含 md5/宽高/缩略图/预留 ai_caption 与 ai_tags）
├── state.json            # 增量水位线与每日 source_hash
├── daily/
│   ├── index.json        # 每日索引（date / count / source_hash / stats）
│   ├── 2026-12-09.json   # 单日详情（含 messages / llm_blocks / stats）
│   ├── 2026-12-09.jsonl
│   └── 2026-12-09.md
├── images/
│   ├── *.webp / *.jpg
│   └── thumbs/*.webp     # Web 缩略图
├── voices/*.mp3          # 语音文件（开启 --export-voices，默认自动转 mp3）
└── videos/*.mp4          # 视频与封面（开启 --export-videos）
```
