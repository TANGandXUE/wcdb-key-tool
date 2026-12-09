<h1 align="center">wcdb-key-tool / wxdata</h1>

<p align="center">
  <strong>微信 4.x（WCDB / SQLCipher4）跨平台密钥提取、实时 WAL 解密与 AI 友好数据清洗引擎</strong><br/>
  Cross-platform WeChat 4.x (WCDB/SQLCipher4) key extraction, real-time encrypted WAL decryption, and AI-orchestrable chat & media pipeline.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B%20(3.14%2B%20for%20zstd)-3776AB?logo=python&logoColor=white" alt="Python" />
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey" alt="Platform" />
  <img src="https://img.shields.io/badge/WeChat-4.0%20%7C%204.1%20%7C%204.2%2B-07C160?logo=wechat&logoColor=white" alt="WeChat" />
  <img src="https://img.shields.io/badge/License-MIT-blue" alt="License" />
</p>

---

## ✨ 项目简介

本仓库基于 [TANGandXUE/wcdb-key-tool](https://github.com/TANGandXUE/wcdb-key-tool) 深度扩展，包含两层能力：

1. **底层密钥提取与解密工具**（Linux / macOS / Windows 跨平台单文件脚本，零第三方加密依赖，直接调用系统原生加密库 OpenSSL / CommonCrypto / Windows CNG）。
2. **`wxdata.py` 实时采集与结构化清洗引擎**（Windows 4.1+/4.2+）：专为 **个人数据备份、AI Agent 自动编排、大模型日记总结与个人网站实时同步** 打造的模块化 CLI 工具。

### 核心特性

- 🔐 **只读运行时密钥提取**：Windows 微信 4.1+ / 4.2+ 无需退出重登、无需调试器注入，通过只读扫描 `Config.Cipher` + HMAC-SHA512 校验秒级获取全部数据库密钥，并自动修复多账号 / `MyDocument:` 目录检测问题。
- ⚡ **SQLCipher4 加密 WAL 实时合并**：原生解析并校验微信运行时的加密 `.db-wal` 提交事务帧，只读快照合并，不锁死微信、不遗漏刚刚发出的最新消息。
- ♻️ **水位线增量与严格幂等**：基于 `state.json` 每日 `source_hash` 与文件指纹跳过未变更数据库及媒体文件，二次增量同步耗时 **< 1 秒**。
- 🤖 **原生 AI Agent 编排支持**：全命令支持 `--json-output`（`stdout` 严格单行 JSON、日志走 `stderr`）、`--dry-run`、规范退出码（`0..4`）及 `wxdata.py schema` 自发现。
- 🧹 **深度数据清洗与语义增强**：
  - 自定义凌晨日切时间（如 `--day-cutoff 04:00`），避免深夜聊天被劈成两天；
  - 自动对话分段（`session_id`）、同人连发合并视图（`llm_blocks`）、每日互动统计（`stats`）；
  - 全消息类型结构化 `extra`（文本、引用回复、图片、语音、视频、小程序、链接/音乐、位置经纬度、转账/红包、视频号、通话时长、撤回标注）；
  - 可选隐私脱敏（`--redact basic|strict`），自动打码验证码、手机号、身份证号、银行卡号及转账金额。
- 🖼️ **全媒体解密与 Web 原生兼容**：
  - 自动提取并按账号持久化缓存图片 XOR + AES 密钥（无惧微信空闲释放内存）；
  - `.dat`（V2/V1/XOR）图片解密 + **`.wxgf`（HEVC）自动转码为 `.webp`/`.jpg`** + Web 尺寸优化与缩略图 + `media_index.json`（预留 `ai_caption` / `ai_tags` 槽位）；
  - 语音（`VoiceInfo`）自动 **`.silk -> .mp3`/`.wav`** 转码，浏览器 `<audio>` 与 Whisper 原生直读；
  - 视频 `.mp4` + 封面图导出，以及 **朋友圈（`sns.db`）** 独立清洗导出。
- 📦 **正交多格式输出**：支持 `db`（SQLite）、`json`、`jsonl`、`md` 四种格式 × `all` / `daily` / `both` 三种拆分模式任意组合，全部采用原子写入防撕裂。

---

## 🏗️ 架构概览

```mermaid
flowchart LR
    subgraph L1["Layer 1: 实时采集 (wxdata sync)"]
        A["Weixin.exe 运行时"] --> B["多账号隔离密钥库\n(DB + Image XOR/AES)"]
        C["db_storage/*.db + -wal"] --> D["只读快照 + SQLCipher4\n主库与WAL有效帧合并解密"]
        B --> D
        D --> E["decrypted/ 明文 SQLite"]
    end

    subgraph L2["Layer 2: 清洗与媒体 (wxdata export / media / sns)"]
        E --> F["增量水位线\n(state.json)"]
        F --> G["语义清洗\n日切 / 分段 / 脱敏 / extra"]
        G --> H["原子多格式输出\nchat.db | json | jsonl | md\n(all / daily / both)"]
        F --> I["媒体管道\n.dat/.wxgf -> WebP+缩略图\n.silk -> MP3 | 视频 | 朋友圈"]
        I --> J["media_index.json"]
    end

    H --> K["AI Agent / 上游应用\n(--json-output 编排)"]
    J --> K
```

---

## 💻 兼容性矩阵

| 平台 | 微信 4.0.x | 微信 4.1+ / 4.2+ | 对应工具 |
|---|---|---|---|
| **Windows** | ✅ 内存扫描 | ✅ 运行时 `Config.Cipher` 扫描 + WAL 合并 + 媒体/清洗引擎 | [wxdata.py](wxdata.py) / [wcdb_key_tool_windows.py](wcdb_key_tool_windows.py) |
| **Linux** | ✅ 内存扫描 | ✅ ELF 静态分析 + GDB 断点 + PBKDF2 派生 | [wcdb_key_tool.py](wcdb_key_tool.py) |
| **macOS** | ✅ 内存扫描 | ✅ LLDB 断点 `CCKeyDerivationPBKDF` + PBKDF2 派生 | [wcdb_key_tool_macos.py](wcdb_key_tool_macos.py) |

---

## 📦 环境要求与安装

### 1. 基础环境（必选）
- **Python 3.14+**（推荐，内置 `compression.zstd` 可直接解压微信 4.2 消息，**零第三方依赖**；若仅提取密钥和解密数据库，Python 3.10+ 即可）
- **Windows**：以**管理员身份**运行终端，且电脑版微信处于登录状态（首次获取密钥时需要，缓存后支持离线处理）

### 2. 可选增强依赖（用于 Web 媒体转码与缩略图）
若不安装，工具会自动优雅降级保留原始媒体文件，不会报错崩溃：

```powershell
# 1. 克隆仓库
git clone https://github.com/ankunding2006/wcdb-key-tool.git
cd wcdb-key-tool

# 2. 安装 Pillow（用于图片尺寸读取、EXIF 矫正与 Web 缩略图）
pip install -r requirements.txt

# 3. 安装 FFmpeg（用于将微信 .wxgf 转码为 .webp/.jpg，以及语音转 .mp3）
winget install --id Gyan.FFmpeg.Essentials --exact

# 4. [可选] 编译原生 SILK v3 解码器（用于将微信 .silk 语音转为 .mp3/.wav，需要 gcc）
# 若本机没有 gcc，可先安装：winget install BrechtSanders.WinLibs.POSIX.UCRT
python scripts/build_silk_decoder.py
```

安装完成后检查环境就绪状态：
```powershell
python wxdata.py status --json-output
```

---

## 🚀 快速开始（Windows 推荐流程）

### 方式 A：使用 `wxdata.py` 一站式实时同步与清洗导出

```powershell
# 1. 同步并实时解密核心数据库（含加密 WAL 帧合并 + 缓存图片密钥）
python wxdata.py sync --scope core --include-wal --check-image-keys

# 2. 查看有聊天记录的联系人列表
python wxdata.py contacts --limit 20

# 3. 初始化配置（将目标联系人与清洗参数固化到 config.json，也可参考 config.example.json）
python wxdata.py init `
  --contact "联系人备注或昵称" `
  --day-cutoff 04:00 `
  --merge-burst-seconds 60 `
  --formats db,json,jsonl,md `
  --split-mode both `
  --redact basic `
  --wxgf-convert webp `
  --voice-convert mp3 `
  --web-optimize `
  --export-voices `
  --export-videos

# 4. 执行导出（首次全量，后续自动增量）
python wxdata.py export --incremental

# 5. [可选] 导出朋友圈（sns.db）
python wxdata.py sns --formats json,md --split-mode both
```

日常定时更新或由 AI Agent 编排调用时，只需执行：
```powershell
python wxdata.py sync --scope core --include-wal --json-output
python wxdata.py export --incremental --json-output
```

> 🤖 完整的 AI Agent 编排规范、`--json-output` 响应契约、退出码与全量参数速查表请参阅 **[AGENT_USAGE.md](AGENT_USAGE.md)**。

### 方式 B：仅提取密钥与解密原始 SQLite（跨平台单文件）

```bash
# Windows
python wcdb_key_tool_windows.py extract --decrypt

# Linux（需安装 gdb）
sudo python3 wcdb_key_tool.py extract --decrypt

# macOS（首次需去 Hardened Runtime 重签名）
sudo codesign --force --deep --sign - /Applications/WeChat.app
sudo python3 wcdb_key_tool_macos.py extract --decrypt
```

---

## 📁 项目目录结构

```text
wcdb-key-tool/
├── wxdata.py                     # 统一 CLI 入口（init/sync/contacts/export/media/sns/status/schema）
├── wxdata/                       # 模块化核心引擎（Layer 1 & Layer 2）
│   ├── __init__.py               # 退出码、原子写入、非法字符清洗
│   ├── config.py                 # config.json 配置管理
│   ├── keystore.py               # 多账号隔离密钥持久化（DB + 图片 XOR/AES）
│   ├── sync.py                   # 按需同步 + 只读快照 + SQLCipher4 WAL 加密帧合并
│   ├── cleaner.py                # 聊天清洗、日切、对话分段、脱敏、结构化 extra 与统计
│   ├── media.py                  # .dat 解密、.wxgf->WebP、.silk->MP3、缩略图、视频与媒体索引
│   ├── exporters.py              # SQLite / JSON / JSONL / Markdown 原子导出器
│   ├── sns.py                    # 朋友圈 sns.db XML 解析与导出
│   └── state.py                  # 增量水位线与每日 source_hash 状态机
├── scripts/
│   └── build_silk_decoder.py     # 一键编译本地原生 silk_v3_decoder.exe
├── tests/
│   └── test_wxdata.py            # 单元测试（WAL 合并、清洗、脱敏、增量幂等、SNS、CLI 契约）
├── wcdb_key_tool_windows.py      # Windows 独立单文件密钥提取与解密器
├── wcdb_key_tool.py              # Linux 独立单文件密钥提取与解密器
├── wcdb_key_tool_macos.py        # macOS 独立单文件密钥提取与解密器
├── config.example.json           # 配置文件模板
├── requirements.txt              # 可选增强依赖（Pillow）
├── AGENT_USAGE.md                # AI Agent 编排与全参数速查手册
└── LICENSE                       # MIT License
```

### 导出产物结构（`exports/<联系人>/`）

```text
exports/<联系人>/
├── chat.db                       # 清洗后标准 SQLite（meta / messages / days / media）
├── chat.json / chat.jsonl        # 全量结构化 JSON / 流式 JSONL
├── chat_all.md                   # 全量 Markdown
├── media_index.json              # 全量媒体索引（含宽高/md5/缩略图/预留 AI 字段）
├── state.json                    # 增量水位线与每日 source_hash
├── daily/
│   ├── index.json                # 每日索引与统计
│   └── YYYY-MM-DD.{json,jsonl,md}# 按天拆分文件（含 messages / llm_blocks / stats）
├── images/ (+ thumbs/*.webp)     # 解密并 Web 化的图片与缩略图
├── voices/*.mp3                  # 转码后的语音文件
└── videos/*.mp4 (+ *_thumb.jpg)  # 视频与封面图
```

---

## 🧪 运行测试

```powershell
python -m unittest discover -s tests -v
```

---

## ❓ FAQ

**Q: 会不会触发微信封号？**
A: Windows 端 `wxdata.py` 与 `wcdb_key_tool_windows.py` 均为**纯只读**扫描本地进程内存并拷贝本地文件，不注入 DLL、不修改微信程序行为、不接触任何网络协议。

**Q: 密钥缓存在哪里？安全吗？**
A: 账号隔离密钥库存放在 `~/.wcdb-key-tool/accounts/<wxid>.json`（权限 `0600`），仅当前操作系统用户可读。`.gitignore` 已默认排除 `all_keys.json`、`config.json`、`decrypted/`、`exports/`、`state.json` 等全部敏感目录。

**Q: 为什么有时扫描不到图片 AES 密钥？**
A: 微信在空闲一段时间后会从内存中释放图片 AES 密钥。如果在微信里随便点开查看一张聊天图片后再运行 `python wxdata.py sync --check-image-keys`，密钥会被重新加载并永久缓存到本机密钥库，之后无需再次扫描。

---

## ⚠️ 安全与免责声明

- 本工具仅限用于**合法备份、整理个人自己设备与自己账号的本地聊天记录**，以及技术研究与学习。
- 请勿将提取的密钥、明文数据库或未脱敏的私人聊天记录上传至公开代码仓库或公网环境。
- 严禁用于任何未经授权的数据获取或违法违规用途，使用者需自行承担相应法律责任。

---

## 🙏 致谢 / Credits

- [TANGandXUE/wcdb-key-tool](https://github.com/TANGandXUE/wcdb-key-tool) — 跨平台 WCDB/SQLCipher4 密钥提取核心实现与原始仓库
- [kkocdko](https://kkocdko.site/post/202510212134) — Linux GDB 断点法原始思路
- [wxchat-export](https://github.com/lopleec/wxchat-export) — Linux ELF 静态分析方法
- [ylytdeng/wechat-decrypt](https://github.com/ylytdeng/wechat-decrypt) — 内存扫描基础代码
- [pilk](https://github.com/foyoux/pilk) — 开源 SILK v3 C 源码封装

## License

MIT — see [LICENSE](LICENSE)
