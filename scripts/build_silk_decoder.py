#!/usr/bin/env python3
"""一键编译本地原生 silk_v3_decoder 可执行文件（用于微信 .silk 语音转 .mp3/.wav）。

Requirements:
    - gcc (Windows 推荐通过 `winget install BrechtSanders.WinLibs.POSIX.UCRT` 安装 MinGW64)
    - pip (自动下载开源 pilk 源码包中的 SILK v3 C 源码)

Usage:
    python scripts/build_silk_decoder.py
"""
from __future__ import annotations

import glob
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile

_SILK_CLI_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "SKP_Silk_SDK_API.h"

void SKP_assert(int cond) { (void)cond; }

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <in.silk> <out.pcm> [sample_rate]\n", argv[0]);
        return 2;
    }
    int sample_rate = (argc >= 4) ? atoi(argv[3]) : 24000;
    FILE *fin = fopen(argv[1], "rb");
    if (!fin) { perror("open input"); return 1; }
    FILE *fout = fopen(argv[2], "wb");
    if (!fout) { perror("open output"); fclose(fin); return 1; }

    unsigned char hdr[10];
    if (fread(hdr, 1, 9, fin) < 9) { fclose(fin); fclose(fout); return 1; }
    if (hdr[0] == 0x02 && memcmp(hdr + 1, "#!SILK_V3", 8) == 0) {
        fgetc(fin);
    } else if (memcmp(hdr, "#!SILK_V3", 9) != 0) {
        fprintf(stderr, "Invalid SILK_V3 header\n");
        fclose(fin); fclose(fout); return 1;
    }

    SKP_int32 dec_size = 0;
    if (SKP_Silk_SDK_Get_Decoder_Size(&dec_size) != 0) return 1;
    void *psDec = malloc(dec_size);
    if (!psDec) return 1;
    if (SKP_Silk_SDK_InitDecoder(psDec) != 0) { free(psDec); return 1; }

    SKP_SILK_SDK_DecControlStruct decCtrl;
    memset(&decCtrl, 0, sizeof(decCtrl));
    decCtrl.API_sampleRate = sample_rate;

    unsigned char payload[1024];
    SKP_int16 out_pcm[4800];
    SKP_int16 nBytes = 0;

    while (fread(&nBytes, sizeof(SKP_int16), 1, fin) == 1) {
        if (nBytes <= 0 || nBytes > (SKP_int16)sizeof(payload)) break;
        if (fread(payload, 1, (size_t)nBytes, fin) != (size_t)nBytes) break;
        do {
            SKP_int16 out_len = 0;
            int ret = SKP_Silk_SDK_Decode(psDec, &decCtrl, 0, payload, nBytes, out_pcm, &out_len);
            if (ret != 0) break;
            if (out_len > 0) fwrite(out_pcm, sizeof(SKP_int16), (size_t)out_len, fout);
        } while (decCtrl.moreInternalDecoderFrames);
    }

    free(psDec);
    fclose(fin);
    fclose(fout);
    return 0;
}
"""


def main() -> int:
    gcc = shutil.which("gcc")
    if not gcc:
        print("[ERROR] 未找到 gcc。请先安装 MinGW64 (例如: winget install BrechtSanders.WinLibs.POSIX.UCRT)")
        return 1

    out_dir = os.path.join(os.path.expanduser("~"), ".wcdb-key-tool", "bin")
    os.makedirs(out_dir, exist_ok=True)
    exe_name = "silk_v3_decoder.exe" if sys.platform == "win32" else "silk_v3_decoder"
    out_bin = os.path.join(out_dir, exe_name)

    with tempfile.TemporaryDirectory(prefix="build_silk_") as td:
        print("[*] 正在下载开源 SILK v3 C 源码 (pilk sdist)...")
        subprocess.run(
            [sys.executable, "-m", "pip", "download", "--no-deps", "--no-binary=:all:", "pilk", "-d", td],
            check=True,
        )
        tgz = glob.glob(os.path.join(td, "pilk-*.tar.gz"))[0]
        with tarfile.open(tgz, "r:gz") as tf:
            tf.extractall(td, filter="data")
        src_root = glob.glob(os.path.join(td, "pilk-*"))[0]

        main_c = os.path.join(td, "silk_cli.c")
        with open(main_c, "w", encoding="utf-8") as f:
            f.write(_SILK_CLI_C)

        silk_cs = [
            p for p in glob.glob(os.path.join(src_root, "src", "SKP_SILK_SRC", "*.c"))
            if not os.path.basename(p).endswith("_arm.c")
        ]
        inc1 = os.path.join(src_root, "src", "interface")
        inc2 = os.path.join(src_root, "src", "SKP_SILK_SRC")

        print(f"[*] 正在使用 {gcc} 编译 {len(silk_cs) + 1} 个源文件...")
        cmd = [gcc, "-O2", "-w", f"-I{inc1}", f"-I{inc2}", main_c] + silk_cs + ["-o", out_bin, "-lm"]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            print("[ERROR] 编译失败:\n", res.stderr[:1500])
            return 1

    print(f"[+] 编译成功: {out_bin} ({os.path.getsize(out_bin)} bytes)")
    print("[*] 现在运行 `python wxdata.py status --json-output` 即可看到 silk_decoder 已就绪。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
