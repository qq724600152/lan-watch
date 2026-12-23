#!/usr/bin/env python3
"""使用官方 fnpack 构建 LAN Watch 飞牛 NAS FPK 安装包。

程序与数据分离：
  TRIM_APPDEST = lan-watch-x86_64 + config.toml（只读默认模板，升级整体替换）
  TRIM_PKGETC  = config.toml（Web 原地写回，升级保留）
  TRIM_PKGVAR  = data/lan-watch.db + lan-watch.log + lan-watch.pid（升级保留）
"""
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
ROOT_PARENT = os.path.dirname(ROOT)
APP_DIR = os.path.join(ROOT, "fnos-app", "lan-watch")
BIN_SRC = os.path.join(ROOT_PARENT, "target", "x86_64-unknown-linux-gnu", "release", "lan-watch")
BIN_DST = os.path.join(APP_DIR, "app", "lan-watch-x86_64")
TPL_SRC = os.path.join(ROOT_PARENT, "config.toml")
TPL_DST = os.path.join(APP_DIR, "app", "config.toml")
FNPACK = os.environ.get("FNPACK") or os.path.join(ROOT, "fnpack", "fnpack.exe")
GENERATED = os.path.join(ROOT, "lan-watch.fpk")


def version_of(text, label):
    m = re.search(r'^\s*version\s*=\s*"?([0-9][0-9A-Za-z.\-+]*)"?', text, re.M)
    if not m:
        sys.exit(f"无法从 {label} 解析 version")
    return m.group(1)


ver = version_of(open(os.path.join(ROOT_PARENT, "Cargo.toml"), encoding="utf-8").read(), "Cargo.toml")
mver = version_of(open(os.path.join(APP_DIR, "manifest"), encoding="utf-8").read(), "manifest")
if ver != mver:
    sys.exit(f"版本不一致：Cargo.toml={ver}，manifest={mver}（权威源=Cargo.toml）")
print(f"version assert ok: {ver}")

if not os.path.isfile(BIN_SRC):
    sys.exit(f"缺少 Linux 交叉编译产物：{BIN_SRC}\n请先执行：cargo zigbuild --release --target x86_64-unknown-linux-gnu")
if not os.path.isfile(FNPACK):
    sys.exit(f"缺少官方打包工具：{FNPACK}（可用环境变量 FNPACK 指定 fnpack.exe）")

shutil.copyfile(BIN_SRC, BIN_DST)
shutil.copyfile(TPL_SRC, TPL_DST)

OUT_DIR = os.path.join(ROOT, "fpk")
os.makedirs(OUT_DIR, exist_ok=True)
OUT = os.path.join(OUT_DIR, f"lan-watch-{ver}-x86_64.fpk")

r = subprocess.run([FNPACK, "build", "-d", APP_DIR], cwd=ROOT)
if r.returncode != 0:
    sys.exit("fnpack build 失败")
if not os.path.isfile(GENERATED):
    sys.exit("fnpack 未生成 lan-watch.fpk")
shutil.move(GENERATED, OUT)
print("wrote", OUT, os.path.getsize(OUT), "bytes")
