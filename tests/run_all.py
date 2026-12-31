#!/usr/bin/env python3
"""LAN Watch 全面网络探测与系统可靠性测试总入口。

用法：
  python tests/run_all.py                 # 全量（含 400 天历史 + 14 个月滚动、254/510/1022 探测、UI、可靠性）
  python tests/run_all.py --quick         # 快速回归（缩小数据量与浸泡时长）
  python tests/run_all.py --only probe    # 仅运行指定场景（probe/longevity/ui/system）
  python tests/run_all.py --keep-artifacts
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from harness import ARTIFACTS, EXE, remove_dir, save_results
import test_probe
import test_longevity
import test_ui
import test_system
import test_audit
import test_features
import test_certs

SCENARIOS = {
    "probe": ("网络探测可靠性（254 / 510 / 1022，/24 / /23 / /22）", test_probe.run_scenario),
    "longevity": ("1 年以上长期数据健壮性与自清洁", test_longevity.run_scenario),
    "ui": ("真实浏览器 UI 响应速度与适配", test_ui.run_scenario),
    "system": ("系统整体可靠性、安全防黑与浸泡", test_system.run_scenario),
    "audit": ("IP 规划状态、差异审计、MAC 冲突与批量处理", test_audit.run_scenario),
    "features": ("易用性增强：导出 / OUI / ARP 黄态 / Webhook / 引导", test_features.run_scenario),
    "certs": ("证书监测：有效期、信息与分色闪烁告警", test_certs.run_scenario),
}


def render_summary(reports, out_path: Path) -> None:
    lines = ["# LAN Watch 可靠性测试实测报告", "",
             f"- 生成时间：{time.strftime('%Y-%m-%d %H:%M:%S')}",
             f"- 被测二进制：`{EXE}`",
             f"- 总体结论：**{'全部 PASS' if all(r.ok for r in reports) else '存在 FAIL，见明细'}**", "",
             "| 场景 | PASS | FAIL | 耗时(s) |", "| --- | ---: | ---: | ---: |"]
    for r in reports:
        lines.append(f"| {r.suite} | {sum(s.status == 'PASS' for s in r.samples)} | "
                     f"{sum(s.status == 'FAIL' for s in r.samples)} | {round(time.time() - r.started, 1)} |")
    lines.append("")
    for r in reports:
        lines.append(f"## {r.suite}")
        lines.append("")
        lines.append("| 检查项 | 结果 | 预期 | 实测 |")
        lines.append("| --- | --- | --- | --- |")
        for s in r.samples:
            lines.append(f"| {s.name} | {s.status} | {s.expected} | {s.actual} |")
        lines.append("")
    out_path.write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true", help="快速回归模式（缩小数据量与浸泡时长）")
    ap.add_argument("--only", choices=list(SCENARIOS), help="仅运行一个场景")
    ap.add_argument("--keep-artifacts", action="store_true", help="保留隔离数据目录以便排查")
    args = ap.parse_args()

    if not EXE.is_file():
        print(f"缺少发布版二进制 {EXE}，请先 cargo build --release")
        return 2

    keys = [args.only] if args.only else list(SCENARIOS)
    reports = []
    for key in keys:
        title, fn = SCENARIOS[key]
        print(f"\n=== {title} ({key}) ===", flush=True)
        try:
            rep = fn(quick=args.quick)
        except Exception as exc:
            from harness import Report
            rep = Report(key)
            rep.check(f"{key} 场景可执行", False, "无异常", f"{type(exc).__name__}: {exc}")
            import traceback
            traceback.print_exc()
        reports.append(rep)
        if not rep.ok:
            print(f"!!! 场景 {key} 存在失败项")

    result_json = save_results(reports)
    md = Path(__file__).resolve().parent / "RESULTS.md"
    render_summary(reports, md)
    print(f"\n结果 JSON: {result_json}\n结果汇总: {md}")
    if not args.keep_artifacts:
        remove_dir(ARTIFACTS)
    return 0 if all(r.ok for r in reports) else 1


if __name__ == "__main__":
    raise SystemExit(main())
