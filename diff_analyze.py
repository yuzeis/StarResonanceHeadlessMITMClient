#!/usr/bin/env python3
r"""
差分抓包分析工具 — 一键流程：分析新 pcap → 与 baseline 差分 → 识别新方法

用法:
  1. 打开游戏，执行特定操作（进入副本/打开交易所/访问家园等）
  2. 运行抓包:
     powershell -File runtime_observe\start_packet_capture.ps1 -DurationSeconds 120 -RunId "dungeon_test"
  3. 运行差分分析:
     python runtime_observe\diff_analyze.py --new-pcap logs/login_capture_dungeon_test.pcapng
"""

from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any


RESEARCH_ROOT = Path(r"D:\StarResonanceResearch")
BASELINE_ANALYSIS = (
    RESEARCH_ROOT
    / "runtime_observe"
    / "analysis_starresonanceLogin_reference_20260525"
)
BASELINE_RPC_MAP = (
    RESEARCH_ROOT
    / "runtime_observe"
    / "rpc_method_map_starresonanceLogin_reference_20260525"
)
ANALYZE_SCRIPT = RESEARCH_ROOT / "runtime_observe" / "analyze_login_capture.py"
BUILD_RPC_SCRIPT = RESEARCH_ROOT / "runtime_observe" / "build_rpc_method_map.py"


def parse_int(value: str, default: int = 0) -> int:
    value = (value or "").strip()
    if not value:
        return default
    try:
        return int(value, 16 if value.lower().startswith("0x") else 10)
    except ValueError:
        return default


def load_observations(path: Path) -> dict[tuple[str, str], dict[str, Any]]:
    """Load service_id_observations.csv → {(service_id, method_id): row}"""
    result: dict[tuple[str, str], dict[str, Any]] = {}
    if not path.exists():
        return result
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            sid = (row.get("service_id") or "").lower()
            u32_3 = (row.get("service_body_u32_3_be") or "").lower()
            u32_4 = (row.get("service_body_u32_4_be") or "").lower()
            if not sid:
                continue
            # For proxy services, use u32_4 as the method key
            if sid in ("0x4979f6d5", "0x4ebfdf38"):
                if u32_4:
                    key = (sid, u32_4)
                else:
                    continue
            else:
                key = (sid, u32_3)
            if key not in result:
                result[key] = dict(row)
    return result


def load_method_map(path: Path) -> dict[tuple[str, str], str]:
    """Load observed_u32_3_candidates.csv → {(service_id, method_id): method_name}"""
    result: dict[tuple[str, str], str] = {}
    candidates = path / "observed_u32_3_candidates.csv"
    if not candidates.exists():
        return result
    with candidates.open("r", encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            sid = (row.get("service_id") or "").lower()
            u32_3 = (row.get("u32_3_hex") or "").lower()
            method_field = (row.get("method_field") or "").lower()
            method_field_value = (row.get("method_field_value") or "").lower()

            if method_field == "service_body_u32_4_be" and method_field_value:
                key = (sid, method_field_value)
            else:
                key = (sid, u32_3)

            lua = row.get("lua_candidates") or ""
            csharp = row.get("csharp_candidates") or ""
            ida_m = row.get("ida_method_candidate") or ""
            name = lua or csharp or ida_m or ""
            if "@" in name:
                name = name.split("@", 1)[0]
            if name:
                result[key] = name
    return result


def run_analysis(pcap_path: Path, out_dir: Path) -> bool:
    """Run analyze_login_capture.py on a new pcap."""
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        sys.executable, str(ANALYZE_SCRIPT),
        "--pcap", str(pcap_path),
        "--out", str(out_dir),
    ]
    print(f"[run] {' '.join(cmd)}")
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    print(result.stdout)
    if result.returncode != 0:
        print(f"[ERROR] {result.stderr}")
        return False
    return True


def run_build_rpc_map(analysis_dir: Path, out_dir: Path) -> bool:
    """Run build_rpc_method_map.py."""
    svc_rows = analysis_dir / "service_id_observations.csv"
    if not svc_rows.exists():
        print(f"[ERROR] {svc_rows} not found")
        return False
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        sys.executable, str(BUILD_RPC_SCRIPT),
        "--service-rows", str(svc_rows),
        "--out", str(out_dir),
    ]
    print(f"[run] {' '.join(cmd)}")
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    print(result.stdout)
    if result.returncode != 0:
        print(f"[WARN] {result.stderr[:500]}")
    return True


def diff_and_report(
    new_obs: dict[tuple[str, str], dict[str, Any]],
    baseline_obs: dict[tuple[str, str], dict[str, Any]],
    new_map: dict[tuple[str, str], str],
    baseline_map: dict[tuple[str, str], str],
    output_path: Path,
) -> list[dict[str, Any]]:
    """Compare new observations against baseline; produce diff report."""
    new_keys = set(new_obs)
    baseline_keys = set(baseline_obs)

    only_new = new_keys - baseline_keys
    only_baseline = baseline_keys - new_keys
    common = new_keys & baseline_keys

    print(f"\n差分统计:")
    print(f"  baseline 事件数: {len(baseline_obs)}")
    print(f"  新捕获 事件数:  {len(new_obs)}")
    print(f"  共有:          {len(common)}")
    print(f"  仅 baseline:   {len(only_baseline)}")
    print(f"  ★ 新增:        {len(only_new)}")

    new_methods: list[dict[str, Any]] = []
    for key in sorted(only_new):
        sid, mid = key
        row = new_obs[key]
        method_name = new_map.get(key) or baseline_map.get(key) or "unresolved"
        body_len = row.get("service_body_len", "?")
        new_methods.append({
            "service_id": sid,
            "method_id": mid,
            "method_name": method_name,
            "body_len": body_len,
            "direction": row.get("direction", ""),
            "known": row.get("known", ""),
        })

    # Generate report
    lines = [
        "# 差分抓包分析报告",
        "",
        f"- Baseline 事件数: {len(baseline_obs)}",
        f"- 新捕获 事件数: {len(new_obs)}",
        f"- 新增方法: {len(only_new)}",
        "",
        "## 新增方法",
        "",
    ]
    if new_methods:
        lines.append("| service_id | method_id | method_name | body_len | direction |")
        lines.append("|---|---|---|---|---|")
        for m in new_methods:
            lines.append(
                f"| `{m['service_id']}` | `{m['method_id']}` | {m['method_name']} | {m['body_len']} | {m['direction']} |"
            )
    else:
        lines.append("无新增方法。")

    if only_baseline:
        lines.extend(["", "## 仅在 baseline 中出现的方法（本次未捕获）", ""])
        for key in sorted(only_baseline)[:20]:
            name = baseline_map.get(key, "?")
            lines.append(f"- `{key[0]}` `{key[1]}` → {name}")

    lines.extend([
        "",
        "## 提示",
        "",
        "- 如果新增方法中 `method_name` 显示为 `unresolved`，运行以下命令更新映射:",
        "  ```powershell",
        f"  python {BUILD_RPC_SCRIPT} --service-rows <新分析目录>\\service_id_observations.csv --out <输出目录>",
        "  ```",
        "- 然后重新运行本脚本的 `--rebuild-map` 选项。",
    ])

    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\n[OK] 报告已写入: {output_path}")
    return new_methods


def main() -> int:
    parser = argparse.ArgumentParser(description="差分抓包分析")
    parser.add_argument(
        "--new-pcap", type=Path, required=True,
        help="新抓包 pcap/pcapng 文件路径",
    )
    parser.add_argument(
        "--baseline-analysis", type=Path, default=BASELINE_ANALYSIS,
        help="Baseline 分析目录",
    )
    parser.add_argument(
        "--baseline-rpc-map", type=Path, default=BASELINE_RPC_MAP,
        help="Baseline RPC 映射目录",
    )
    parser.add_argument(
        "--out", type=Path,
        default=RESEARCH_ROOT / "runtime_observe" / "diff_analysis_output",
        help="差分分析输出目录",
    )
    parser.add_argument(
        "--skip-analysis", action="store_true",
        help="跳过 pcap 分析步骤（假设分析已存在）",
    )
    parser.add_argument(
        "--new-analysis-dir", type=Path, default=None,
        help="已有分析目录（与 --skip-analysis 一起使用）",
    )
    args = parser.parse_args()

    out = args.out
    out.mkdir(parents=True, exist_ok=True)

    # Step 1: Analyze new pcap
    new_analysis_dir = args.new_analysis_dir or (out / "analysis")
    if not args.skip_analysis:
        print("=== Step 1: 分析新 pcap ===")
        if not run_analysis(args.new_pcap, new_analysis_dir):
            return 1

    # Step 2: Build RPC map for new data
    new_rpc_map_dir = out / "rpc_map"
    if not args.skip_analysis:
        print("\n=== Step 2: 构建 RPC 方法映射 ===")
        run_build_rpc_map(new_analysis_dir, new_rpc_map_dir)

    # Step 3: Load and diff
    print("\n=== Step 3: 加载数据并差分 ===")
    new_obs = load_observations(new_analysis_dir / "service_id_observations.csv")
    baseline_obs = load_observations(args.baseline_analysis / "service_id_observations.csv")
    new_map = load_method_map(new_rpc_map_dir) if new_rpc_map_dir.exists() else {}
    baseline_map = load_method_map(args.baseline_rpc_map)

    print(f"  Loaded {len(new_obs)} new observations, {len(baseline_obs)} baseline observations")
    print(f"  Loaded {len(new_map)} new method names, {len(baseline_map)} baseline method names")

    # Step 4: Diff and report
    print("\n=== Step 4: 生成差分报告 ===")
    new_methods = diff_and_report(
        new_obs, baseline_obs, new_map, baseline_map,
        out / "diff_report.md",
    )

    # Also write JSON for programmatic use
    (out / "diff_new_methods.json").write_text(
        json.dumps(new_methods, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(f"[OK] JSON 数据写入: {out / 'diff_new_methods.json'}")

    # Print summary
    unresolved = [m for m in new_methods if m["method_name"] == "unresolved"]
    if unresolved:
        print(f"\n⚠ 有 {len(unresolved)} 个新增方法无法识别:")
        for m in unresolved:
            print(f"  {m['service_id']} {m['method_id']} (body_len={m['body_len']})")
        print("\n建议：运行 build_rpc_method_map.py 重建映射，或手动分析 protobuf payload。")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
