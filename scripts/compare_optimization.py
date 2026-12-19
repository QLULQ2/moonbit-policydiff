"""Interleave baseline/optimized processes to reduce time-order bias."""
import argparse
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import random
import statistics

import benchmark as harness

ROOT = harness.ROOT
KEYS = ["family", "rules_per_policy", "changed_rules", "max_operations", "max_boxes"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--baseline-run", type=Path, required=True)
    parser.add_argument("--optimized-run", type=Path, required=True)
    parser.add_argument("--repeats", type=int, default=5)
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("positive repeats required")
    prior = {}
    for variant, path in [("baseline", args.baseline_run), ("optimized", args.optimized_run)]:
        data = json.loads((path / "raw.json").read_text(encoding="utf-8"))
        exe = args.baseline if variant == "baseline" else harness.EXE
        assert hashlib.sha256(exe.read_bytes()).hexdigest() == data["metadata"]["executable_sha256"]
        prior[variant] = {tuple(row[k] for k in KEYS): row for row in data["samples"]}
    cases = harness.matrix()
    assert set(prior["baseline"]) == set(prior["optimized"]) == set(cases)
    jobs = [(variant, case, rep) for variant in prior for case in cases for rep in range(1, args.repeats + 1)]
    random.Random(20261220).shuffle(jobs)
    folder = ROOT / "benchmarks/results" / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-paired")
    folder.mkdir(parents=True, exist_ok=False)
    metadata = {"design": "fixed-seed shuffled baseline/optimized fresh processes, no profiling", "repeats": args.repeats,
                "baseline_run": str(args.baseline_run), "optimized_run": str(args.optimized_run),
                "started_at_utc": datetime.now(timezone.utc).isoformat(), "shuffle_seed": 20261220,
                "baseline_executable_sha256": hashlib.sha256(args.baseline.read_bytes()).hexdigest(),
                "optimized_executable_sha256": hashlib.sha256(harness.EXE.read_bytes()).hexdigest()}
    rows = []
    for i, (variant, case, rep) in enumerate(jobs, 1):
        exe = args.baseline if variant == "baseline" else harness.EXE
        row = harness.run_once(case, rep, 20, executable=exe)
        reference = prior[variant][case]
        for key in ["complete", "verdict", "operations", "peak_collection_boxes", "blocked_regions", "opened_regions"]:
            assert row[key] == reference[key], (variant, case, key)
        row["variant"] = variant
        rows.append(row)
        (folder / "raw.json").write_text(json.dumps({"metadata": metadata, "samples": rows}, indent=2), encoding="utf-8")
        if i % 50 == 0 or i == len(jobs):
            print(f"{i}/{len(jobs)} paired samples completed", flush=True)
    summaries = []
    for variant in prior:
        summaries += [dict(row, variant=variant) for row in harness.summarize(cases, [r for r in rows if r["variant"] == variant])]
    with (folder / "summary.csv").open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=list(summaries[0]))
        writer.writeheader()
        writer.writerows(summaries)
    lines = ["# 优化前后交错运行对照", "", f"49 组配置，每版本各重复 {args.repeats} 次，共 {len(rows)} 个独立进程；固定种子打乱版本与案例次序。", "",
             "仅双方都完成时计算耗时比；双方均未知的耗时只代表到预算耗尽的成本。运算计数包含索引构建扫描与节点检查，定义有所扩充，不能单凭减少的计数认定加速。", "",
             "| 场景 | 规则数 | 修改数 | 运算上限 | 盒子上限 | 原结论 | 新结论 | 原中位 ms | 新中位 ms | 原/新耗时比 |",
             "| --- | ---: | ---: | ---: | ---: | --- | --- | ---: | ---: | ---: |"]
    for case in cases:
        pair = {variant: next(r for r in summaries if r["variant"] == variant and tuple(r[k] for k in KEYS) == case) for variant in prior}
        a, b = pair["baseline"], pair["optimized"]
        if a["complete"] and b["complete"]:
            assert a["verdict"] == b["verdict"]
            ratio = f"{a['analysis_ms_median'] / b['analysis_ms_median']:.2f}"
        else:
            ratio = "—"
        lines.append(f"| {case[0]} | {case[1]} | {case[2]} | {case[3]} | {case[4]} | {a['verdict']} | {b['verdict']} | {a['analysis_ms_median']:.3f} | {b['analysis_ms_median']:.3f} | {ratio} |")
    lines += ["", "测量范围、内存采样局限与输入定义沿用 benchmarks/README.md。记录包含所有案例，不剔除退化或预算耗尽情况。", ""]
    (folder / "report.md").write_text("\n".join(lines), encoding="utf-8")
    print(f"Comparison: {folder / 'report.md'}")


if __name__ == "__main__":
    main()
