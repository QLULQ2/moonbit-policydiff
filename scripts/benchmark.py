"""Run deterministic synthetic MoonBit workloads; Python only orchestrates/records."""
import argparse
import csv
import ctypes
from ctypes import wintypes
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import random
import statistics
import shutil
import subprocess
import threading
import time

ROOT = Path(__file__).resolve().parent.parent
EXE = ROOT / "_build/native/release/build/cmd/bench/bench.exe"
DEFAULT_OPS = 1_000_000
DEFAULT_BOXES = 100_000


def matrix():
    cases = []
    for family, counts in [
        ("disjoint", [16, 64, 256, 1024]),
        ("shadowed", [16, 64, 256, 1024]),
        ("stripes", [4, 8, 16, 24, 32, 64]),
    ]:
        for n in counts:
            for edits in sorted({0, 1, n // 4}):
                cases.append((family, n, edits, DEFAULT_OPS, DEFAULT_BOXES))
    # Separate budget sensitivity from the default-budget scaling experiment.
    for family, n in [("disjoint", 256), ("stripes", 16)]:
        for ops, boxes in [(100_000, DEFAULT_BOXES), (5_000_000, DEFAULT_BOXES),
                           (DEFAULT_OPS, 32), (DEFAULT_OPS, 256)]:
            cases.append((family, n, 1, ops, boxes))
    assert len(cases) == len(set(cases))
    return cases


class MemoryCounters(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
        (name, ctypes.c_size_t) for name in [
            "PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage",
            "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage", "QuotaNonPagedPoolUsage",
            "PagefileUsage", "PeakPagefileUsage", "PrivateUsage",
        ]
    ]


def peak_memory(process):
    if os.name != "nt":
        return None
    counters = MemoryCounters()
    counters.cb = ctypes.sizeof(counters)
    read = ctypes.WinDLL("psapi", use_last_error=True).GetProcessMemoryInfo
    read.argtypes = [wintypes.HANDLE, ctypes.POINTER(MemoryCounters), wintypes.DWORD]
    read.restype = wintypes.BOOL
    if read(wintypes.HANDLE(int(process._handle)), ctypes.byref(counters), counters.cb):
        return counters.PeakWorkingSetSize / (1024 * 1024)
    return None


def run_once(case, repetition, timeout, executable=EXE, profile=False):
    started = time.perf_counter()
    process = subprocess.Popen([str(executable), *map(str, case), *(["--profile"] if profile else [])], cwd=ROOT,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    stop = threading.Event()
    samples = []

    def sample():
        while True:
            value = peak_memory(process)
            if value:
                samples.append(value)
            if stop.wait(0.002):
                return

    sampler = threading.Thread(target=sample, daemon=True)
    sampler.start()
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate()
        # A harness timeout is an experiment failure, never an analyzer verdict.
        raise RuntimeError(f"benchmark timed out: {case}")
    finally:
        elapsed = (time.perf_counter() - started) * 1000
        stop.set()
        sampler.join()
    if process.returncode != 0 or stderr:
        raise RuntimeError((case, process.returncode, stderr.decode(errors="replace")))
    row = json.loads(stdout)
    keys = ["family", "rules_per_policy", "changed_rules", "max_operations", "max_boxes"]
    assert tuple(row[k] for k in keys) == case
    assert row["analysis_ms"] >= 0
    assert row["operations"] <= case[3]
    assert row["peak_collection_boxes"] <= case[4]
    if profile:
        assert sum(p["operations"] for p in row["phases"]) == row["operations"]
    expected = "different" if case[2] > 0 and case[0] != "shadowed" else "equivalent"
    if row["complete"]:
        assert row["verdict"] == expected
    else:
        assert row["verdict"] == "unknown"
        assert row["blocked_regions"] == row["opened_regions"] == 0
    row.update(repetition=repetition, process_wall_ms=elapsed,
               sampled_peak_working_set_mib=max(samples) if samples else None)
    return row


def summarize(cases, rows):
    summaries = []
    for family, n, edits, ops, boxes in cases:
        group = [r for r in rows if (r["family"], r["rules_per_policy"], r["changed_rules"],
                                    r["max_operations"], r["max_boxes"]) == (family, n, edits, ops, boxes)]
        for key in ["complete", "verdict", "operations", "peak_collection_boxes", "blocked_regions", "opened_regions"]:
            assert len({r[key] for r in group}) == 1, (key, group)
        row = {k: v for k, v in group[0].items() if k not in ["repetition", "analysis_ms", "process_wall_ms", "sampled_peak_working_set_mib", "phases"]}
        for phase in group[0].get("phases", []):
            name = phase["phase"]
            samples = [next(p for p in r["phases"] if p["phase"] == name) for r in group]
            assert len({p["operations"] for p in samples}) == 1
            row[name + "_operations"] = phase["operations"]
            row[name + "_ms_median"] = statistics.median(p["ms"] for p in samples)
        times = [r["analysis_ms"] for r in group]
        peaks = [r["sampled_peak_working_set_mib"] for r in group if r["sampled_peak_working_set_mib"] is not None]
        row.update(repeats=len(group), analysis_ms_median=statistics.median(times),
                   analysis_ms_min=min(times), analysis_ms_max=max(times),
                   process_wall_ms_median=statistics.median(r["process_wall_ms"] for r in group),
                   sampled_peak_working_set_mib_max=max(peaks) if peaks else None)
        summaries.append(row)
    return summaries


def write_report(path, metadata, summaries):
    names = {"disjoint": "来源互不重叠", "shadowed": "首条规则遮挡后续", "stripes": "四维交叉条带"}
    lines = ["# 合成策略性能实验（自动生成）", "", f"运行时间：{metadata['started_at_utc']}。",
             f"共 {len(summaries)} 组配置，每组 {metadata['repeats']} 个独立进程；native release 构建。", "",
             "分析耗时使用 MoonBit 标准库单调时钟，计入策略校验、编译、差异和反例计算；不含数据生成、报告序列化及额外复核。",
             "内存是 Windows 进程峰值工作集的周期采样，包含运行时、输入生成和额外复核；可能低估非常短的末尾峰值，不是算法独占内存。",
             "每组的完成状态、运算数及碎片数已检查在重复间一致。未完成一律为 unknown，不计为等价或不等价。", "",
             "## 默认预算", "", "运算上限 1,000,000；单集合盒子上限 100,000。规则数为每份策略的数量。", "",
             "| 场景 | 规则数 | 修改数 | 结论 | 分析中位数 ms | 运算数 | 最大单集合盒子数 | 采样峰值 MiB |",
             "| --- | ---: | ---: | --- | ---: | ---: | ---: | ---: |"]
    for r in summaries:
        if r["max_operations"] != DEFAULT_OPS or r["max_boxes"] != DEFAULT_BOXES:
            continue
        peak = r["sampled_peak_working_set_mib_max"]
        memory = f"{peak:.2f}" if peak is not None else "未取得"
        lines.append(f"| {names[r['family']]} | {r['rules_per_policy']} | {r['changed_rules']} | {r['verdict']} | {r['analysis_ms_median']:.3f} | {r['operations']} | {r['peak_collection_boxes']} | {memory} |")
    lines += ["", "## 预算敏感性", "",
              "| 场景 | 规则数 | 修改数 | 运算上限 | 盒子上限 | 结论 | 分析中位数 ms | 实际运算 | 最大盒子数 |",
              "| --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: |"]
    for r in summaries:
        if r["max_operations"] == DEFAULT_OPS and r["max_boxes"] == DEFAULT_BOXES:
            continue
        lines.append(f"| {names[r['family']]} | {r['rules_per_policy']} | {r['changed_rules']} | {r['max_operations']} | {r['max_boxes']} | {r['verdict']} | {r['analysis_ms_median']:.3f} | {r['operations']} | {r['peak_collection_boxes']} |")
    lines += ["", "原始样本和环境信息见同目录 raw.json；全部聚合数据（含极值与进程总耗时）见 summary.csv。",
              "这些是确定性合成输入，不是生产配置或通用性能上限。更新规模实验采用完整重算，未实现增量算法。", ""]
    path.write_text("\n".join(lines), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--timeout", type=float, default=20)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--profile", action="store_true")
    parser.add_argument("--case", nargs=5, action="append", metavar=("FAMILY", "COUNT", "CHANGES", "OPS", "BOXES"))
    parser.add_argument("--label", default="current")
    args = parser.parse_args()
    if args.repeats < 1 or args.timeout <= 0:
        parser.error("positive repeats and timeout required")
    if not EXE.is_file():
        parser.error("build cmd/bench with --release --target native first")
    started = datetime.now(timezone.utc)
    output = args.output or ROOT / "benchmarks/results" / started.strftime("%Y%m%dT%H%M%SZ")
    output.mkdir(parents=True, exist_ok=False)
    toolchain = os.environ.get("MOON_HOME", "")
    cpu = platform.processor()
    if os.name == "nt":
        import winreg
        if not toolchain:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
                try:
                    toolchain = winreg.QueryValueEx(key, "MOON_HOME")[0]
                except FileNotFoundError:
                    pass
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
            cpu = winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
    moon = Path(toolchain) / "bin/moon.exe" if toolchain else Path(shutil.which("moon") or "moon")
    version = subprocess.check_output([str(moon), "version"], text=True).strip()
    core_manifest = Path(toolchain) / "lib/core/moon.mod"
    metadata = {"started_at_utc": started.isoformat(), "platform": platform.platform(),
                "processor": cpu, "python": platform.python_version(),
                "moon_version": version,
                "core_manifest": core_manifest.read_text(encoding="utf-8") if core_manifest.is_file() else None,
                "build": "native release", "repeats": args.repeats,
                "label": args.label, "profile": args.profile,
                "clock": "core/bench monotonic_clock_end (microseconds) / 1000",
                "memory": "sampled Windows PeakWorkingSetSize, 2ms sampling interval",
                "timeout_seconds_per_process": args.timeout, "shuffle_seed": 20261219,
                "toolchain_root": toolchain,
                "executable": str(EXE.relative_to(ROOT))}
    # Hash inputs and the executable so results identify the implementation used.
    import hashlib
    sources = sorted(p for p in ROOT.rglob("*") if p.is_file()
                     and "_build" not in p.parts and "benchmarks" not in p.parts
                     and (p.suffix in {".mbt", ".pkg", ".mod"}
                          or p.name in {"benchmark.py", "benchmark.ps1"}))
    metadata["source_sha256"] = {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sources}
    metadata["executable_sha256"] = hashlib.sha256(EXE.read_bytes()).hexdigest()
    cases = [(case[0], *map(int, case[1:])) for case in args.case] if args.case else matrix()
    if len(cases) != len(set(cases)):
        parser.error("duplicate cases")
    tasks = [(case, rep) for case in cases for rep in range(1, args.repeats + 1)]
    random.Random(metadata["shuffle_seed"]).shuffle(tasks)
    rows = []
    for index, (case, rep) in enumerate(tasks, 1):
        row = run_once(case, rep, args.timeout, profile=args.profile)
        rows.append(row)
        # Persist each finished sample; interrupted experiments remain reviewable.
        (output / "raw.json").write_text(json.dumps({"metadata": metadata, "samples": rows}, indent=2), encoding="utf-8")
        if index % 10 == 0 or index == len(tasks):
            print(f"{index}/{len(tasks)} samples completed", flush=True)
    summaries = summarize(cases, rows)
    with (output / "summary.csv").open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=list(summaries[0]))
        writer.writeheader()
        writer.writerows(summaries)
    write_report(output / "report.md", metadata, summaries)
    print(f"Report: {output / 'report.md'}")


if __name__ == "__main__":
    main()
