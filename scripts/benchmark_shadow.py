"""Deterministic explanation workloads; process timing includes IO and JSON."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import statistics
import subprocess
import tempfile

from check_package import find_moon

ROOT = Path(__file__).resolve().parent.parent
PROGRAM = ROOT / "_build/native/release/build/cmd/policy"
EXE = PROGRAM / ("policy.exe" if os.name == "nt" else "policy")


def rule(id, src="0.0.0.0/0", dst="0.0.0.0/0", sport=None, dport=None):
    return dict(id=id, src=src, dst=dst, sport=sport or [0,65535], dport=dport or [0,65535], protocol="any", action="deny")


def workload(family, count):
    if family == "source-gaps":
        import ipaddress
        rules = [rule(f"p{i}", src=str(ipaddress.IPv4Address(167772161 + i * 2)), dport=[1883,1883]) for i in range(count)]
        target = rule("target", src="10.0.0.0/16", dport=[1883,1883])
    elif family == "first-covers":
        rules = [rule(f"p{i}") for i in range(count)]
        target = rule("target")
    else:
        assert count % 4 == 0
        import ipaddress
        rules = []
        for axis in range(4):
            for index in range(count // 4):
                value = 1001 + index * 2
                fields = ({"src": str(ipaddress.IPv4Address(167772161 + index * 2))} if axis == 0 else
                          {"dst": str(ipaddress.IPv4Address(3232235777 + index * 2))} if axis == 1 else
                          {"sport" if axis == 2 else "dport": [value,value]})
                rules.append(rule(f"p{len(rules)}", **fields))
        target = rule("target")
    return dict(version=1, default="deny", rules=[*rules,target])


def main():
    if not EXE.is_file():
        raise SystemExit("Build first: moon build --release --target native cmd/policy")
    moon = find_moon()
    cases = [(family,n) for family in ["source-gaps","first-covers"] for n in [16,64,256,1024]]
    cases += [("four-axis",n) for n in [4,8,16,24,32,64]]
    jobs = [(case,rep) for case in cases for rep in range(1,4)]
    random.Random(20261220).shuffle(jobs)
    folder = ROOT / "benchmarks/results" / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-shadow")
    folder.mkdir(parents=True, exist_ok=False)
    env = dict(os.environ, MOON_HOME=str(moon.parent.parent))
    metadata = {"started_at_utc": datetime.now(timezone.utc).isoformat(), "platform": platform.platform(),
                "toolchain": subprocess.check_output([str(moon),"version","--all","--no-path"],env=env,text=True).strip(),
                "executable_sha256": hashlib.sha256(EXE.read_bytes()).hexdigest(),
                "scope": "native release process wall time, includes startup, policy IO, validation, explanation and JSON serialization",
                "repeats": 3, "shuffle_seed": 20261220, "max_operations": 1000000, "max_boxes": 100000,
                "source_sha256": {name: hashlib.sha256((ROOT/name).read_bytes()).hexdigest() for name in
                                  ["shadow.mbt","shadow_report.mbt","sets.mbt","scripts/benchmark_shadow.py"]}}
    samples = []
    with tempfile.TemporaryDirectory(prefix="shadow-scale-") as temp:
        file = Path(temp)/"policy.json"
        from time import perf_counter
        for (family,n),rep in jobs:
            data = workload(family,n)
            file.write_text(json.dumps(data),encoding="utf-8")
            started = perf_counter()
            result = subprocess.run([str(EXE),"shadow",str(file),"target","--json"],capture_output=True,timeout=30)
            wall_ms = (perf_counter()-started)*1000
            assert result.returncode in [0,3] and not result.stderr, result.stderr
            report=json.loads(result.stdout)
            assert report["complete"] == (result.returncode == 0)
            if report["complete"]:
                assert report["status"] == ("full" if family == "first-covers" else "partial")
                assert len(report["blockers"]) == (1 if family == "first-covers" else n)
            else:
                assert report["status"] is None and not report["blockers"] and not report["reachable"]
            samples.append(dict(family=family,predecessors=n,rep=rep,process_wall_ms=wall_ms,complete=report["complete"],
                operations=report["stats"]["operations"],peak_boxes=report["stats"]["peak_collection_boxes"],
                blockers=len(report["blockers"]),reachable_regions=len(report["reachable"])))
            (folder/"raw.json").write_text(json.dumps(dict(metadata=metadata,samples=samples),indent=2),encoding="utf-8")
    lines=["# 规则遮挡解释规模实验", "", "三次独立进程，native release；计时包括启动、输入读取与校验、解释计算和 JSON 输出，不与原先纯 analyze 计时直接比较。",
           "运算预算 1,000,000，单集合盒子预算 100,000。规则数指目标之前的前置规则数量。", "",
           "| 场景 | 前置规则 | 完成 | 进程中位 ms | 运算 | 最大盒子数 |", "| --- | ---: | --- | ---: | ---: | ---: |"]
    for family,n in cases:
        group=[s for s in samples if s["family"]==family and s["predecessors"]==n]
        for key in ["complete","operations","peak_boxes","blockers","reachable_regions"]:
            assert len({r[key] for r in group})==1
        r=group[0]
        lines.append(f"| {family} | {n} | {r['complete']} | {statistics.median(s['process_wall_ms'] for s in group):.3f} | {r['operations']} | {r['peak_boxes']} |")
    lines += ["", "source-gaps：间隔的 /32 来源；first-covers：第一条覆盖全部，后续无法命中；four-axis：四维交叉条带。",
              "它们是合成输入，未测内存峰值，不作为生产性能保证。默认 compare 不调用解释算法，二者预算相互独立。", ""]
    (folder/"report.md").write_text("\n".join(lines),encoding="utf-8")
    print(f"Shadow benchmark: {len(cases)} configurations, {len(samples)} samples; {folder / 'report.md'}")


if __name__ == "__main__":
    main()
