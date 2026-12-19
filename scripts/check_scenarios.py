"""Reviewable scenario expectations and independent packet trace checks."""
import ipaddress
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent.parent
PROGRAM_DIR = ROOT / "_build/native/debug/build/cmd/policy"
EXE = next((p for p in [PROGRAM_DIR / "policy.exe", PROGRAM_DIR / "policy"] if p.is_file()), PROGRAM_DIR / "policy.exe")


def trace(policy, packet):
    for index, rule in enumerate(policy["rules"], 1):
        if (ipaddress.IPv4Address(packet["src"]) in ipaddress.IPv4Network(rule["src"])
                and ipaddress.IPv4Address(packet["dst"]) in ipaddress.IPv4Network(rule["dst"])
                and rule["protocol"] in ["any", packet["protocol"]]
                and rule["sport"][0] <= packet["sport"] <= rule["sport"][1]
                and rule["dport"][0] <= packet["dport"] <= rule["dport"][1]):
            return {"action": rule["action"], "rule_id": rule["id"], "position": index}
    return {"action": policy["default"], "rule_id": None, "position": None}


def execute(case):
    old = json.loads((ROOT / case["before"]).read_text(encoding="utf-8"))
    new = json.loads((ROOT / case["after"]).read_text(encoding="utf-8"))
    completed = subprocess.run([str(EXE), "compare", case["before"], case["after"], "--json"],
                               cwd=ROOT, capture_output=True, timeout=30)
    expected = case["expected"]
    assert completed.returncode == (0 if expected["verdict"] == "equivalent" else 1), completed.stderr
    assert not completed.stderr, completed.stderr
    report = json.loads(completed.stdout)
    for key, value in expected.items():
        assert report[key] == value, (case["name"], key, report[key], value)
    sample_baseline = None
    if "sample_baseline" in case:
        samples = json.loads((ROOT / case["sample_baseline"]).read_text(encoding="utf-8"))
        assert samples, "The limited-sample demonstration must contain requests"
        decisions = [{"packet": p, "before": trace(old, p), "after": trace(new, p)} for p in samples]
        changed = [d for d in decisions if d["before"]["action"] != d["after"]["action"]]
        assert not changed, "This scenario must show samples that miss the change"
        assert report["complete"] and report["verdict"] == "different"
        assert any(report[key] for key in ["blocked", "opened"])
        sample_baseline = {"file": case["sample_baseline"], "samples_checked": len(samples),
                           "changed_samples": len(changed), "decisions": decisions,
                           "scope": "listed_packets_only", "global_equivalence_claimed": False}
    for direction, actions in [("blocked", ("allow", "deny")), ("opened", ("deny", "allow"))]:
        witness = report[direction + "_witness"]
        assert (witness is not None) == bool(report[direction])
        if witness:
            if sample_baseline is not None:
                assert witness["packet"] not in samples, "Expected a witness outside the supplied samples"
            before = trace(old, witness["packet"])
            after = trace(new, witness["packet"])
            assert (before["action"], after["action"]) == actions
            assert before == witness["before"] and after == witness["after"]
    checked = []
    for item in case["packets"]:
        before = trace(old, item["packet"])
        after = trace(new, item["packet"])
        assert [before["action"], after["action"]] == item["actions"], (case["name"], item)
        # These selected packets check the exact reported region membership too.
        for key, actions in [("blocked", ["allow", "deny"]), ("opened", ["deny", "allow"])]:
            p = item["packet"]
            hits = 0
            for region in report[key]:
                b = region["bounds"]
                if (region["protocol"] == p["protocol"]
                    and int(ipaddress.IPv4Address(b["src"][0])) <= int(ipaddress.IPv4Address(p["src"])) <= int(ipaddress.IPv4Address(b["src"][1]))
                    and int(ipaddress.IPv4Address(b["dst"][0])) <= int(ipaddress.IPv4Address(p["dst"])) <= int(ipaddress.IPv4Address(b["dst"][1]))
                    and b["sport"][0] <= p["sport"] <= b["sport"][1]
                    and b["dport"][0] <= p["dport"] <= b["dport"][1]):
                    hits += 1
            assert hits == (1 if item["actions"] == actions else 0), (case["name"], key, p)
        checked.append({"packet": item["packet"], "before": before, "after": after})
    evidence = {"name": case["name"], "report": report, "checked_packets": checked}
    if sample_baseline is not None:
        evidence["sample_baseline"] = sample_baseline
    return evidence


def main():
    target = ROOT / "_build/scenario-evidence.json"
    target.unlink(missing_ok=True)
    if not EXE.is_file():
        raise SystemExit("Build the native CLI first: moon build --target native cmd/policy")
    cases = json.loads((ROOT / "examples/scenarios.json").read_text(encoding="utf-8"))
    results = [execute(case) for case in cases]
    target.write_text(json.dumps({"scenarios": results}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Scenario acceptance: {len(results)} cases, {sum(len(r['checked_packets']) for r in results)} selected packets passed.")
    print(f"Evidence: {target.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
