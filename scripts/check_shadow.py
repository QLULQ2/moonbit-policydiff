"""File-level shadow explanation checks using independent packet evaluation."""
import json
from pathlib import Path
import subprocess
import tempfile

from check_scenarios import trace
from verify_witness import contains, network, ip

ROOT = Path(__file__).resolve().parent.parent
PROGRAM = ROOT / "_build/native/debug/build/cmd/policy"
EXE = next((p for p in [PROGRAM / "policy.exe", PROGRAM / "policy"] if p.is_file()), PROGRAM / "policy.exe")


def run(args, expected=0):
    result = subprocess.run([str(EXE), "shadow", *args], cwd=ROOT, capture_output=True, timeout=30)
    assert result.returncode == expected, (args, result.returncode, result.stderr)
    if expected == 2:
        assert result.stderr and not result.stdout
        return None
    assert not result.stderr, result.stderr
    return json.loads(result.stdout)


def matches(rule, p):
    return (int(network(rule["src"]).network_address) <= ip(p["src"]) <= int(network(rule["src"]).broadcast_address)
            and int(network(rule["dst"]).network_address) <= ip(p["dst"]) <= int(network(rule["dst"]).broadcast_address)
            and rule["protocol"] in ["any", p["protocol"]]
            and rule["sport"][0] <= p["sport"] <= rule["sport"][1]
            and rule["dport"][0] <= p["dport"] <= rule["dport"][1])


def verify(policy, report):
    assert report["shadow_report_version"] == 1
    target = policy["rules"][report["position"] - 1]
    assert target["id"] == report["rule_id"]
    if not report["complete"]:
        assert report["status"] is None and not report["blockers"] and not report["reachable"]
        assert report["reachable_witness"] is None and report["reason"] == "analysis_budget_exhausted"
        return
    seen = []
    for blocker in report["blockers"]:
        assert blocker["position"] < report["position"] and blocker["position"] not in seen
        seen.append(blocker["position"])
        p = blocker["witness"]
        decision = trace(policy, p)
        assert matches(target, p)
        assert decision == {k: blocker[k] for k in ["rule_id", "position", "action"]}
        assert contains(report["domain"]["bounds"], p)
        assert any(r["protocol"] == p["protocol"] and contains(r["bounds"], p) for r in blocker["regions"])
    if report["reachable_witness"]:
        p = report["reachable_witness"]
        assert matches(target, p) and trace(policy, p)["position"] == report["position"]
        assert contains(report["domain"]["bounds"], p)
    # Enumerate a deliberately selected 256-host slice, checking membership
    # of all emitted regions rather than relying on their representative packet.
    for host in range(256):
        for protocol in ["tcp", "udp"]:
            p = dict(src=f"192.168.1.{host}", dst="192.168.1.20", sport=50000, dport=1883, protocol=protocol)
            expected = matches(target, p) and contains(report["domain"]["bounds"], p)
            decision = trace(policy, p)
            hits = 0
            for blocker in report["blockers"]:
                count = sum(r["protocol"] == protocol and contains(r["bounds"], p) for r in blocker["regions"])
                assert count == int(expected and decision["position"] == blocker["position"])
                hits += count
            count = sum(r["protocol"] == protocol and contains(r["bounds"], p) for r in report["reachable"])
            assert count == int(expected and decision["position"] == report["position"])
            assert hits + count == int(expected)


def main():
    evidence = ROOT / "_build/shadow-evidence.json"
    evidence.unlink(missing_ok=True)
    policy = json.loads((ROOT / "examples/after.json").read_text(encoding="utf-8"))
    results = []
    for id, options, expected, status in [
        ("new-allow", [], 0, "partial"), ("new-deny", [], 0, "unshadowed"),
        ("new-allow", ["--domain", "examples/domain.json"], 0, "unshadowed"),
        ("new-deny", ["--domain", "examples/domain.json"], 0, "outside_domain"),
        ("new-allow", ["--max-operations", "0"], 3, None),
        ("new-allow", ["--max-boxes", "0"], 3, None),
    ]:
        report = run(["examples/after.json", id, "--json", *options], expected)
        assert report["status"] == status
        verify(policy, report)
        results.append(report)
    run(["examples/after.json", "missing", "--json"], 2)
    run(["examples/after.json", "new-allow", "--max-operations", "-1"], 2)
    run(["examples/after.json", "new-allow", "--domain", "missing-domain.json"], 2)
    fixture = ROOT / "examples/shadow-union/policy.json"
    union = json.loads(fixture.read_text(encoding="utf-8"))
    report = run([str(fixture), "target", "--json"])
    verify(union, report)
    assert report["status"] == "full"
    assert [b["rule_id"] for b in report["blockers"]] == ["lower", "upper"]
    assert [b["position"] for b in report["blockers"]] == [1, 3]
    assert [b["witness"]["src"] for b in report["blockers"]] == ["192.168.1.0", "192.168.1.128"]
    assert not report["reachable"] and report["reachable_witness"] is None
    results.append(report)
    text = subprocess.run([str(EXE), "shadow", str(fixture), "target"], cwd=ROOT, capture_output=True, timeout=30)
    assert text.returncode == 0 and not text.stderr
    output = text.stdout.decode("utf-8")
    assert "full" in output and "lower" in output and "upper" in output and "hidden-lower" not in output
    with tempfile.TemporaryDirectory(prefix="shadow-union-") as folder:
        file = Path(folder) / "两条联合覆盖.json"
        file.write_text(json.dumps(union), encoding="utf-8")
        report = run([str(file), "target", "--json"])
        verify(union, report)
        assert report["status"] == "full"
        assert [b["rule_id"] for b in report["blockers"]] == ["lower", "upper"]
        assert [b["action"] for b in report["blockers"]] == ["allow", "deny"]
        results.append(report)
        union["rules"][-1]["id"] = "--target"
        file.write_text(json.dumps(union), encoding="utf-8")
        report = run([str(file), "--target", "--json"])
        verify(union, report)
        assert report["status"] == "full"
        results.append(report)
        empty = dict(version=1, default="deny", rules=[])
        file.write_text(json.dumps(empty), encoding="utf-8")
        run([str(file), "target", "--json"], 2)
    evidence.write_text(json.dumps({"reports": results, "scope": "scenario expectations and selected packet slices"}, indent=2), encoding="utf-8")
    print("Shadow CLI: 14 checks passed; 9 reports independently replayed.")


if __name__ == "__main__":
    main()
