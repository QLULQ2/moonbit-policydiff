"""File/exit-code integration checks. Run after building the native CLI."""
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
PROGRAM_DIR = ROOT / "_build/native/debug/build/cmd/policy"
EXE = next((p for p in [PROGRAM_DIR / "policy.exe", PROGRAM_DIR / "policy"] if p.is_file()), PROGRAM_DIR / "policy.exe")
CHECKS = 0


def run(args, code, json_output=True):
    global CHECKS
    result = subprocess.run([str(EXE), *args], cwd=ROOT, capture_output=True)
    assert result.returncode == code, (args, result.returncode, result.stderr)
    CHECKS += 1
    if json_output:
        assert not result.stderr, result.stderr
        return json.loads(result.stdout)
    assert not result.stdout, result.stdout
    assert result.stderr, "Expected error on stderr"
    return None


def main():
    before = "examples/before.json"
    after = "examples/after.json"
    result = run(["validate", before, "--json"], 0)
    assert result == {"valid": True, "rule_count": 1}
    result = run(["compare", before, after, "--json"], 1)
    assert result["verdict"] == "different" and result["complete"]
    assert len(result["blocked"]) == 1 and not result["opened"]
    assert result["blocked"][0]["bounds"]["src"] == ["192.168.1.0", "192.168.1.127"]
    assert result["blocked_witness"]["after"]["rule_id"] == "new-deny"
    result = run(["compare", before, before, "--json"], 0)
    assert result["verdict"] == "equivalent"
    result = run(["compare", "examples/equivalent-split/before.json",
                  "examples/equivalent-split/after.json", "--json"], 0)
    assert result["verdict"] == "equivalent"
    result = run(["compare", "examples/port-open/before.json",
                  "examples/port-open/after.json", "--json"], 1)
    assert not result["blocked"] and len(result["opened"]) == 1
    assert result["opened"][0]["bounds"]["dport"] == [1884, 1884]
    result = run(["compare", before, after, "--json", "--max-operations", "0"], 3)
    assert result["verdict"] == "unknown" and not result["complete"]
    assert result["blocked_witness"] is None
    result = run(["compare", before, after, "--json", "--max-boxes", "1"], 3)
    assert result["verdict"] == "unknown"
    run(["compare", before, after, "--jsno"], 2, False)
    run(["compare", before, after, "--max-operations", "-1"], 2, False)
    with tempfile.TemporaryDirectory(prefix="policy cli ") as folder:
        path = Path(folder) / "策略 文件.json"
        path.write_text((ROOT / before).read_text(encoding="utf-8"), encoding="utf-8")
        result = run(["compare", str(path), before, "--json"], 0)
        assert result["verdict"] == "equivalent"
        path.write_text('{"version":1,"default":"deny","rules":[],"nat":true}', encoding="utf-8")
        run(["validate", str(path), "--json"], 2, False)
        path.write_text('{"version":1,"default":"deny","default":"allow","rules":[]}', encoding="utf-8")
        run(["validate", str(path)], 2, False)
        path.write_text("{", encoding="utf-8")
        run(["validate", str(path)], 2, False)
        run(["validate", str(Path(folder) / "missing.json")], 2, False)
        packet_path = Path(folder) / "数据包.json"
        packet = dict(src="192.168.1.10", dst="192.168.1.20", protocol="tcp", sport=50000, dport=1883)
        packet_path.write_text(json.dumps(packet), encoding="utf-8")
        result = run(["trace", before, str(packet_path), "--json"], 0)
        assert result["scope"] == "single_packet" and result["decision"] == dict(action="allow", rule_id="old-allow", position=1)
        result = run(["trace", after, str(packet_path), "--json"], 0)
        assert result["decision"]["rule_id"] == "new-deny" and result["decision"]["action"] == "deny"
        packet["dport"] = 1884
        packet_path.write_text(json.dumps(packet), encoding="utf-8")
        result = run(["trace", before, str(packet_path), "--json"], 0)
        assert result["decision"] == dict(action="deny", rule_id=None, position=None)
        packet["protocol"] = "any"
        packet_path.write_text(json.dumps(packet), encoding="utf-8")
        run(["trace", before, str(packet_path)], 2, False)
        run(["trace", before, str(Path(folder) / "missing.json")], 2, False)
        domain_path = Path(folder) / "分析范围.json"
        domain = dict(src="192.168.1.128/25", dst="192.168.1.20", sport=[0,65535], dport=[1883,1883])
        domain_path.write_text(json.dumps(domain), encoding="utf-8")
        result = run(["compare", before, after, "--domain", str(domain_path), "--json"], 0)
        assert result["domain"]["bounds"]["src"] == ["192.168.1.128", "192.168.1.255"]
        assert result["verdict"] == "equivalent" and result["complete"]
        domain["src"] = "192.168.1.10"
        domain_path.write_text(json.dumps(domain), encoding="utf-8")
        result = run(["compare", before, after, "--domain", str(domain_path), "--json"], 1)
        assert result["blocked"][0]["bounds"]["src"] == ["192.168.1.10"] * 2
        result = run(["compare", before, after, "--domain", str(domain_path), "--max-operations", "0", "--json"], 3)
        assert result["domain"]["bounds"]["src"] == ["192.168.1.10"] * 2 and not result["complete"]
        domain["protocol"] = "tcp"
        domain_path.write_text(json.dumps(domain), encoding="utf-8")
        run(["compare", before, after, "--domain", str(domain_path)], 2, False)
        run(["compare", before, after, "--domain", str(Path(folder) / "missing.json")], 2, False)
    print(f"CLI integration: {CHECKS} checks passed.")


if __name__ == "__main__":
    main()
