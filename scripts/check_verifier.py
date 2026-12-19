"""Exercise independent verification using real CLI reports and tampered copies."""
import copy
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
PROGRAM = ROOT / "_build/native/debug/build/cmd/policy"
EXE = next((p for p in [PROGRAM / "policy.exe", PROGRAM / "policy"] if p.is_file()), PROGRAM / "policy.exe")


def main():
    count = 0
    with tempfile.TemporaryDirectory(prefix="policydiff-verify-") as folder:
        folder = Path(folder)
        checker = folder / "verify.py"
        shutil.copyfile(ROOT / "scripts/verify_witness.py", checker)
        before = folder / "before.json"
        after = folder / "after.json"
        report_path = folder / "report.json"
        before.write_bytes((ROOT / "examples/sample-gap/before.json").read_bytes())
        after.write_bytes((ROOT / "examples/sample-gap/after.json").read_bytes())

        def report_for(old, new, extra=()):
            result = subprocess.run([str(EXE), "compare", str(old), str(new), "--json", *extra], capture_output=True, cwd=ROOT)
            assert result.returncode in [0, 1, 3], result.stderr
            return json.loads(result.stdout)

        def check(value, expected):
            nonlocal count
            report_path.write_text(json.dumps(value), encoding="utf-8")
            # Only three files and a copied stdlib-only checker, no module import.
            result = subprocess.run([sys.executable, str(checker), str(before), str(after), str(report_path)], cwd=folder, capture_output=True)
            assert result.returncode == expected, (expected, result.returncode, result.stderr)
            if expected in [0, 3]:
                evidence = json.loads(result.stdout)
                assert evidence["scope"] == "counterexamples_only"
                assert not evidence["global_equivalence_verified"] and not evidence["difference_regions_verified"]
            else:
                assert result.stderr and not result.stdout
            count += 1

        valid = report_for(before, after)
        check(valid, 0)
        altered = copy.deepcopy(valid)
        altered["blocked_witness"]["packet"]["src"] = "192.168.1.174"
        check(altered, 1)
        for field, value in [("rule_id", "forged"), ("position", 2), ("action", "allow")]:
            altered = copy.deepcopy(valid)
            altered["blocked_witness"]["after"][field] = value
            check(altered, 1)
        altered = copy.deepcopy(valid)
        altered["domain"]["bounds"]["src"] = ["192.168.1.0", "192.168.1.127"]
        check(altered, 1)
        altered = copy.deepcopy(valid)
        altered["blocked"][0]["bounds"]["src"] = ["192.168.1.174"] * 2
        check(altered, 1)
        altered = copy.deepcopy(valid)
        altered["blocked_witness"]["packet"]["protocol"] = "any"
        check(altered, 2)
        altered = copy.deepcopy(valid)
        altered["blocked_witness"] = None
        check(altered, 2)
        altered = copy.deepcopy(valid)
        altered["report_version"] = 2
        check(altered, 2)
        original = after.read_bytes()
        stale = json.loads(original)
        stale["rules"][0]["id"] = "renamed"
        after.write_text(json.dumps(stale), encoding="utf-8")
        check(valid, 1)
        after.write_bytes(original)
        check(report_for(before, after, ["--max-operations", "0"]), 3)
        # Equivalent reports are NOT certified by this checker.
        after.write_bytes(before.read_bytes())
        check(report_for(before, after), 3)
        after.write_bytes(original)
        # Exercise default decisions and the opposite change direction.
        before.write_text('{"version":1,"default":"deny","rules":[]}', encoding="utf-8")
        after.write_text('{"version":1,"default":"allow","rules":[]}', encoding="utf-8")
        check(report_for(before, after), 0)
        before.write_text('{"version":1,"default":"allow","default":"deny","rules":[]}', encoding="utf-8")
        check(valid, 2)
    print(f"Independent witness verifier: {count} checks passed.")


if __name__ == "__main__":
    main()
