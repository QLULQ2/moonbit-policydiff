"""Verify the actual moon package archive and consume it in an isolated workspace.

This command builds locally; it never runs moon publish or uploads an archive.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import tempfile
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parent.parent
TARGETS = ["wasm", "wasm-gc", "js", "native"]
EXAMPLES = {"compare": "examples/library", "trace": "examples/packet-trace"}


def find_moon():
    roots = [os.environ.get("MOON_TOOLCHAIN_ROOT"), os.environ.get("MOON_HOME")]
    if os.name == "nt":
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
                for name in ["MOON_TOOLCHAIN_ROOT", "MOON_HOME"]:
                    try:
                        roots.append(winreg.QueryValueEx(key, name)[0])
                    except FileNotFoundError:
                        pass
        except FileNotFoundError:
            pass
    roots.append(str(Path.home() / ".moon"))
    for root in roots:
        if root:
            path = Path(root) / "bin" / ("moon.exe" if os.name == "nt" else "moon")
            if path.is_file():
                return path
    found = shutil.which("moon")
    if found:
        return Path(found)
    raise SystemExit("MoonBit not found: install it and configure MOON_HOME or PATH.")


def command(moon, args, cwd):
    env = dict(os.environ, MOON_HOME=str(moon.parent.parent))
    result = subprocess.run([str(moon), *args], cwd=cwd, env=env,
                            capture_output=True, text=True, encoding="utf-8", timeout=180)
    if result.returncode != 0:
        raise RuntimeError(f"moon {' '.join(args)} failed in {cwd}\n{result.stdout}\n{result.stderr}")
    return result.stdout


def archive_entries(archive):
    """Reject unsafe paths and unwanted payload before extracting anything."""
    entries = {}
    for item in archive.infolist():
        name = item.filename.replace("\\", "/")
        path = PurePosixPath(name)
        if (path.is_absolute() or not path.parts or any(p in {"", ".", ".."} or ":" in p for p in path.parts)
                or name in entries):
            raise AssertionError(f"Unexpected archive entry: {name}")
        if stat.S_ISLNK(item.external_attr >> 16):
            raise AssertionError(f"Symlink in archive: {name}")
        if any(p in {".git", ".tools", "_build", "target", "__pycache__", ".mooncakes"} for p in path.parts):
            raise AssertionError(f"Cache or generated payload in archive: {name}")
        if path.suffix.lower() in {".exe", ".dll", ".obj", ".lib", ".zip", ".wasm"}:
            raise AssertionError(f"Compiled payload in source archive: {name}")
        if not item.is_dir():
            entries[name] = archive.read(item)
    return entries


def verify_output(example, output):
    value = json.loads(output)
    if example == "compare":
        assert value["complete"] and value["verdict"] == "different"
        assert value["blocked"] == [{"bounds": {
            "src": ["192.168.1.0", "192.168.1.127"],
            "dst": ["192.168.1.20", "192.168.1.20"],
            "sport": [0, 65535], "dport": [1883, 1883]}, "protocol": "tcp"}]
        assert value["opened"] == []
        assert value["blocked_witness"]["before"]["rule_id"] == "old-allow"
        assert value["blocked_witness"]["after"]["rule_id"] == "new-deny"
        assert value["after_shadow"] == [
            {"id": "new-deny", "position": 1, "status": "unshadowed"},
            {"id": "new-allow", "position": 2, "status": "partial"}]
    else:
        expected = [
            {"src": "192.168.1.10", "dst": "192.168.1.20", "sport": 50000,
             "dport": 1883, "protocol": "tcp", "action": "allow", "rule_id": "allow-mqtt", "position": 1},
            {"src": "192.168.1.10", "dst": "192.168.1.20", "sport": 50000,
             "dport": 1884, "protocol": "tcp", "action": "deny", "rule_id": None, "position": None},
        ]
        assert value == expected
    return value


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", choices=[*TARGETS, "all"], default="native")
    args = parser.parse_args()
    targets = TARGETS if args.target == "all" else [args.target]
    moon = find_moon()
    # Failures never leave a previous successful evidence file in its place.
    evidence = ROOT / "_build/package-evidence.json"
    evidence.unlink(missing_ok=True)
    manifest = (ROOT / "moon.mod").read_text(encoding="utf-8")
    name = re.search(r'^name\s*=\s*"([^"]+)"', manifest, re.M).group(1)
    version = re.search(r'^version\s*=\s*"([^"]+)"', manifest, re.M).group(1)
    command(moon, ["package"], ROOT)
    archive_path = ROOT / "_build/publish" / (name.replace("/", "-") + "-" + version + ".zip")
    with ZipFile(archive_path) as archive:
        entries = archive_entries(archive)
    required = {"LICENSE", "NOTICE", "THIRD_PARTY.md", "README.md", "moon.mod", "moon.pkg", "pkg.generated.mbti"}
    required.update(p.name for p in ROOT.glob("*.mbt"))
    for example in EXAMPLES.values():
        required.update([example + "/main.mbt", example + "/moon.pkg"])
    assert required <= entries.keys(), f"Missing archive files: {required - entries.keys()}"
    for path, content in entries.items():
        assert (ROOT / path).read_bytes() == content, f"Archive/source content mismatch: {path}"
    runs = []
    # Temp directory is outside the repository: no parent moon.work, source
    # checkout or cached module can resolve QLULQ2/policydiff for the consumer.
    with tempfile.TemporaryDirectory(prefix="policydiff-consumer-") as directory:
        workspace = Path(directory)
        package = workspace / "package"
        consumer = workspace / "consumer"
        for path, content in entries.items():
            dest = package / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(content)
        (workspace / "moon.work").write_text('members = ["package", "consumer"]\n', encoding="utf-8")
        consumer.mkdir()
        (consumer / "moon.mod").write_text(
            'name = "local/policydiff_consumer"\nversion = "0.0.0"\n'
            f'import {{ "{name}@{version}" }}\n', encoding="utf-8")
        for example, source in EXAMPLES.items():
            dest = consumer / "cmd" / example
            dest.mkdir(parents=True)
            for filename in ["main.mbt", "moon.pkg"]:
                # Copy from the extracted archive, never the working checkout.
                (dest / filename).write_bytes((package / source / filename).read_bytes())
        for target in targets:
            command(moon, ["check", "--target", target, "--deny-warn"], consumer)
            for example in EXAMPLES:
                output = command(moon, ["run", "--target", target, f"cmd/{example}"], consumer)
                value = verify_output(example, output)
                runs.append({"target": target, "example": example, "output": value})
    record = {
        "created_at_utc": datetime.now(timezone.utc).isoformat(), "module": name, "version": version,
        "toolchain": command(moon, ["version", "--all", "--no-path"], ROOT).strip(),
        "archive": archive_path.relative_to(ROOT).as_posix(),
        "archive_sha256": hashlib.sha256(archive_path.read_bytes()).hexdigest(),
        "files": {p: hashlib.sha256(content).hexdigest() for p, content in sorted(entries.items())},
        "consumer_from_archive": True, "runs": runs,
    }
    evidence.write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Package acceptance: {len(entries)} files checked; {len(runs)} isolated consumer runs passed.")
    print(f"Evidence: {evidence.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
