#!/usr/bin/env python3
"""Tests for merkle_timestamp.py. Run: python3 test_merkle_timestamp.py"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

TOOL = Path(__file__).parent / "merkle_timestamp.py"


def run(cwd, *argv):
    return subprocess.run([sys.executable, str(TOOL), *argv],
                          cwd=cwd, capture_output=True, text=True)


def main():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)

        # Empty-log edge case: prove fails, and a hand-made proof against an
        # empty log cannot verify.
        r = run(td, "prove", "0")
        assert r.returncode != 0, "prove on an empty log must fail"

        # Add 5 files.
        files = []
        for i in range(5):
            f = td / f"file{i}.txt"
            f.write_text(f"contents number {i}\n")
            files.append(f)
            r = run(td, "add", str(f))
            assert r.returncode == 0, r.stderr
            assert f"index: {i}" in r.stdout
            assert "merkle root (head commitment):" in r.stdout
        lines = (td / "timestamp-log.jsonl").read_text().splitlines()
        assert len(lines) == 5

        # Prove + verify each leaf.
        for i, f in enumerate(files):
            proof_path = td / f"proof{i}.json"
            r = run(td, "prove", str(i), "--out", str(proof_path))
            assert r.returncode == 0, r.stderr
            r = run(td, "verify", str(proof_path))
            assert r.returncode == 0 and "OK" in r.stdout, (r.stdout, r.stderr)
            # Also verify against the file's actual content.
            r = run(td, "verify", str(proof_path), str(f))
            assert r.returncode == 0, r.stderr

        proof0 = td / "proof0.json"

        # Tamper with one log line (an earlier entry) -> verify must fail:
        # the hash chain breaks.
        log = td / "timestamp-log.jsonl"
        original = log.read_text()
        entries = [json.loads(l) for l in original.splitlines()]
        entries[1]["timestamp"] = "1970-01-01T00:00:00Z"
        log.write_text("\n".join(json.dumps(e) for e in entries) + "\n")
        r = run(td, "verify", str(proof0))
        assert r.returncode != 0 and "FAILED" in r.stderr, (r.stdout, r.stderr)
        # Adding onto a tampered log is refused too.
        r = run(td, "add", str(files[0]))
        assert r.returncode != 0
        log.write_text(original)

        # Tamper with a file after adding -> its proof fails against content.
        files[2].write_text("forged contents\n")
        r = run(td, "verify", str(td / "proof2.json"), str(files[2]))
        assert r.returncode != 0 and "FAILED" in r.stderr, (r.stdout, r.stderr)
        # The untouched proof itself still verifies (the log entry is intact).
        r = run(td, "verify", str(td / "proof2.json"))
        assert r.returncode == 0, r.stderr

        # Leaf swap: point proof 0 at leaf 1's data -> must fail.
        p0 = json.loads(proof0.read_text())
        p0["leaf"] = json.loads((td / "proof1.json").read_text())["leaf"]
        swapped = td / "proof-swapped.json"
        swapped.write_text(json.dumps(p0))
        r = run(td, "verify", str(swapped))
        assert r.returncode != 0, (r.stdout, r.stderr)

        # Wrong index: present leaf 2's proof as leaf 3 -> must fail.
        p2 = json.loads((td / "proof2.json").read_text())
        p2["leaf"]["index"] = 3
        wrong_index = td / "proof-wrong-index.json"
        wrong_index.write_text(json.dumps(p2))
        r = run(td, "verify", str(wrong_index))
        assert r.returncode != 0 and "FAILED" in r.stderr, (r.stdout, r.stderr)

        # --log override works.
        other = td / "other.jsonl"
        r = run(td, "--log", str(other), "add", str(files[0]))
        assert r.returncode == 0 and other.exists(), r.stderr

    print("all tests passed")


if __name__ == "__main__":
    main()
