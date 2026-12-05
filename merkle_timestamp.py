#!/usr/bin/env python3
"""merkle-timestamp: timestamp files into an append-only, tamper-evident log.

Each added file becomes a leaf in a JSONL log. Every leaf records the file's
SHA-256, a UTC timestamp, and the previous Merkle root ("head"), and is itself
hashed. The Merkle root over all leaf hashes is a single commitment to the
whole log: change any earlier line and the chain links and the root break.

Stdlib only. See README.md for the exact construction.
"""
import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

EMPTY_ROOT = hashlib.sha256(b"").hexdigest()  # head of an empty log


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def leaf_hash(leaf: dict) -> str:
    payload = f"{leaf['file_hash']}|{leaf['timestamp']}|{leaf['prev_head']}"
    return sha256_hex(payload.encode())


def leaf_node(leaf_hash_hex: str) -> str:
    """Tree hash of a single leaf: H(0x00 || leaf_hash) — RFC 9162 domain separation."""
    return sha256_hex(b"\x00" + bytes.fromhex(leaf_hash_hex))


def inner_node(left_hex: str, right_hex: str) -> str:
    """Tree hash of an inner node: H(0x01 || left || right)."""
    return sha256_hex(b"\x01" + bytes.fromhex(left_hex) + bytes.fromhex(right_hex))


def _split(n: int) -> int:
    """Largest power of 2 less than n (the RFC 9162 split point)."""
    return 1 << ((n - 1).bit_length() - 1)


def merkle_root(leaf_hashes) -> str:
    if not leaf_hashes:
        return EMPTY_ROOT
    if len(leaf_hashes) == 1:
        return leaf_node(leaf_hashes[0])
    k = _split(len(leaf_hashes))
    return inner_node(merkle_root(leaf_hashes[:k]), merkle_root(leaf_hashes[k:]))


def merkle_path(leaf_hashes, index):
    """Inclusion path for leaf_hashes[index]: list of [sibling_hash, side],
    ordered from the leaf level up; side 'L'/'R' = the sibling subtree's root
    sits left/right of the running hash. Each sibling is the Merkle root of
    the subtree on the other side of an RFC 9162 split."""
    if len(leaf_hashes) == 1:
        return []
    k = _split(len(leaf_hashes))
    if index < k:
        return merkle_path(leaf_hashes[:k], index) + [[merkle_root(leaf_hashes[k:]), "R"]]
    return merkle_path(leaf_hashes[k:], index - k) + [[merkle_root(leaf_hashes[:k]), "L"]]


def load_log(log_path):
    p = Path(log_path)
    if not p.exists():
        return []
    return [json.loads(line) for line in p.read_text().splitlines() if line.strip()]


def check_chain(leaves):
    """Recompute every leaf hash and head link; return the Merkle root.
    Raises ValueError at the first inconsistency."""
    head = EMPTY_ROOT
    hashes = []
    for i, leaf in enumerate(leaves):
        if leaf["index"] != i:
            raise ValueError(f"line {i}: index field is {leaf['index']}")
        if leaf["prev_head"] != head:
            raise ValueError(f"line {i}: prev_head does not match the previous head (chain broken)")
        if leaf_hash(leaf) != leaf["leaf_hash"]:
            raise ValueError(f"line {i}: leaf_hash mismatch (entry altered)")
        hashes.append(leaf["leaf_hash"])
        head = merkle_root(hashes)
    return head


def cmd_add(args):
    leaves = load_log(args.log)
    check_chain(leaves)  # never extend a log that no longer verifies
    leaf = {
        "index": len(leaves),
        "file_hash": hash_file(args.file),
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "prev_head": merkle_root([l["leaf_hash"] for l in leaves]),
    }
    leaf["leaf_hash"] = leaf_hash(leaf)
    with open(args.log, "a") as f:
        f.write(json.dumps(leaf) + "\n")
    root = merkle_root([l["leaf_hash"] for l in leaves] + [leaf["leaf_hash"]])
    print(f"index: {leaf['index']}")
    print(f"merkle root (head commitment): {root}")
    return 0


def cmd_prove(args):
    leaves = load_log(args.log)
    root = check_chain(leaves)
    if not 0 <= args.index < len(leaves):
        print(f"error: index {args.index} out of range (log has {len(leaves)} entries)", file=sys.stderr)
        return 1
    proof = {
        "leaf": leaves[args.index],
        "merkle_path": merkle_path([l["leaf_hash"] for l in leaves], args.index),
        "root": root,
        "log": str(args.log),
    }
    text = json.dumps(proof, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n")
        print(f"proof written to {args.out}")
    else:
        print(text)
    return 0


def cmd_verify(args):
    try:
        proof = json.loads(Path(args.proof).read_text())
        leaves = load_log(proof["log"])
        root = check_chain(leaves)  # any edited earlier line breaks this
        leaf = proof["leaf"]
        if leaves[leaf["index"]] != leaf:
            raise ValueError("proof leaf does not match the log entry (leaf swapped)")
        if proof["root"] != root:
            raise ValueError("proof root does not match the log's current root")
        node = leaf_node(leaf["leaf_hash"])
        for sibling, side in proof["merkle_path"]:
            pair = (sibling + node) if side == "L" else (node + sibling)
            node = sha256_hex(b"\x01" + bytes.fromhex(pair))
        if node != root:
            raise ValueError("Merkle inclusion path does not fold to the root")
        if args.file is not None and hash_file(args.file) != leaf["file_hash"]:
            raise ValueError("file content does not match the timestamped hash")
    except (ValueError, KeyError, IndexError, FileNotFoundError) as e:
        print(f"VERIFICATION FAILED: {e}", file=sys.stderr)
        return 1
    print(f"OK: entry {leaf['index']} verified — file hash {leaf['file_hash']} "
          f"was recorded in this log at {leaf['timestamp']} (the log-keeper's "
          f"clock; not independent proof of time); root {root} — compare it "
          f"with the root you published")
    return 0


def main(argv=None):
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--log", default="timestamp-log.jsonl",
                        help="log file (default: timestamp-log.jsonl)")
    sub_common = argparse.ArgumentParser(add_help=False)
    sub_common.add_argument("--log", default=argparse.SUPPRESS,
                            help="log file (default: timestamp-log.jsonl)")
    p = argparse.ArgumentParser(description=__doc__, parents=[common])
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("add", parents=[sub_common], help="timestamp a file")
    a.add_argument("file")
    a.set_defaults(fn=cmd_add)
    pr = sub.add_parser("prove", parents=[sub_common], help="emit an inclusion proof for a leaf index")
    pr.add_argument("index", type=int)
    pr.add_argument("--out", help="write the proof JSON to this file instead of stdout")
    pr.set_defaults(fn=cmd_prove)
    v = sub.add_parser("verify", parents=[sub_common], help="verify a proof against the log")
    v.add_argument("proof")
    v.add_argument("file", nargs="?", help="optional: also check this file's content against the proof")
    v.set_defaults(fn=cmd_verify)
    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
