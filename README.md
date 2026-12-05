# merkle-timestamp

First, the honest part: a self-run log like this one proves **inclusion and
order** — that an entry is in the log, and where it sits in the sequence — but
it does **not** prove time. Whoever runs the log can backdate entries by
rebuilding the chain from scratch with earlier timestamps, and nothing inside
the log can catch that. Real proof of time needs an **outside anchor**: an
RFC 3161 timestamp authority or a service such as OpenTimestamps (see
*Honest limits* below).

What the log does give you is tamper-evidence from that point on. Entries are
timestamped into an **append-only log** using nothing but SHA-256: a **hash
chain** over the entries plus a **Merkle tree** whose root is a single
commitment to the whole log. If anyone edits an earlier entry, the chain
links break and the root changes — the tampering is detectable by anyone
holding a proof.

Pure Python standard library. No dependencies.

## Usage

```sh
# Timestamp a file (creates/appends timestamp-log.jsonl in the cwd)
python3 merkle_timestamp.py add report.pdf
# -> index: 0
# -> merkle root (head commitment): 9f2c...

# Use a different log file (--log works before or after the subcommand)
python3 merkle_timestamp.py --log my-log.jsonl add report.pdf

# Emit a proof for an entry (to stdout, or --out proof.json)
python3 merkle_timestamp.py prove 0 --out proof0.json

# Verify a proof against the log; optionally also check a file's content
python3 merkle_timestamp.py verify proof0.json
python3 merkle_timestamp.py verify proof0.json report.pdf
```

`verify` exits 0 and prints `OK` on success; on any mismatch it prints
`VERIFICATION FAILED: ...` to stderr and exits 1. Run `verify` from the
directory containing the log (the proof records the log path as given to
`add`/`prove`).

What a successful verification establishes:

- the log recorded a file with exactly that SHA-256 at the entry's
  timestamp, **by the log-keeper's clock** (not independent proof of time;
  see the first paragraph);
- the root printed by `verify` is the log's current root: compare it with
  a root you published earlier, since a log rebuilt from scratch verifies
  against itself;
- the log entry has not been altered since (its hash and chain link recompute);
- no earlier log line has been edited (the whole chain is recomputed);
- the entry is really in the tree committed to by the Merkle root (the
  inclusion path folds to the root).

## How it works — the exact construction

So proofs are independently checkable, here is the whole scheme. All hashes
are SHA-256, hex-encoded lowercase. `H(x)` means SHA-256 of `x`.

**Leaf.** Each log line is one JSON object:

```json
{"index": 0, "file_hash": "...", "timestamp": "2026-01-01T00:00:00Z",
 "prev_head": "...", "leaf_hash": "..."}
```

- `file_hash` = `H(file bytes)`.
- `timestamp` = UTC, format `%Y-%m-%dT%H:%M:%SZ`.
- `prev_head` = the Merkle root over all previous leaves' `leaf_hash` values
  (the "head commitment" before this entry). For the first entry it is
  `EMPTY_ROOT = H("")` =
  `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.
- `leaf_hash` = `H(utf8(file_hash + "|" + timestamp + "|" + prev_head))`.

**Merkle tree.** The tree follows RFC 9162 (Certificate Transparency v2),
including its domain separation. The leaves are the `leaf_hash` values in
index order, and `bytes()` below decodes hex to raw bytes:

- The tree hash of a single leaf is `H(0x00 || bytes(leaf_hash))` — note the
  `0x00` prefix byte.
- The tree hash of an inner node over a left and a right subtree is
  `H(0x01 || bytes(left_root) || bytes(right_root))` — note the `0x01`
  prefix byte.
- The **Merkle root** of `n` leaves: if `n = 1`, it is that leaf's tree
  hash. Otherwise split the leaves at `k`, the largest power of 2 less than
  `n`; the root is the inner-node hash of the root of the first `k` leaves
  and the root of the remaining `n − k` leaves, each computed by this same
  rule. (There is no padding and no duplicated node anywhere.) An empty
  tree's root is `EMPTY_ROOT`.

**Proof.** `prove <index>` emits JSON with the leaf, the `root`, and the
`merkle_path`: a list of `[sibling_hash, side]` pairs ordered from the leaf
level up. Each sibling is the Merkle root of the subtree on the other side
of one split on the way up, and `side` is `"L"` if that subtree sits to the
left of the running hash, `"R"` if to the right. Folding the path — start
from the leaf's tree hash `H(0x00 || bytes(leaf_hash))`, then for each pair
combine with the sibling in the stated order under the inner-node rule
`H(0x01 || bytes(left) || bytes(right))` — must reproduce `root`.

**Verification.** `verify` recomputes *everything* from the log: every
`leaf_hash`, every `prev_head` link (each must equal the root over the leaves
before it), and the final root; then checks the proof's leaf is byte-identical
to the log entry at its index, the proof's root matches, and the inclusion
path folds to the root. Any edited earlier line breaks a link and fails the
whole check. `add` also re-verifies the chain before appending, so a tampered
log cannot be quietly extended.

## Why hash-only is post-quantum friendly

The scheme's security rests entirely on SHA-256's preimage and collision
resistance. Quantum computers devastate RSA and elliptic-curve signatures
(Shor's algorithm), but against a hash function they only get Grover's
quadratic speedup — SHA-256 still offers ~128-bit quantum security, and
doubling the digest size fully restores the margin. There are no keys and no
signatures here to break or to rotate: the same primitives that make this work
today are the ones expected to survive the post-quantum transition.

## Honest limits

- **A timestamp is only as trustworthy as the clock and whoever holds the
  log.** This tool proves a file existed no later than the recorded time
  *according to the log-keeper's clock*. Nothing stops a log-keeper from
  backdating entries on a log only they control.
- **The root is what anchors it.** Publishing each new Merkle root somewhere
  public and hard to rewrite (a git commit, a public post, another machine)
  is what turns "trust me" into "check me": afterwards, the log cannot be
  rewritten without the root changing.
- The chain detects edits to earlier entries; it cannot stop someone who
  holds the only copy from deleting the whole log.
- This is an educational tool. It is **not** RFC 3161 and **not** a trusted
  timestamping authority (TSA). For timestamps anchored by someone other
  than the log-keeper, use an external service: an **RFC 3161 timestamp
  authority (TSA)** or **OpenTimestamps** (which anchors into the Bitcoin
  blockchain). This tool deliberately does not talk to either — they are
  named here so you know where real time proof comes from.

## Tests

```sh
python3 test_merkle_timestamp.py
```

Covers: adding 5 files and proving/verifying each (with and without the file
content check), a tampered log line failing verification, a tampered file
failing its proof, a swapped leaf failing, a proof presented at the wrong
index failing, `--log`, and the empty-log edge case.

## License

MIT — see [LICENSE](LICENSE).

## Support

If this project saved you time, you can support its development on Ko-fi: https://ko-fi.com/shirebound
