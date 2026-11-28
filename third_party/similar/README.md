# similar

`Aligner` in `src/diff_compare.cpp` is a C++ port of the alignment steps of the similar crate, version 3.1.1, commit 0210f53830cc8f862ec426b3aab8fd106690711d. No upstream source is vendored here.

- Upstream: https://github.com/mitsuhiko/similar
- License: Apache-2.0; the upstream LICENSE is included unchanged.
- Ported: `algorithms/patience.rs`, `algorithms/myers.rs`, `algorithms/compact.rs` and `algorithms/replace.rs`, as `capture_diff_slices` combines them for `Algorithm::Patience`.
- Changes: rewritten in C++ over opcode spans. Hunks are kept in a vector instead of being reported through a hook. A work limit and cancellation checks are added. Stretches with no opcode in common skip the search.

SHA-256 of the files it was ported from:

| File | SHA-256 |
|---|---|
| src/algorithms/patience.rs | 40421dc6422d5df7815b43fa821252fb62543ba57653799894eac598709916a2 |
| src/algorithms/myers.rs | 0c10102279ad0946946db9bd116a5bc0bd28c50c3c5bdf1adcced2f96b713177 |
| src/algorithms/compact.rs | e1019010c27368fc62dfeeb1f17ad2bdd2b2116098661923854f359abc9ffad5 |
| src/algorithms/replace.rs | 077d13b4a40861f349af901ca548d50a2546193b9671f0bb006e0f50ececf0d3 |
| LICENSE | a60eea817514531668d7e00765731449fe14d059d3249e0bc93b36de45f759f2 |

objdiff uses this crate for instruction rows, which makes its output the floor for how well rows pair. A change should score no worse on the same inputs; it doesn't have to pair them the same way.
