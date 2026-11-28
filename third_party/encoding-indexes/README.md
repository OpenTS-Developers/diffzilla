# Encoding indexes

Pinned WHATWG JIS0208 index, dated 2024-09-18 (identifier `cbaa91f3deb7d0841faf5c33041fc15a285da0e87e64ab802c4bf04b7c4da861`).

- Index source: https://encoding.spec.whatwg.org/index-jis0208.txt
- Decoder specification: https://encoding.spec.whatwg.org/#shift_jis-decoder
- License source: https://github.com/whatwg/encoding/blob/main/LICENSE
- Copyright WHATWG (Apple, Google, Mozilla, Microsoft).
- The upstream license is included unchanged. Incorporated source-code portions use its BSD 3-Clause terms; the upstream text also includes CC BY 4.0 terms.
- Local change: `jis0208.hpp` is a generated numeric lookup table. It does not alter the index mappings. Shift JIS private-use pointers are handled by the decoder algorithm.

| File | SHA-256 |
|---|---|
| index-jis0208.txt | 341dcde7e8b984e9c7bbf5ed75c8da7c6087d47083a1a2b3ed558bfd5bef9468 |
| LICENSE | 85dc6f5ccb57a6fe8c33d158f9fc8fc7ee5655a5d3db2cdd131c6a3d0f48a864 |

Regenerate/check the table with `python tools/generate_encoding_index.py [--check]`. The native decoder needs no locale, operating-system code page, network access or additional runtime library.
