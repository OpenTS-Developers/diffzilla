# PicoSHA2

Vendored from PicoSHA2 v1.0.1, commit 161cb3fc4170fa7a3eca9e582cebd27cc4d1fe29.

- Upstream: https://github.com/okdshin/PicoSHA2
- Pinned source: https://github.com/okdshin/PicoSHA2/tree/161cb3fc4170fa7a3eca9e582cebd27cc4d1fe29
- License: MIT; the upstream LICENSE is included unchanged.
- Local changes: none.

SHA-256 of the downloaded files:

| File | SHA-256 |
|---|---|
| picosha2.h | b13c180161ffac8d0adc81e033e493c409457c4d1258ab9781ac80579ba3bdd8 |
| LICENSE | 6c30eb1f37554ec4199cb82a8c86d9e7a852da78a757832bebb03ac9ddc44ff1 |

The image library supplies contiguous blocks and SHA-256 padding to the pinned `picosha2::detail::hash256_block` function. This avoids the streaming API's buffer copies and checked vector iterators. This internal entry point is coupled to the pinned header; dependency upgrades must rerun the hash vectors, including padding boundaries and multiple blocks. The core model and COFF writer do not depend on this library.
