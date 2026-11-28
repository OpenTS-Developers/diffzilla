# nlohmann JSON

The native IDA interchange/review layer, CLI review-request reader and optional service use the single header from nlohmann JSON 3.12.0. CMake does not download it. The dependency is private to implementation targets; public native import DTOs do not expose JSON types. Qt remains optional, and native builds do not require an IDA or Python SDK.

| File | Tagged source | SHA-256 |
|---|---|---|
| `json.hpp` | [single_include/nlohmann/json.hpp](https://raw.githubusercontent.com/nlohmann/json/v3.12.0/single_include/nlohmann/json.hpp) | `aaf127c04cb31c406e5b04a63f1ae89369fccde6d8fa7cdda1ed4f32dfc5de63` |
| `LICENSE.MIT` | [LICENSE.MIT](https://raw.githubusercontent.com/nlohmann/json/v3.12.0/LICENSE.MIT) | `46a65cffd1ea955132d95a8dd921640714a8d6b537d2e4e482d31145ae95b603` |

The files were retrieved from the fixed `v3.12.0` tag on 2026-10-02 and are stored unchanged. Retain the MIT notice with source and packaged CLI, GUI and service distributions.
