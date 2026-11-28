#pragma once
#include "diffzilla/task.hpp"
#include <string>
#include <vector>

namespace diffzilla::build
{
enum class LegacyOptionSource { ResponseFile, Environment };
struct LegacyOptionWord {
    std::string value;
    std::size_t begin = 0, end = 0, line = 1;
    bool operator==(const LegacyOptionWord&) const = default;
};
struct ResponseLexLimits {
    std::size_t input_bytes = 8 * 1024 * 1024;
    std::size_t words = 65536;
    std::size_t retained_bytes = 64 * 1024 * 1024;
};
// Observed CL 11/12 byte grammar, not a shell or a command-string importer.
// Input is in the compiler's single-byte encoding. No BOM detection or text
// transcoding. Returned byte ranges include original grouping/escape syntax.
// Response files use text-mode physical lines and DOS EOF; option variables
// are one string. Data and limits are sealed before progress callbacks.
// These observations grant no execution authority or replay certification.
std::vector<LegacyOptionWord> lex_legacy_msvc_options(std::string_view, LegacyOptionSource, ResponseLexLimits = {},
                                                      const NativeTaskControl* = nullptr);
} // namespace diffzilla::build
