#include "compile_responses.hpp"
#include <algorithm>
#include <stdexcept>

namespace diffzilla::build
{
namespace
{
void need(bool condition, const char* message)
{
    if (!condition)
        throw std::invalid_argument(message);
}
bool whitespace(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'; }
} // namespace
std::vector<LegacyOptionWord> lex_legacy_msvc_options(std::string_view input, LegacyOptionSource source,
                                                      ResponseLexLimits limits, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    need(source == LegacyOptionSource::ResponseFile || source == LegacyOptionSource::Environment,
         "Unknown legacy option source");
    need(limits.input_bytes <= 8 * 1024 * 1024 && limits.words <= 65536 && limits.retained_bytes <= 64 * 1024 * 1024,
         "Legacy response limits may only be lowered");
    need(input.size() <= limits.input_bytes, "Legacy option input-byte limit exceeded");
    std::size_t charged = sizeof(std::vector<LegacyOptionWord>);
    const auto charge = [&](std::size_t bytes) {
        need(bytes <= limits.retained_bytes && charged <= limits.retained_bytes - bytes,
             "Legacy options exceeded the memory limit");
        charged += bytes;
    };
    charge(input.size());
    const std::string owned(input);
    need(source != LegacyOptionSource::Environment || owned.find('\0') == owned.npos,
         "Environment option string contains NUL");
    detail::task_progress(control, "compile-response-lex", 0, owned.size());
    std::vector<LegacyOptionWord> result;
    std::size_t line = 1, next_progress = 4096;
    const auto progress = [&](std::size_t at) {
        if (at >= next_progress) {
            detail::task_progress(control, "compile-response-lex", at, owned.size());
            next_progress = at + 4096;
        }
    };
    const auto segment = [&](std::size_t begin, std::size_t end) {
        auto at = begin;
        while (at < end) {
            progress(at);
            if (whitespace(owned[at])) {
                if (owned[at] == '\n')
                    ++line;
                ++at;
                continue;
            }
            need(result.size() < limits.words, "Legacy option word limit exceeded");
            // Charge geometric vector/string growth conservatively before it occurs.
            charge(2 * sizeof(LegacyOptionWord) + 32);
            LegacyOptionWord word;
            word.begin = at;
            word.line = line;
            bool quoted = false;
            const auto append = [&](char value, std::size_t count = 1) {
                need(count <= (limits.retained_bytes - charged) / 2, "Legacy options exceeded the memory limit");
                charge(count * 2);
                word.value.append(count, value);
            };
            while (at < end && (quoted || !whitespace(owned[at]))) {
                progress(at);
                if (owned[at] == '\\') {
                    const auto start = at;
                    while (at < end && owned[at] == '\\') {
                        progress(at);
                        ++at;
                    }
                    const auto count = at - start;
                    if (at < end && owned[at] == '"') {
                        append('\\', count / 2);
                        if (count & 1) {
                            append('"');
                            ++at;
                            continue;
                        }
                    } else {
                        append('\\', count);
                        continue;
                    }
                }
                if (owned[at] == '"') {
                    if (quoted && at + 1 < end && owned[at + 1] == '"') {
                        append('"');
                        at += 2;
                    } else {
                        quoted = !quoted;
                        ++at;
                    }
                } else {
                    if (owned[at] == '\n')
                        ++line;
                    append(owned[at++]);
                }
            }
            word.end = at;
            result.push_back(std::move(word));
        }
    };
    if (source == LegacyOptionSource::Environment) {
        segment(0, owned.size());
    } else {
        auto end = owned.find('\x1a');
        if (end == owned.npos)
            end = owned.size();
        std::size_t at = 0;
        while (at < end) {
            auto newline = owned.find('\n', at);
            if (newline == owned.npos || newline > end)
                newline = end;
            auto text_end = newline;
            if (newline < end && text_end > at && owned[text_end - 1] == '\r')
                --text_end;
            const auto zero = std::string_view(owned).substr(at, text_end - at).find('\0');
            if (zero != std::string_view::npos)
                text_end = at + zero;
            segment(at, text_end);
            at = newline;
            if (at < end) {
                ++at;
                ++line;
            }
        }
    }
    detail::task_progress(control, "compile-response-lex", owned.size(), owned.size());
    return result;
}
} // namespace diffzilla::build
