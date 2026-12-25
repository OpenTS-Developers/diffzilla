#include "diffzilla/diff_unified.hpp"

#include <algorithm>
#include <optional>
#include <vector>

namespace diffzilla::diff
{
namespace
{
std::string line(const Line& value)
{
    const auto text = line_tokens_text(value);
    // One row is one diff line; control bytes are escaped.
    std::string out;
    constexpr char digits[] = "0123456789abcdef";
    for (const unsigned char c : text)
        if (c < 32 || c == 127) {
            out += "\\x";
            out += digits[c >> 4];
            out += digits[c & 15];
        } else
            out += static_cast<char>(c);
    return out;
}
std::string hex(std::uint32_t value)
{
    constexpr char digits[] = "0123456789abcdef";
    std::string out;
    do {
        out.insert(out.begin(), digits[value & 15]);
        value >>= 4;
    } while (value);
    return "0x" + out;
}
std::string label(std::string_view value)
{
    std::string out;
    for (const char c : value)
        out += c == '\n' || c == '\r' ? ' ' : c;
    return out;
}
} // namespace
std::string line_tokens_text(const Line& line)
{
    std::string text;
    for (std::size_t n = 0; n < line.tokens.size(); ++n) {
        const auto& token = line.tokens[n];
        text += token.text;
        // After the last token of a target read from the bytes: its name, then its addend.
        if (token.observed && (n + 1 == line.tokens.size() || !line.tokens[n + 1].observed ||
                               line.tokens[n + 1].field != token.field))
            text += observed_mark;
    }
    return text;
}
std::string unified_diff(std::span<const Row> rows, const UnifiedDiffOptions& options)
{
    const auto equal = [&](const Row& row) {
        // A one-sided row is never context, whatever its change says.
        return row.target && row.base &&
               (options.effective ? row.masked_change.value_or(row.change) : row.change) == Change::Equal;
    };
    std::string out;
    // Patch tools ignore what is before "---".
    for (const auto& row : rows)
        if (!row.note.empty())
            out += "note: " + label(row.note) + "\n";
    out += "--- " + label(options.target_label) + "\n+++ " + label(options.base_label) + "\n";
    // Line numbers per side, 1-based, as each row contributes.
    std::vector<std::size_t> target_line(rows.size() + 1, 1), base_line(rows.size() + 1, 1);
    for (std::size_t n = 0; n < rows.size(); ++n) {
        target_line[n + 1] = target_line[n] + (rows[n].target ? 1 : 0);
        base_line[n + 1] = base_line[n] + (rows[n].base ? 1 : 0);
    }
    std::size_t n = 0;
    while (n < rows.size()) {
        if (equal(rows[n])) {
            ++n;
            continue;
        }
        // A hunk spans changed rows whose gaps are at most two contexts wide.
        const auto begin = n >= options.context ? n - options.context : 0;
        auto end = n;
        while (end < rows.size()) {
            if (!equal(rows[end])) {
                ++end;
                continue;
            }
            auto next = end;
            while (next < rows.size() && equal(rows[next]))
                ++next;
            if (next == rows.size() || next - end > 2 * options.context)
                break;
            end = next;
        }
        end = std::min(rows.size(), end + options.context);
        const auto target_count = target_line[end] - target_line[begin];
        const auto base_count = base_line[end] - base_line[begin];
        // An empty side starts at the line before, as diff(1) writes it.
        out += "@@ -" + std::to_string(target_count ? target_line[begin] : target_line[begin] - 1) + "," +
               std::to_string(target_count) + " +" +
               std::to_string(base_count ? base_line[begin] : base_line[begin] - 1) + "," +
               std::to_string(base_count) + " @@";
        for (auto at = begin; at < end; ++at)
            if (const auto& row = rows[at]; row.target || row.base) {
                out += " " + hex((row.target ? row.target : row.base)->offset);
                break;
            }
        out += "\n";
        for (auto at = begin; at < end;) {
            if (equal(rows[at])) {
                out += " " + line(*rows[at].target) + "\n";
                ++at;
                continue;
            }
            // A run of changed rows: removals, then additions.
            auto stop = at;
            while (stop < end && !equal(rows[stop]))
                ++stop;
            for (auto k = at; k < stop; ++k)
                if (rows[k].target)
                    out += "-" + line(*rows[k].target) + "\n";
            for (auto k = at; k < stop; ++k)
                if (rows[k].base)
                    out += "+" + line(*rows[k].base) + "\n";
            at = stop;
        }
        n = end;
    }
    if (options.row_count > rows.size())
        out += "\\ Rows truncated: " + std::to_string(rows.size()) + " of " + std::to_string(options.row_count) +
               " retained\n";
    return out;
}
} // namespace diffzilla::diff
