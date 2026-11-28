#include "diffzilla/diff_unified.hpp"

#include <iostream>
#include <stdexcept>

using namespace diffzilla::diff;
namespace
{
void need(bool value, const char* text)
{
    if (!value)
        throw std::runtime_error(text);
}
Line line(std::uint32_t offset, std::string text)
{
    Line out;
    out.offset = offset;
    out.tokens.push_back({std::move(text)});
    return out;
}
Row equal(std::uint32_t offset, std::string text)
{
    return {line(offset, text), line(offset, text), Change::Equal};
}
Row changed(std::uint32_t offset, std::string target, std::string base)
{
    return {line(offset, std::move(target)), line(offset, std::move(base)), Change::Arguments};
}
void check(const std::string& actual, const std::string& expected, const char* text)
{
    if (actual != expected) {
        std::cerr << "expected:\n" << expected << "actual:\n" << actual;
        throw std::runtime_error(text);
    }
}
} // namespace
int main()
{
    try {
        std::vector<Row> rows;
        for (std::uint32_t n = 0; n < 10; ++n)
            rows.push_back(equal(n, "op " + std::to_string(n)));
        check(unified_diff(rows), "--- original\n+++ rebuilt\n", "Equal rows produced a hunk");

        // One changed row in the middle: three rows of context on each side.
        rows[5] = changed(5, "mov eax, 1", "mov eax, 2");
        check(unified_diff(rows), "--- original\n+++ rebuilt\n@@ -3,7 +3,7 @@ 0x2\n op 2\n op 3\n op 4\n"
                                  "-mov eax, 1\n+mov eax, 2\n op 6\n op 7\n op 8\n",
              "Single change hunk is wrong");

        // Changes six equal rows apart share a hunk; seven apart do not.
        rows[0] = changed(0, "a", "b");
        rows[5] = equal(5, "op 5");
        rows[7] = changed(7, "c", "d");
        check(unified_diff(rows), "--- original\n+++ rebuilt\n@@ -1,10 +1,10 @@ 0x0\n-a\n+b\n op 1\n op 2\n op 3\n"
                                  " op 4\n op 5\n op 6\n-c\n+d\n op 8\n op 9\n",
              "Nearby changes were not merged");
        std::vector<Row> apart;
        apart.push_back(changed(0, "a", "b"));
        for (std::uint32_t n = 1; n < 8; ++n)
            apart.push_back(equal(n, "op " + std::to_string(n)));
        apart.push_back(changed(8, "c", "d"));
        UnifiedDiffOptions narrow;
        narrow.context = 1;
        check(unified_diff(apart, narrow),
              "--- original\n+++ rebuilt\n@@ -1,2 +1,2 @@ 0x0\n-a\n+b\n op 1\n@@ -8,2 +8,2 @@ 0x7\n op 7\n-c\n+d\n",
              "Distant changes were merged");

        // One-sided rows count on their own side; a run lists removals, then additions.
        std::vector<Row> sided{equal(0, "push ebp"), {line(1, "nop"), std::nullopt, Change::TargetOnly},
                               changed(2, "x", "y"), {std::nullopt, line(3, "int3"), Change::BaseOnly},
                               equal(4, "ret")};
        UnifiedDiffOptions labels;
        labels.target_label = "original/f";
        labels.base_label = "rebuilt/f";
        check(unified_diff(sided, labels), "--- original/f\n+++ rebuilt/f\n@@ -1,4 +1,4 @@ 0x0\n push ebp\n-nop\n-x\n"
                                           "+y\n+int3\n ret\n",
              "One-sided rows are wrong");

        // A masked difference is context unless raw changes are requested.
        std::vector<Row> masked{changed(0, "call 1", "call 2")};
        masked[0].masked_change = Change::Equal;
        check(unified_diff(masked), "--- original\n+++ rebuilt\n", "Masked row was reported");
        UnifiedDiffOptions raw;
        raw.effective = false;
        check(unified_diff(masked, raw), "--- original\n+++ rebuilt\n@@ -1,1 +1,1 @@ 0x0\n-call 1\n+call 2\n",
              "Raw change was hidden");

        // Control bytes are escaped, and truncation is noted where patch tools ignore it.
        std::vector<Row> odd{changed(0, "db \"a\nb\"", "db 0")};
        UnifiedDiffOptions truncated;
        truncated.row_count = 5;
        check(unified_diff(odd, truncated), "--- original\n+++ rebuilt\n@@ -1,1 +1,1 @@ 0x0\n-db \"a\\x0ab\"\n"
                                            "+db 0\n\\ Rows truncated: 1 of 5 retained\n",
              "Escaping or truncation note is wrong");
        std::cout << "diff_unified_tests: passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
