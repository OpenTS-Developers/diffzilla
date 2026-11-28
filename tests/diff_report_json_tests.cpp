#include "diff_report_json.hpp"
#include "json.hpp"
#include <iostream>
#include <stdexcept>
#include <string>
#include "test_case.hpp"

namespace {
namespace rj = diffzilla::diff::report_json;
using Json = nlohmann::json;

using ::diffzilla::test::need;
std::string reference(const Json& value, int indent)
{
    return value.dump(indent, ' ', false, Json::error_handler_t::replace);
}
Json sample()
{
    Json value = {
        {"plain", "text"},
        {"punctuation", "{\"a\": [1, 2]}, x:y \\ end"},
        {"control", std::string("tab\there\nnew\x01line")},
        {"unicode", "caf\xc3\xa9 \xe2\x82\xac"},
        {"broken", std::string("bad\xff\xfe byte")},
        {"numbers", {0, -1, 18446744073709551615ull, 3.25, -0.5, 1e300, 0.1}},
        {"flags", {true, false, nullptr}},
        {"empty_object", Json::object()},
        {"empty_array", Json::array()},
        {"nested", {{"deep", {{"deeper", {Json::object(), Json::array(), {{"k", "v"}}}}}}}},
        {"key \"quoted\" \\ \t", 1},
        {"keyed\xc3\xa9", 2},
    };
    value["rows"] = Json::array({value, Json::array({Json::array()}), "last"});
    return value;
}
void the_writer_matches_the_library_dump()
{
    const auto value = sample();
    for (const int indent : {-1, 0, 1, 2, 4})
        need(rj::dump(value, indent) == reference(value, indent), "dump differs at indent " + std::to_string(indent));
    need(rj::dump(value, 2, "\n") == reference(value, 2) + "\n", "suffix is not appended");
    for (const auto& scalar : {Json("x"), Json(3), Json(nullptr), Json::object(), Json::array()})
        need(rj::dump(scalar, 2) == reference(scalar, 2), "scalar differs");
}
void a_compact_part_is_written_as_its_tree_would_be()
{
    const auto original = sample();
    auto kept = original;
    // Compact parts at several depths, including a whole row and an empty container.
    kept["nested"] = rj::compact(original["nested"]);
    kept["punctuation"] = rj::compact(original["punctuation"]);
    kept["empty_object"] = rj::compact(original["empty_object"]);
    kept["rows"][0]["numbers"] = rj::compact(original["rows"][0]["numbers"]);
    kept["rows"][1] = rj::compact(original["rows"][1]);
    need(rj::is_compact(kept["nested"]) && !rj::is_compact(original["nested"]), "compact part is not recognised");
    for (const int indent : {-1, 0, 2, 3})
        need(rj::dump(kept, indent) == reference(original, indent),
             "compact part differs at indent " + std::to_string(indent));
    const auto whole = rj::compact(original);
    need(rj::dump(whole, 2) == reference(original, 2), "a compact root differs");
    // A binary value that is not a compact part keeps the library's form.
    const Json binary = Json::binary({1, 2, 3}, 7);
    need(rj::dump(binary, 2) == reference(binary, 2), "other binary differs");
}
void the_writer_streams_to_an_adapter()
{
    const auto original = sample();
    auto kept = original;
    kept["rows"] = rj::compact(original["rows"]);
    std::string text;
    rj::write(nlohmann::detail::output_adapter<char>(text), kept, 2);
    need(text == reference(original, 2), "streamed text differs");
    const auto dumped = rj::dump(kept, 2);
    need(dumped.capacity() < dumped.size() + 64, "dump outgrew its measured size");
    // Streamed in pieces, the same bytes arrive in order, with the suffix last.
    Json large = Json::array(), expected = Json::array();
    for (int n = 0; n < 2000; ++n) {
        large.push_back(kept);
        expected.push_back(original);
    }
    std::string streamed;
    std::size_t pieces = 0;
    rj::stream([&](std::string_view piece) { streamed.append(piece); ++pieces; }, large, 2, "\n");
    need(streamed == reference(expected, 2) + "\n", "streamed pieces differ");
    need(pieces > 1, "a large report was not streamed in pieces");
}
} // namespace

int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"the_writer_matches_the_library_dump", the_writer_matches_the_library_dump},
        {"a_compact_part_is_written_as_its_tree_would_be", a_compact_part_is_written_as_its_tree_would_be},
        {"the_writer_streams_to_an_adapter", the_writer_streams_to_an_adapter},
    });
}
