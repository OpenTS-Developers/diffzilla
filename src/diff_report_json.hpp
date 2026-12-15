#pragma once
#include "json.hpp"
#include <functional>
#include <string>
#include <string_view>

namespace diffzilla::diff::report_json
{
// A part of a report that nothing reads before the report is written can be kept as its compact
// text: a parsed tree costs several times its text. write and dump expand it where it stands.
nlohmann::json compact(const nlohmann::json& value);
bool is_compact(const nlohmann::json& value) noexcept;
// Writes value as value.dump(indent, ' ', false, replace) writes it, with compact parts expanded.
void write(const nlohmann::detail::output_adapter_t<char>& out, const nlohmann::json& value, int indent);
// The same text and suffix in one string of its exact size: it measures first, so no buffer is outgrown.
std::string dump(const nlohmann::json& value, int indent, std::string_view suffix = {});
// The same text and suffix handed to sink in pieces of about a megabyte.
void stream(const std::function<void(std::string_view)>& sink, const nlohmann::json& value, int indent,
            std::string_view suffix = {});
// What a reader of the written text reads for a value of the tree, for readers that take the tree instead.
// Writing replaces bytes that are not UTF-8, writes a number that is not finite as null, and a reader
// takes back a whole number that is not negative as unsigned.
bool written_unchanged(std::string_view value) noexcept;
std::string written_string(const std::string& value);
bool written_null(const nlohmann::json& value) noexcept;
bool written_unsigned(const nlohmann::json& value) noexcept;
// A number that is written as a number.
bool written_number(const nlohmann::json& value) noexcept;
} // namespace diffzilla::diff::report_json
