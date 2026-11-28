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
} // namespace diffzilla::diff::report_json
