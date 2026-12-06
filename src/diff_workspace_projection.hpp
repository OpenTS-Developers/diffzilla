#pragma once
#include "diff_image_mode.hpp"
#include <vector>
namespace diffzilla::workspace_transport
{
// Expand the engine's transport projection with either native or Qt JSON storage.
// This only copies the engine's fields; it makes no pairing, state or count decisions.
template <class Json>
auto workspace_segment_row(const typename Json::Value& source, const typename Json::Value& segment)
{
    using Value = typename Json::Value;
    Value row = source;
    Json::fields(Json::get(segment, "copy"), [&](const auto& to, const auto& from)
                 { Json::set(row, to, Json::get(source, Json::text(from))); });
    Json::fields(Json::get(segment, "set"),
                 [&](const auto& name, const auto& value) { Json::set(row, name, value); });
    for (const auto& name : Json::array(Json::get(segment, "drop")))
        Json::remove(row, Json::text(name));
    if (Json::contains(segment, "identity_prefix"))
        Json::set(row, "row_identity",
                  Value(Json::text(Json::get(segment, "identity_prefix")) +
                        Json::text(Json::get(row, Json::contains(row, "symbol_id") ? "symbol_id" : "input"))));
    return row;
}

template <class Json> auto workspace_projection(const typename Json::Value &document, const NativeTaskControl *control)
{
    using Value = typename Json::Value;
    const auto workspace = Json::get(document, "workspace");
    const auto roster = Json::get(workspace, "all_symbols");
    std::vector<Value> rows;
    rows.reserve(Json::index(Json::get(roster, "count")));
    for (const auto &segment : Json::array(Json::get(roster, "segments")))
    {
        for (const auto &source : Json::array(Json::pointer(document, Json::text(Json::get(segment, "rows")))))
        {
            diffzilla::detail::task_checkpoint(control);
            rows.push_back(workspace_segment_row<Json>(source, segment));
        }
    }
    if (rows.size() != Json::index(Json::get(roster, "count")))
        throw ValidationError("The workspace roster count differs from the number of rows");
    for (const auto &metadata : Json::array(Json::get(workspace, "row_metadata")))
        Json::fields(Json::at(metadata, 1), [&](const auto &key, const auto &value)
                     { Json::set(rows.at(Json::index(Json::at(metadata, 0))), key, value); });
    for (const auto &position : Json::array(Json::get(workspace, "position_rows")))
    {
        auto &row = rows.at(Json::index(Json::at(position, 0)));
        Json::set(row, "object_position", Json::at(position, 1));
        Json::set(row, "object_total", Json::at(position, 2));
    }
    return rows;
}
} // namespace diffzilla::workspace_transport
