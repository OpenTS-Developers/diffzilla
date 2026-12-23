#include "diff_shared_input_limit.hpp"
#include "diffzilla/diff_link_objects.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <tuple>
namespace diffzilla::diff
{
namespace
{
constexpr auto absent = static_cast<std::size_t>(-1);
void need(bool value, const char* reason)
{
    if (!value)
        throw ValidationError(std::string("Linked objects: ") + reason);
}
void limit(bool value, const char* reason)
{
    if (!value)
        throw ExportLimitError(std::string("Linked objects: ") + reason);
}
void atom(std::string_view value)
{
    need(!value.empty() && value.size() <= 4096 &&
             std::ranges::none_of(value, [](unsigned char c) { return c < 32 || c == 127; }),
         "invalid input ID/origin");
}
std::uint32_t word(const PeImage& image, std::uint32_t at)
{
    need(at <= image.bytes().size() && image.bytes().size() - at >= 4, "field has no backing");
    std::uint32_t value = 0;
    for (unsigned n = 0; n != 4; ++n)
        value |= std::to_integer<std::uint32_t>(image.bytes()[at + n]) << (n * 8);
    return value;
}
std::uint64_t union_bytes(std::vector<std::pair<std::uint64_t, std::uint64_t>> ranges)
{
    std::ranges::sort(ranges);
    std::uint64_t end = 0, out = 0;
    for (const auto& [a, b] : ranges) {
        if (b > end)
            out += b - std::max(a, end);
        end = std::max(end, b);
    }
    return out;
}
bool anchor_symbol(const Symbol& s, const Object& object)
{
    return s.location == Location::Defined && s.section && !s.section_symbol && !s.marker() &&
           (s.storage_class == 2 || s.storage_class == 3) && object.sections()[*s.section].storage != Storage::Metadata;
}
bool candidate(const LinkSectionPlacement& p) { return p.rva && p.state != LinkSectionState::Ambiguous; }
struct Target {
    LinkFieldState state = LinkFieldState::Unresolved;
    LinkTargetSource source = LinkTargetSource::Unknown;
    std::optional<std::uint32_t> value;
    std::optional<std::size_t> map, input, symbol;
};
} // namespace
std::string link_memory_text(std::uint64_t bytes)
{
    constexpr std::uint64_t mib = 1024 * 1024;
    return std::to_string(bytes / mib + (bytes % mib ? 1 : 0)) + " MiB";
}
LinkObjectsMemoryError::LinkObjectsMemoryError(std::uint64_t needed_bytes, std::uint64_t allowed_bytes,
                                               bool counted_part)
    : ExportLimitError("Linked objects: the objects, their index and the results need " +
                       std::string(counted_part ? "more than " : "") + link_memory_text(needed_bytes) + "; " +
                       link_memory_text(allowed_bytes) + " is available"),
      needed(needed_bytes), allowed(allowed_bytes), partial(counted_part)
{
}
std::string_view link_section_state_name(LinkSectionState s) noexcept
{
    switch (s) {
    case LinkSectionState::Metadata:
        return "metadata";
    case LinkSectionState::Unplaced:
        return "unplaced";
    case LinkSectionState::Ambiguous:
        return "ambiguous";
    case LinkSectionState::MissingBacking:
        return "missing-backing";
    case LinkSectionState::Mismatch:
        return "mismatch";
    case LinkSectionState::Partial:
        return "partial";
    case LinkSectionState::Consistent:
        return "consistent";
    case LinkSectionState::ReservedConsistent:
        return "reserved-consistent";
    }
    return {};
}
std::string_view link_field_state_name(LinkFieldState s) noexcept
{
    switch (s) {
    case LinkFieldState::Matched:
        return "matched-equation";
    case LinkFieldState::Mismatch:
        return "mismatched-equation";
    case LinkFieldState::Unplaced:
        return "unplaced";
    case LinkFieldState::MissingBacking:
        return "missing-backing";
    case LinkFieldState::Unresolved:
        return "unresolved-target";
    case LinkFieldState::Ambiguous:
        return "ambiguous";
    case LinkFieldState::WeakUnsupported:
        return "weak-selection-unavailable";
    case LinkFieldState::Unsupported:
        return "unsupported-type";
    case LinkFieldState::Overlap:
        return "overlapping-fields";
    case LinkFieldState::ThunkEquivalent:
        return "verified-thunk-alias";
    }
    return {};
}
std::string_view link_field_placement_name(LinkFieldPlacement p) noexcept
{
    switch (p) {
    case LinkFieldPlacement::None:
        return "none";
    case LinkFieldPlacement::Placed:
        return "placed";
    case LinkFieldPlacement::Disagree:
        return "fields-disagree";
    case LinkFieldPlacement::BytesDiffer:
        return "bytes-differ";
    }
    return "unknown";
}
std::string_view link_target_source_name(LinkTargetSource s) noexcept
{
    switch (s) {
    case LinkTargetSource::Unknown:
        return "unknown";
    case LinkTargetSource::ObjectAbsolute:
        return "object-absolute";
    case LinkTargetSource::FieldPlaced:
        return "field-placed-section";
    case LinkTargetSource::SectionRelative:
        return "object-section-projection";
    case LinkTargetSource::MapPublic:
        return "map-public";
    case LinkTargetSource::ProvidedAbsolute:
        return "provided-absolute-definition";
    case LinkTargetSource::SelectedComdat:
        return "selected-comdat-copy";
    case LinkTargetSource::WeakDefault:
        return "weak-default";
    }
    return {};
}
LinkObjectEvidence analyze_linked_objects(const LinkMap& public_map, const PeImage& public_image,
                                          std::span<const LinkObjectInput> public_inputs, LinkObjectLimits bounds,
                                          const NativeTaskControl* control, const LinkMapVariant* variant)
{
    detail::task_checkpoint(control);
    need(bounds.retained_bytes && bounds.inputs && bounds.sections && bounds.symbols && bounds.relocations && bounds.work,
         "invalid resource limits");
    limit(public_inputs.size() <= bounds.inputs, "input count limit exceeded");
    need(public_image.header_size() && public_image.header_size() <= public_image.bytes().size(),
         "image backing is unavailable");
    std::uint64_t memory = 262144 + public_map.retained_bytes() + 3ull * public_image.bytes().size() +
                           public_map.symbols().size() * 192ull;
    std::size_t sections = 0, symbols = 0, fields = 0;
    for (const auto& input : public_inputs) {
        atom(input.id);
        atom(input.map_object);
        if (!input.comparison_unit.empty())
            atom(input.comparison_unit);
        limit(input.map_lines.size() <= 4096, "The number of selected MAP lines exceeds the limit");
        sections += input.object.sections().size();
        symbols += input.object.symbols().size();
        limit(sections <= bounds.sections && symbols <= bounds.symbols, "aggregate object record limit exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
        for (const auto& s : input.object.sections()) {
            fields += s.relocations.size();
            limit(fields <= bounds.relocations, "aggregate relocation limit exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
        }
        memory += input.object.retained_bytes() + 8192 +
                  8 * (input.id.size() + input.map_object.size() + input.comparison_unit.size()) +
                  input.map_lines.size() * 64;
        if (input.archive) {
            limit(input.archive->member_name.size() <= 4096 && input.archive->member_identity.size() <= 4096 &&
                      input.archive->sha256.size() == 64,
                  "archive provenance limit exceeded");
            memory += 8 * (input.archive->member_name.size() + input.archive->member_identity.size()) + 1024;
        }
        if (memory > bounds.retained_bytes)
            throw LinkObjectsMemoryError(memory, bounds.retained_bytes, true);
    }
    limit(sections <= bounds.sections && symbols <= bounds.symbols && fields <= bounds.relocations,
          "aggregate object record limit exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
    memory += sections * 320ull + symbols * 320ull + fields * 384ull + 65536;
    if (memory > bounds.retained_bytes)
        throw LinkObjectsMemoryError(memory, bounds.retained_bytes, false);
    const LinkMap sealed_map = public_map;
    const PeImage image = public_image;
    auto inputs = std::vector<LinkObjectInput>(public_inputs.begin(), public_inputs.end());
    // Every caller-owned object, string and line filter is sealed first.
    detail::task_progress(control, "linked-object-inputs-sealed", 0, inputs.size());
    LinkMapLimits map_bounds;
    map_bounds.retained_bytes = bounds.retained_bytes;
    const auto mapped = bind_link_map(sealed_map, image, map_bounds, control, variant);
    const LinkMap map = mapped.map;
    LinkObjectEvidence out(map);
    out.image_sha256 = image.sha256();
    out.objects.reserve(inputs.size());
    std::set<std::string> ids;
    for (auto& input : inputs) {
        need(ids.insert(input.id).second, "duplicate input ID");
        std::ranges::sort(input.map_lines);
        need(std::adjacent_find(input.map_lines.begin(), input.map_lines.end()) == input.map_lines.end(),
             "The same MAP line was selected more than once");
        out.objects.push_back({std::move(input), {}, {}});
        out.objects.back().sections.resize(out.objects.back().input.object.sections().size());
    }
    std::size_t work = 0;
    const auto checkpoint = [&] {
        detail::task_checkpoint(control);
        limit(++work <= bounds.work, "placement/index work limit exceeded");
    };
    std::map<std::size_t, std::size_t> line_index, claims;
    std::map<std::uint32_t, std::size_t> named_points;
    std::map<std::string_view, std::vector<std::size_t>> origins, global_map;
    for (std::size_t m = 0; m < map.symbols().size(); ++m) {
        checkpoint();
        const auto& s = map.symbols()[m];
        line_index.emplace(s.line, m);
        if (mapped.symbols[m].rva)
            named_points.emplace(*mapped.symbols[m].rva, m);
        if (!s.local && mapped.symbols[m].rva)
            global_map[s.name].push_back(m);
    }
    for (std::size_t i = 0; i < out.objects.size(); ++i) {
        checkpoint();
        const auto& input = out.objects[i].input;
        if (input.map_lines.empty())
            origins[input.map_object].push_back(i);
        for (const auto line : input.map_lines) {
            checkpoint();
            const auto at = line_index.find(line);
            need(at != line_index.end() && map.symbols()[at->second].object == input.map_object,
                 "the supplied line does not give the requested MAP origin");
            need(claims.emplace(line, i).second, "MAP line claimed by multiple inputs");
        }
    }
    using Key = std::pair<std::string_view, bool>;
    std::vector<std::map<Key, std::vector<std::size_t>>> object_symbols(out.objects.size());
    for (std::size_t i = 0; i < out.objects.size(); ++i) {
        const auto& object = out.objects[i].input.object;
        for (std::size_t s = 0; s < object.symbols().size(); ++s) {
            checkpoint();
            const auto& symbol = object.symbols()[s];
            if (anchor_symbol(symbol, object))
                object_symbols[i][{symbol.name, symbol.storage_class == 3}].push_back(s);
        }
    }
    std::set<std::pair<std::size_t, std::size_t>> anchored_symbols;
    for (std::size_t m = 0; m < map.symbols().size(); ++m) {
        checkpoint();
        const auto& raw = map.symbols()[m];
        if (!mapped.symbols[m].rva)
            continue;
        std::vector<std::size_t> owners;
        if (const auto at = claims.find(raw.line); at != claims.end())
            owners.push_back(at->second);
        else if (const auto origin_at = origins.find(raw.object); origin_at != origins.end())
            owners = origin_at->second;
        for (const auto i : owners) {
            checkpoint();
            const auto at = object_symbols[i].find({raw.name, raw.local});
            if (at == object_symbols[i].end())
                continue;
            for (const auto s : at->second) {
                checkpoint();
                const auto& symbol = out.objects[i].input.object.symbols()[s];
                auto& placed = out.objects[i].sections[*symbol.section];
                if (owners.size() != 1 || at->second.size() != 1 || *mapped.symbols[m].rva < symbol.value) {
                    placed.state = LinkSectionState::Ambiguous;
                    continue;
                }
                if (!anchored_symbols.emplace(i, s).second)
                    placed.state = LinkSectionState::Ambiguous;
                const auto rva = *mapped.symbols[m].rva - symbol.value;
                if (placed.rva && *placed.rva != rva)
                    placed.state = LinkSectionState::Ambiguous;
                if (!placed.rva)
                    placed.rva = rva;
                placed.anchors.push_back({s, m});
            }
        }
    }
    // A section the MAP doesn't list (exception tables, statics) can still be placed from
    // the fields that name it: each field in a placed section says where its target ended
    // up. All of them must agree, and the section's bytes must be there. Placed sections
    // lend their fields in turn, so exception stubs place the tables they point at.
    // Reserved storage has no bytes to check, and stays not proved.
    for (std::size_t i = 0; i < out.objects.size(); ++i) {
        auto& result = out.objects[i];
        const auto& object = result.input.object;
        // A public name the MAP lists places its section, or says it went elsewhere.
        std::set<std::size_t> refused;
        for (const auto& symbol : object.symbols())
            if (anchor_symbol(symbol, object) && symbol.storage_class == 2 && global_map.contains(symbol.name))
                refused.insert(*symbol.section);
        for (bool restart = true; restart;) {
            restart = false;
            for (auto& p : result.sections)
                if (p.field_placement == LinkFieldPlacement::Placed) {
                    p.field_placement = LinkFieldPlacement::None;
                    p.rva.reset();
                }
            const auto votes = [&] {
                std::map<std::size_t, std::set<std::uint32_t>> found;
                for (std::size_t s = 0; s < object.sections().size(); ++s) {
                    const auto& source = object.sections()[s];
                    const auto& p = result.sections[s];
                    if (!candidate(p) || source.storage == Storage::Metadata || source.storage == Storage::Bss)
                        continue;
                    const auto file = image.file_offset(Rva{*p.rva}, source.size);
                    if (!file)
                        continue;
                    for (const auto& field : source.relocations) {
                        checkpoint();
                        if (!field.executable() || field.width != 4 || field.target >= object.symbols().size())
                            continue;
                        const auto& target = object.symbols()[field.target];
                        if (target.weak || target.location != Location::Defined || !target.section)
                            continue;
                        const auto selection = object.sections()[*target.section].selection;
                        // The MAP says which public COMDAT copy survived; this field doesn't.
                        if (target.storage_class == 2 &&
                            (selection == 2 || selection == 3 || selection == 4 || selection == 6))
                            continue;
                        std::int64_t value = word(image, *file + field.offset);
                        if (field.raw_type == 20)
                            value += std::int64_t{image.image_base()} + *p.rva + field.offset + 4;
                        value -= std::int64_t{image.image_base()} + field.addend + target.value;
                        found[*target.section].insert(value < 0 || value > UINT32_MAX
                                                          ? UINT32_MAX
                                                          : static_cast<std::uint32_t>(value));
                    }
                }
                return found;
            };
            for (bool grew = true; grew && !restart;) {
                grew = false;
                for (const auto& [s, addresses] : votes()) {
                    auto& p = result.sections[s];
                    const auto& source = object.sections()[s];
                    if (p.rva || p.state != LinkSectionState::Unplaced || refused.contains(s) ||
                        source.storage == Storage::Metadata || source.storage == Storage::Bss)
                        continue;
                    if (addresses.size() != 1) {
                        p.state = LinkSectionState::Ambiguous;
                        p.field_placement = LinkFieldPlacement::Disagree;
                        ++out.field_placement_disagreed;
                        refused.insert(s);
                        restart = true;
                        break;
                    }
                    const auto rva = *addresses.begin();
                    const auto file = image.file_offset(Rva{rva}, source.size);
                    bool same = file.has_value();
                    if (same) {
                        const auto bytes = object.bytes(source);
                        std::vector<bool> relocated(bytes.size(), false);
                        for (const auto& field : source.relocations)
                            for (std::size_t n = field.offset; n < field.offset + field.width && n < bytes.size(); ++n)
                                relocated[n] = true;
                        for (std::size_t n = 0; same && n < bytes.size(); ++n) {
                            if (!(n & 65535))
                                detail::task_checkpoint(control);
                            same = relocated[n] || bytes[n] == std::byte{0} || bytes[n] == image.bytes()[*file + n];
                        }
                    }
                    if (!same) {
                        p.field_placement = LinkFieldPlacement::BytesDiffer;
                        ++out.field_placement_bytes_differ;
                        refused.insert(s);
                        restart = true;
                        break;
                    }
                    p.rva = rva;
                    p.field_placement = LinkFieldPlacement::Placed;
                    grew = true;
                }
            }
            // A section placed in an early round may hear a different address from a later one.
            if (!restart)
                for (const auto& [s, addresses] : votes()) {
                    auto& p = result.sections[s];
                    if (p.field_placement == LinkFieldPlacement::Placed && addresses.size() != 1) {
                        p.state = LinkSectionState::Ambiguous;
                        p.field_placement = LinkFieldPlacement::Disagree;
                        p.rva.reset();
                        ++out.field_placement_disagreed;
                        refused.insert(s);
                        restart = true;
                        break;
                    }
                }
        }
        for (const auto& p : result.sections)
            if (p.field_placement == LinkFieldPlacement::Placed)
                ++out.field_placed_sections;
    }
    struct Definition {
        std::size_t input, symbol;
    };
    std::map<std::string_view, std::vector<Definition>> absolute_definitions;
    for (std::size_t i = 0; i < out.objects.size(); ++i)
        for (std::size_t s = 0; s < out.objects[i].input.object.symbols().size(); ++s) {
            checkpoint();
            const auto& symbol = out.objects[i].input.object.symbols()[s];
            if (symbol.location == Location::Absolute && symbol.storage_class == 2 && !symbol.weak)
                absolute_definitions[symbol.name].push_back({i, s});
        }
    const auto resolve_plain = [&](std::size_t i, std::size_t s) -> Target {
        const auto& object = out.objects[i].input.object;
        const auto& target = object.symbols()[s];
        if (target.location == Location::Absolute)
            return {LinkFieldState::Matched, LinkTargetSource::ObjectAbsolute, target.value, {}, i, s};
        if (target.location == Location::Defined && target.section) {
            const auto& p = out.objects[i].sections[*target.section];
            // A COMDAT copy the MAP never places was discarded for another
            // input's copy (any, same size, exact match or largest). Only a
            // public name says which one; statics and no-duplicate COMDATs
            // stay unresolved.
            const auto selection = object.sections()[*target.section].selection;
            if (!p.rva && p.state == LinkSectionState::Unplaced && target.storage_class == 2 &&
                (selection == 2 || selection == 3 || selection == 4 || selection == 6)) {
                const auto m = global_map.find(target.name);
                if (m == global_map.end())
                    return {};
                if (m->second.size() != 1)
                    return {LinkFieldState::Ambiguous};
                const auto index = m->second.front();
                return {LinkFieldState::Matched, LinkTargetSource::SelectedComdat, map.symbols()[index].value,
                        index, {}, {}};
            }
            if (!candidate(p))
                return {p.state == LinkSectionState::Ambiguous ? LinkFieldState::Ambiguous
                                                               : LinkFieldState::Unresolved};
            const auto value = std::uint64_t{image.image_base()} + *p.rva + target.value;
            if (value > UINT32_MAX || std::uint64_t{*p.rva} + target.value > image.image_size())
                return {};
            return {LinkFieldState::Matched,
                    p.field_placement == LinkFieldPlacement::Placed ? LinkTargetSource::FieldPlaced
                                                                    : LinkTargetSource::SectionRelative,
                    static_cast<std::uint32_t>(value),
                    {},
                    i,
                    s};
        }
        if ((target.location != Location::Undefined && target.location != Location::Common) ||
            target.storage_class != 2)
            return {};
        const auto m = global_map.find(target.name);
        const auto a = absolute_definitions.find(target.name);
        if (m != global_map.end() && a != absolute_definitions.end())
            return {LinkFieldState::Ambiguous};
        if (m != global_map.end()) {
            if (m->second.size() != 1)
                return {LinkFieldState::Ambiguous};
            const auto index = m->second.front();
            return {LinkFieldState::Matched, LinkTargetSource::MapPublic, map.symbols()[index].value, index, {}, {}};
        }
        if (a != absolute_definitions.end()) {
            if (a->second.size() != 1)
                return {LinkFieldState::Ambiguous};
            const auto def = a->second.front();
            const auto value = out.objects[def.input].input.object.symbols()[def.symbol].value;
            return {LinkFieldState::Matched, LinkTargetSource::ProvidedAbsolute, value, {}, def.input, def.symbol};
        }
        return {};
    };
    const auto resolve = [&](std::size_t i, std::size_t s) -> Target {
        const auto& object = out.objects[i].input.object;
        need(s < object.symbols().size(), "relocation target index is invalid");
        const auto& target = object.symbols()[s];
        if (!target.weak)
            return resolve_plain(i, s);
        // MS LINK lists a weak external under its own name when the link bound
        // it; without that line the field takes the address of its default.
        std::optional<Target> named, fallback;
        if (const auto m = global_map.find(target.name); m != global_map.end()) {
            if (m->second.size() != 1)
                return {LinkFieldState::Ambiguous};
            const auto index = m->second.front();
            named = Target{LinkFieldState::Matched, LinkTargetSource::MapPublic, map.symbols()[index].value, index, {}, {}};
        }
        const auto f = target.weak->fallback;
        if (f < object.symbols().size() && f != s && !object.symbols()[f].weak) {
            auto value = resolve_plain(i, f);
            if (value.state == LinkFieldState::Matched) {
                value.source = LinkTargetSource::WeakDefault;
                fallback = value;
            }
        }
        if (named && fallback && named->value != fallback->value)
            return {LinkFieldState::Mismatch, LinkTargetSource::MapPublic, named->value, named->map, {}, {}};
        if (named)
            return *named;
        if (fallback)
            return *fallback;
        return {LinkFieldState::WeakUnsupported};
    };
    std::optional<LinkThunkImage> thunk_reader;
    std::map<std::pair<std::uint32_t, std::uint32_t>, LinkThunkEquivalence> thunk_cache;
    const auto charge_memory = [&](std::uint64_t bytes) {
        limit(bytes <= bounds.retained_bytes - memory, "thunk data budget exceeded");
        memory += bytes;
    };
    const auto thunk_for = [&](std::uint32_t actual, std::uint32_t expected) {
        const auto key = std::pair{actual, expected};
        if (const auto found = thunk_cache.find(key); found != thunk_cache.end())
            return found->second;
        if (!thunk_reader) {
            LinkThunkLimits limits;
            limits.input_bytes = std::max(limits.input_bytes, image.bytes().size());
            // The thunk reader keeps one image's import metadata, at most 1 GiB; an unbounded budget must not wrap.
            constexpr std::uint64_t thunk_ceiling = 1024ull * 1024 * 1024;
            const std::uint64_t room = bounds.retained_bytes - memory;
            limits.retained_bytes = static_cast<std::size_t>(
                room >= thunk_ceiling ? thunk_ceiling : std::min(thunk_ceiling, 2ull * image.bytes().size() + room));
            thunk_reader = capture_link_thunks(image, limits, control);
            charge_memory(thunk_reader->retained_bytes() - image.bytes().size());
        }
        const auto proof = thunk_reader->compare(actual, expected, control);
        for (std::size_t n = 0; n < proof.actual().steps.size() + proof.expected().steps.size() + 1; ++n)
            checkpoint();
        charge_memory(proof.retained_bytes() + 128);
        thunk_cache.emplace(key, proof);
        return proof;
    };
    const auto function_target = [&](std::size_t input, const Relocation& field, const Target& target,
                                     Storage source_kind) {
        const auto& object = out.objects[input].input.object;
        const auto& symbol = object.symbols()[field.target];
        if (field.addend || symbol.weak || symbol.name.starts_with("__real@") || symbol.name.starts_with("??_C@"))
            return false;
        if (symbol.location == Location::Defined && symbol.section)
            return symbol.function() && object.sections()[*symbol.section].storage == Storage::Code;
        return symbol.location == Location::Undefined && symbol.storage_class == 2 && target.map &&
               map.symbols()[*target.map].function &&
               (symbol.function() || (field.raw_type == 20 && source_kind == Storage::Code));
    };
    std::vector<std::pair<std::uint64_t, std::uint64_t>> initialized, reserved;
    for (std::size_t i = 0; i < out.objects.size(); ++i) {
        auto& result = out.objects[i];
        const auto& object = result.input.object;
        std::size_t reserve_fields = 0;
        for (const auto& section : object.sections()) {
            checkpoint();
            if (section.storage != Storage::Metadata)
                reserve_fields += section.relocations.size();
        }
        result.fields.reserve(reserve_fields);
        for (std::size_t s = 0; s < object.sections().size(); ++s) {
            checkpoint();
            const auto& source = object.sections()[s];
            auto& p = result.sections[s];
            if (source.storage == Storage::Metadata) {
                p.state = LinkSectionState::Metadata;
                ++out.metadata_sections;
                continue;
            }
            p.field_begin = result.fields.size();
            p.field_count = source.relocations.size();
            const auto finish = [&] {
                if (p.state == LinkSectionState::Consistent) {
                    ++out.consistent_sections;
                    initialized.emplace_back(*p.rva, std::uint64_t{*p.rva} + source.size);
                } else if (p.state == LinkSectionState::ReservedConsistent) {
                    ++out.reserved_sections;
                    reserved.emplace_back(*p.rva, std::uint64_t{*p.rva} + source.size);
                } else if (p.state == LinkSectionState::Mismatch)
                    ++out.mismatched_sections;
                else if (p.state == LinkSectionState::Ambiguous)
                    ++out.ambiguous_sections;
                else if (p.state == LinkSectionState::Unplaced)
                    ++out.unplaced_sections;
                else
                    ++out.partial_sections;
            };
            if (!candidate(p)) {
                for (std::size_t r = 0; r < source.relocations.size(); ++r) {
                    checkpoint();
                    if (source.relocations[r].raw_type == 0)
                        continue;
                    result.fields.push_back({s, r,
                                             p.state == LinkSectionState::Ambiguous ? LinkFieldState::Ambiguous
                                                                                    : LinkFieldState::Unplaced});
                    ++out.unresolved_fields;
                }
                p.field_count = result.fields.size() - p.field_begin;
                finish();
                continue;
            }
            if (std::uint64_t{*p.rva} + source.size > image.image_size()) {
                p.state = LinkSectionState::MissingBacking;
            }
            if (source.storage == Storage::Bss) {
                bool geometry = false, zero = true;
                for (const auto& region : image.sections()) {
                    checkpoint();
                    if (*p.rva >= region.rva &&
                        std::uint64_t{*p.rva} + source.size <=
                            std::uint64_t{region.rva} + std::max(region.raw_size, region.virtual_size)) {
                        geometry = true;
                        const auto end =
                            std::min(std::uint64_t{*p.rva} + source.size, std::uint64_t{region.rva} + region.raw_size);
                        for (std::uint64_t at = *p.rva; at < end; ++at) {
                            if (!(at & 65535))
                                detail::task_checkpoint(control);
                            if (image.bytes()[region.raw_offset + static_cast<std::size_t>(at - region.rva)] !=
                                std::byte{0})
                                zero = false;
                        }
                        break;
                    }
                }
                bool unknown = false;
                for (std::size_t r = 0; r < source.relocations.size(); ++r)
                    if (source.relocations[r].raw_type) {
                        checkpoint();
                        unknown = true;
                        result.fields.push_back({s, r, LinkFieldState::Unsupported});
                        ++out.unsupported_fields;
                    }
                p.field_count = result.fields.size() - p.field_begin;
                p.state = !geometry ? LinkSectionState::MissingBacking
                          : !zero   ? LinkSectionState::Mismatch
                          : unknown ? LinkSectionState::Partial
                                    : LinkSectionState::ReservedConsistent;
                finish();
                continue;
            }
            const auto file = image.file_offset(Rva{*p.rva}, source.size);
            if (!file)
                p.state = LinkSectionState::MissingBacking;
            std::vector<std::pair<std::uint32_t, std::uint32_t>> spans;
            std::vector<std::tuple<std::uint32_t, std::uint32_t, std::size_t>> ordered;
            std::vector<bool> overlaps(source.relocations.size(), false);
            bool partial = false, mismatch = false, overlap = false;
            for (std::size_t r = 0; r < source.relocations.size(); ++r) {
                const auto& field = source.relocations[r];
                if (field.raw_type && field.width) {
                    spans.emplace_back(field.offset, field.offset + field.width);
                    ordered.emplace_back(field.offset, field.offset + field.width, r);
                }
            }
            std::ranges::sort(spans);
            std::ranges::sort(ordered);
            std::uint32_t furthest = 0;
            std::size_t previous = 0;
            for (const auto& [begin, end, index] : ordered) {
                if (begin < furthest) {
                    overlap = true;
                    overlaps[index] = true;
                    overlaps[previous] = true;
                }
                if (end > furthest) {
                    furthest = end;
                    previous = index;
                }
            }
            for (std::size_t r = 0; r < source.relocations.size(); ++r) {
                checkpoint();
                const auto& field = source.relocations[r];
                if (!field.raw_type)
                    continue;
                LinkFieldProjection f;
                f.section = s;
                f.relocation = r;
                const auto at = std::uint64_t{*p.rva} + field.offset;
                if (at <= UINT32_MAX)
                    f.source_rva = static_cast<std::uint32_t>(at);
                if (file) {
                    f.file_offset = *file + field.offset;
                    if (field.width == 4)
                        f.actual = word(image, *f.file_offset);
                }
                if (!file) {
                    f.state = LinkFieldState::MissingBacking;
                    partial = true;
                } else if (overlaps[r]) {
                    f.state = LinkFieldState::Overlap;
                    partial = true;
                } else if (!field.executable() || field.width != 4) {
                    f.state = LinkFieldState::Unsupported;
                    partial = true;
                } else {
                    const auto target = resolve(i, field.target);
                    f.state = target.state;
                    f.target_source = target.source;
                    f.target_value = target.value;
                    f.target_map_symbol = target.map;
                    f.target_input = target.input;
                    f.target_symbol = target.symbol;
                    // The MAP and the weak external's default disagree on its address.
                    if (target.state == LinkFieldState::Mismatch)
                        mismatch = true;
                    if (target.value) {
                        std::int64_t expected = std::int64_t{*target.value} + field.addend;
                        if (field.raw_type == 20)
                            expected -= std::int64_t{image.image_base()} + *f.source_rva + 4;
                        f.expected = static_cast<std::uint32_t>(expected);
                        if (*f.expected != *f.actual) {
                            f.state = LinkFieldState::Mismatch;
                            if (function_target(i, field, target, source.storage)) {
                                const auto actual_va =
                                    field.raw_type == 20
                                        ? static_cast<std::uint32_t>(std::uint64_t{image.image_base()} + *f.source_rva +
                                                                     4 + *f.actual)
                                        : *f.actual;
                                const auto expected_va = *target.value;
                                if (actual_va >= image.image_base() && expected_va >= image.image_base() &&
                                    actual_va - image.image_base() < image.image_size() &&
                                    expected_va - image.image_base() < image.image_size()) {
                                    f.thunk =
                                        thunk_for(actual_va - image.image_base(), expected_va - image.image_base());
                                    if (f.thunk->equivalent()) {
                                        // A path is not permission to merge other named entries.
                                        const auto inspect = [&](const LinkThunkPath& path) {
                                            const auto point = [&](std::uint32_t rva) {
                                                if (rva == f.thunk->expected().start_rva)
                                                    return;
                                                if (const auto at = named_points.find(rva); at != named_points.end())
                                                    f.thunk_named_conflict = at->second;
                                            };
                                            point(path.start_rva);
                                            for (const auto& step : path.steps)
                                                point(step.source_rva);
                                            if (path.stop == ThunkStop::Body)
                                                point(path.terminal_rva);
                                        };
                                        inspect(f.thunk->actual());
                                        inspect(f.thunk->expected());
                                        if (!f.thunk_named_conflict)
                                            f.state = LinkFieldState::ThunkEquivalent;
                                    }
                                }
                            }
                            if (f.state == LinkFieldState::Mismatch)
                                mismatch = true;
                        }
                    } else
                        partial = true;
                }
                if (f.state == LinkFieldState::Matched)
                    ++out.matched_fields;
                else if (f.state == LinkFieldState::ThunkEquivalent)
                    ++out.thunk_fields;
                else if (f.state == LinkFieldState::Mismatch)
                    ++out.mismatched_fields;
                else if (f.state == LinkFieldState::Unsupported || f.state == LinkFieldState::Overlap)
                    ++out.unsupported_fields;
                else
                    ++out.unresolved_fields;
                result.fields.push_back(f);
            }
            p.field_count = result.fields.size() - p.field_begin;
            if (file) {
                const auto bytes = object.bytes(source);
                std::size_t span = 0;
                for (std::size_t at = 0; at < bytes.size(); ++at) {
                    if (!(at & 65535))
                        detail::task_progress(control, "linked-object-literals", at, bytes.size());
                    while (span < spans.size() && spans[span].second <= at)
                        ++span;
                    if (span < spans.size() && spans[span].first <= at) {
                        ++p.relocated_bytes;
                        continue;
                    }
                    if (bytes[at] == image.bytes()[*file + at])
                        ++p.literal_equal;
                    else
                        ++p.literal_different;
                }
                p.state = (p.literal_different || mismatch) ? LinkSectionState::Mismatch
                          : (partial || overlap)            ? LinkSectionState::Partial
                                                            : LinkSectionState::Consistent;
            }
            finish();
        }
        detail::task_progress(control, "linked-object-complete", i + 1, out.objects.size());
    }
    out.consistent_initialized_bytes = union_bytes(std::move(initialized));
    out.consistent_reserved_bytes = union_bytes(std::move(reserved));
    return out;
}
} // namespace diffzilla::diff
