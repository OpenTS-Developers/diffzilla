#pragma once
#include "diffzilla/diff.hpp"
namespace diffzilla::diff
{
// Shared conservative charges for owned normalized inputs and options.
struct ImageInputCharge {
    std::size_t remaining, used = 0;
    bool add(std::size_t size, std::size_t count = 1)
    {
        if (count && size > remaining / count)
            return false;
        const auto n = size * count;
        remaining -= n;
        used += n;
        return true;
    }
    bool string(const std::string& value) { return add(value.capacity() + 1); }
    bool options(const CompareOptions& value)
    {
        return add(sizeof(CompareOptions) + 512) && string(value.toolchain) &&
               add(value.target_masks.capacity(), sizeof(MaskSpan)) &&
               add(value.base_masks.capacity(), sizeof(MaskSpan));
    }
    bool input(const SymbolInput& input)
    {
        if (!add(sizeof(SymbolInput)) || !add(input.bytes.capacity(), sizeof(std::byte)) ||
            !add(input.references.capacity(), sizeof(Reference)) ||
            !add(input.storage_ranges.capacity(), sizeof(StorageRange)) ||
            !add(input.unreachable_filler.capacity(), sizeof(FillerRange)) ||
            !add(input.diagnostics.capacity(), sizeof(std::string)) ||
            !add(input.annotations.capacity(), sizeof(std::string)))
            return false;
        for (const auto* value : {&input.name, &input.native_symbol, &input.native_owner, &input.native_member,
                                  &input.native_emission, &input.native_unit, &input.section_name, &input.stale_replica_reason})
            if (!string(*value))
                return false;
        std::shared_ptr<const std::vector<StableId>> last_statics;
        for (const auto& ref : input.references) {
            for (const auto* value :
                 {&ref.target_name, &ref.native_id, &ref.native_target, &ref.native_ordinary_override})
                if (!string(*value))
                    return false;
            if (ref.target_value_hash && !string(*ref.target_value_hash))
                return false;
            if (ref.target_data && !string(*ref.target_data))
                return false;
            if (ref.target_view_owner && !string(*ref.target_view_owner))
                return false;
            if (!add(ref.target_data_relocated.capacity(), sizeof(ref.target_data_relocated.front())))
                return false;
            if (ref.weak_target && !string(ref.weak_target->fallback_name))
                return false;
            if (!ref.link_alias_default.empty() && (!string(ref.link_alias_default) || !string(ref.link_alias_module)))
                return false;
            if (!ref.recorded_alias.empty() && !string(ref.recorded_alias))
                return false;
            if (!ref.unproved_static.empty() && !string(ref.unproved_static))
                return false;
            if (ref.other_statics && ref.other_statics != last_statics) { // References share the list.
                if (!add(ref.other_statics->capacity(), sizeof(StableId)))
                    return false;
                for (const auto& id : *ref.other_statics)
                    if (!string(id))
                        return false;
            }
            last_statics = ref.other_statics;
        }
        for (const auto* strings : {&input.annotations, &input.diagnostics})
            for (const auto& value : *strings)
                if (!string(value))
                    return false;
        if (input.debug_type) {
            const auto& type = *input.debug_type;
            for (const auto* value : {&type.type_name, &type.layout_diagnostic, &type.nested_layout_diagnostic})
                if (!string(*value))
                    return false;
            for (const auto* fields : {&type.fields, &type.nested_fields}) {
                if (!add(fields->capacity(), sizeof(DebugField)))
                    return false;
                for (const auto& field : *fields)
                    if (!string(field.name) || !string(field.type_name))
                        return false;
            }
        }
        return true;
    }
};
} // namespace diffzilla::diff
