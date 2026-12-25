#include "diffzilla/diff_records.hpp"
#include "diffzilla/toolchain_profile.hpp"
#include "diff_storage_ranges.hpp"
#include <algorithm>
#include <limits>
namespace diffzilla::diff
{
struct DataRecordScopeData {
    SymbolInput allocation;
    std::string profile, explanation;
    std::optional<GeneratedKind> kind;
    std::optional<std::uint32_t> fixed_size;
    std::optional<std::uint64_t> type_size;
    std::size_t retained_bytes = 0;
    RecordScopeState state = RecordScopeState::EvidenceIncomplete;
    std::uint64_t comparison_size = 0;
};
namespace
{
constexpr std::size_t input_limit = 64 * 1024 * 1024, retained_limit = 96 * 1024 * 1024;
bool scoped_type_name(std::string_view name)
{
    if (name.empty())
        return false;
    bool initial = true;
    for (const auto ch : name) {
        if (ch == '@') {
            if (initial)
                return false;
            initial = true;
            continue;
        }
        const bool letter = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || ch == '_';
        if (!letter && (initial || ch < '0' || ch > '9'))
            return false;
        initial = false;
    }
    return !initial;
}
bool fixed_record_name(std::string_view name, GeneratedKind kind)
{
    auto rest = name.substr(5);
    if (kind == GeneratedKind::RttiLocator) {
        if (!rest.ends_with("@@6B@"))
            return false;
        return scoped_type_name(rest.substr(0, rest.size() - 5));
    }
    if (!rest.ends_with("@@8"))
        return false;
    rest.remove_suffix(3);
    if (kind == GeneratedKind::RttiBase) {
        for (unsigned field = 0; field < 4; ++field) {
            if (rest.starts_with('?'))
                rest.remove_prefix(1);
            if (rest.empty())
                return false;
            if (rest.front() >= '0' && rest.front() <= '9')
                rest.remove_prefix(1);
            else {
                const auto end = rest.find('@');
                if (end == rest.npos || !end || end > 8)
                    return false;
                for (const auto digit : rest.substr(0, end))
                    if (digit < 'A' || digit > 'P')
                        return false;
                rest.remove_prefix(end + 1);
            }
        }
    }
    return scoped_type_name(rest);
}
std::size_t admit(const SymbolInput& input, const NativeTaskControl* control)
{
    if ((input.storage == Storage::Bss ? input.size > UINT32_MAX || !input.bytes.empty() : input.size > input_limit) ||
        input.bytes.size() > input.size || input.references.size() > 100000 || input.storage_ranges.size() > 65536 ||
        input.unreachable_filler.size() > 65536 || input.annotations.size() > 1024 || input.diagnostics.size() > 1024 ||
        input.name.size() > 4096 || input.size > UINT64_MAX - input.address)
        throw ValidationError("Data record scope input budget or geometry exceeded");
    std::size_t retained = sizeof(DataRecordScopeData) + input.bytes.size() + 1024;
    const auto charge = [&](std::size_t n) {
        if (n > retained_limit - retained)
            throw ValidationError("The data record view exceeded its memory limit");
        retained += n;
    };
    charge(input.name.size() + 128);
    charge(input.references.size() * sizeof(Reference));
    charge((input.storage_ranges.size() + input.unreachable_filler.size()) * sizeof(StorageRange));
    std::shared_ptr<const std::vector<StableId>> last_statics; // References share the list.
    for (const auto& field : input.references) {
        detail::task_checkpoint(control);
        if (field.target_name.size() > 1024 * 1024 || field.native_id.size() > 4096 ||
            field.native_target.size() > 4096 || (field.target_value_hash && field.target_value_hash->size() > 1024) ||
            field.offset > input.size || field.width > input.size - field.offset)
            throw ValidationError("Data record scope reference budget or geometry exceeded");
        if (field.weak_target && field.weak_target->fallback_name.size() > 1024 * 1024)
            throw ValidationError("Data record scope weak fallback-name limit exceeded");
        charge(field.weak_target ? field.weak_target->fallback_name.size() : 0);
        charge(field.link_alias_default.size() + field.link_alias_module.size() + field.recorded_alias.size());
        if (field.other_statics && field.other_statics != last_statics)
            for (const auto& id : *field.other_statics) charge(sizeof(StableId) + id.size());
        last_statics = field.other_statics;
        charge(field.unproved_static.size());
        charge(field.target_name.size() + field.native_id.size() + field.native_target.size() +
               (field.target_value_hash ? field.target_value_hash->size() : 0) + 128);
    }
    for (const auto* values : {&input.annotations, &input.diagnostics})
        for (const auto& value : *values) {
            detail::task_checkpoint(control);
            if (value.size() > 4096)
                throw ValidationError("Data record scope explanation limit exceeded");
            charge(value.size() + sizeof(std::string));
        }
    for (const auto* id : {&input.native_symbol, &input.native_owner, &input.native_member, &input.native_emission,
                           &input.native_unit}) {
        if (id->size() > 4096)
            throw ValidationError("Data record scope identity limit exceeded");
        charge(id->size());
    }
    if (input.debug_type) {
        const auto& type = *input.debug_type;
        if (type.fields.size() > 4096 || type.nested_fields.size() > 4096 || type.type_name.size() > 4096 ||
            type.layout_diagnostic.size() > 4096 || type.nested_layout_diagnostic.size() > 4096)
            throw ValidationError("The limit for type information in the Data view was exceeded");
        charge(sizeof(DebugDataType) * 2 +
               8 * (type.type_name.size() + type.layout_diagnostic.size() + type.nested_layout_diagnostic.size()));
        for (const auto* fields : {&type.fields, &type.nested_fields})
            for (const auto& field : *fields) {
                detail::task_checkpoint(control);
                if (field.name.size() > 4096 || field.type_name.size() > 4096 || !type.size ||
                    field.offset > *type.size || (field.size && *field.size > *type.size - field.offset))
                    throw ValidationError("Data scope type-member geometry or budget exceeded");
                charge(sizeof(DebugField) * 2 + 8 * (field.name.size() + field.type_name.size()));
            }
    }
    return retained;
}
bool data_storage(const SymbolInput& input, const NativeTaskControl* control)
{
    if (!input.unreachable_filler.empty())
        return false;
    if (input.storage == Storage::Data || input.storage == Storage::ReadOnlyData)
        return input.storage_ranges.empty();
    if (input.storage != Storage::Code || input.storage_ranges.empty())
        return false;
    const auto ranges = storage_detail::validated_storage_ranges(input, control);
    std::uint64_t next = 0;
    for (const auto& range : ranges) {
        if (range.offset != next || range.kind != StorageRangeKind::Data)
            return false;
        next += range.size;
    }
    return next == input.size;
}
SymbolInput slice(const DataRecordScopeData& data, std::uint64_t offset, std::uint64_t size, bool record,
                  const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    const auto& source = data.allocation;
    SymbolInput result;
    result.name = record ? source.name : source.name + " [unclassified allocation tail]";
    if (record) {
        result.native_symbol = source.native_symbol;
        result.native_member = source.native_member;
        result.native_emission = source.native_emission;
        result.repeated_base_flag = source.repeated_base_flag;
    }
    result.native_owner = source.native_owner;
    result.native_unit = source.native_unit;
    result.storage = source.storage;
    result.address = source.address + offset;
    result.size = size;
    result.extent_source =
        record ? (data.state == RecordScopeState::Typed ? ExtentSource::DebugType : ExtentSource::ProfileRecord)
               : ExtentSource::Inferred;
    if (record && source.debug_type && source.debug_type->size == size)
        result.debug_type = source.debug_type;
    result.pending_masks = source.pending_masks;
    result.section_name = source.section_name;
    result.grouped_sections_reviewed = source.grouped_sections_reviewed;
    result.diagnostics = source.diagnostics;
    result.annotations = source.annotations;
    result.stale_replica_reason = source.stale_replica_reason;
    result.pairing_rule = source.pairing_rule;
    const auto available =
        offset < source.bytes.size() ? std::min<std::uint64_t>(size, source.bytes.size() - offset) : 0;
    if (available)
        result.bytes.assign(source.bytes.begin() + offset, source.bytes.begin() + offset + available);
    result.references.reserve(static_cast<std::size_t>(std::ranges::count_if(
        source.references, [&](const auto& field) { return field.offset >= offset && field.offset < offset + size; })));
    for (const auto& field : source.references) {
        detail::task_checkpoint(control);
        if (field.offset < offset || field.offset >= offset + size)
            continue;
        if (field.width > offset + size - field.offset)
            throw ValidationError("Data record projection crosses a reference field");
        auto copied = field;
        copied.offset -= static_cast<std::uint32_t>(offset);
        if (copied.local_target_offset) {
            if (*copied.local_target_offset < offset || *copied.local_target_offset >= offset + size)
                copied.local_target_offset.reset();
            else
                *copied.local_target_offset -= static_cast<std::uint32_t>(offset);
        }
        result.references.push_back(std::move(copied));
    }
    for (const auto& range : source.storage_ranges) {
        detail::task_checkpoint(control);
        const auto begin = std::max<std::uint64_t>(range.offset, offset),
                   end = std::min<std::uint64_t>(std::uint64_t(range.offset) + range.size, offset + size);
        if (begin < end)
            result.storage_ranges.push_back(
                {static_cast<std::uint32_t>(begin - offset), static_cast<std::uint32_t>(end - begin), range.kind});
    }
    for (const auto& range : source.unreachable_filler) {
        detail::task_checkpoint(control);
        const auto begin = std::max<std::uint64_t>(range.offset, offset),
                   end = std::min<std::uint64_t>(std::uint64_t(range.offset) + range.size, offset + size);
        if (begin < end)
            result.unreachable_filler.push_back(
                {static_cast<std::uint32_t>(begin - offset), static_cast<std::uint32_t>(end - begin)});
    }
    if (result.annotations.size() < 1024)
        result.annotations.push_back(
            record ? data.explanation
                   : "Unclassified bytes outside the logical data object. They are not treated "
                     "as padding or as another symbol");
    detail::task_checkpoint(control);
    return result;
}
} // namespace
std::string_view record_scope_state_name(RecordScopeState state) noexcept
{
    switch (state) {
    case RecordScopeState::Typed:
        return "codeview-object";
    case RecordScopeState::Untyped:
        return "untyped-allocation";
    case RecordScopeState::Profile:
        return "profile-record";
    case RecordScopeState::Declared:
        return "declared-extent";
    case RecordScopeState::EvidenceIncomplete:
        return "evidence-incomplete";
    case RecordScopeState::BoundaryConflict:
        return "boundary-conflict";
    case RecordScopeState::UnsupportedStorage:
        return "unsupported-storage";
    }
    return "unknown";
}
const SymbolInput& DataRecordScope::allocation() const noexcept { return data_->allocation; }
std::string_view DataRecordScope::profile() const noexcept { return data_->profile; }
std::optional<GeneratedKind> DataRecordScope::kind() const noexcept { return data_->kind; }
std::optional<std::uint32_t> DataRecordScope::fixed_size() const noexcept { return data_->fixed_size; }
std::optional<std::uint64_t> DataRecordScope::declared_type_size() const noexcept { return data_->type_size; }
ExtentSource DataRecordScope::comparison_source() const noexcept
{
    return data_->state == RecordScopeState::Typed     ? ExtentSource::DebugType
           : data_->state == RecordScopeState::Profile ? ExtentSource::ProfileRecord
                                                       : data_->allocation.extent_source;
}
RecordScopeState DataRecordScope::state() const noexcept { return data_->state; }
std::size_t DataRecordScope::retained_bytes() const noexcept { return data_->retained_bytes; }
std::uint64_t DataRecordScope::comparison_size() const noexcept { return data_->comparison_size; }
std::uint64_t DataRecordScope::trailing_size() const noexcept
{
    return (data_->state == RecordScopeState::Profile || data_->state == RecordScopeState::Typed)
               ? data_->allocation.size - data_->comparison_size
               : 0;
}
std::string_view DataRecordScope::explanation() const noexcept { return data_->explanation; }
SymbolInput DataRecordScope::record_input(const NativeTaskControl* control) const
{
    if (data_->state == RecordScopeState::Profile || data_->state == RecordScopeState::Typed)
        return slice(*data_, 0, data_->comparison_size, true, control);
    detail::task_checkpoint(control);
    auto result = data_->allocation;
    if (result.annotations.size() < 1024)
        result.annotations.push_back(data_->explanation);
    detail::task_checkpoint(control);
    return result;
}
std::optional<SymbolInput> DataRecordScope::trailing_input(const NativeTaskControl* control) const
{
    detail::task_checkpoint(control);
    if (!trailing_size())
        return {};
    return slice(*data_, data_->comparison_size, trailing_size(), false, control);
}
namespace
{
std::optional<GeneratedSymbolHint> record_hint(std::string_view name, std::string_view profile)
{
    const auto hint = inspect_generated_symbol(name, profile);
    if (!hint || !hint->record_bytes || !toolchain_profile(profile).fixed_rtti_records ||
        !fixed_record_name(name, hint->kind))
        return {};
    return hint;
}
std::shared_ptr<const DataRecordScopeData> capture_scope(const SymbolInput& input, std::string_view profile,
                                                         std::optional<GeneratedSymbolHint> hint,
                                                         const NativeTaskControl* control, bool rebuilt_type = false)
{
    if (profile.size() > 64)
        throw ValidationError("Data scope profile-name limit exceeded");
    const auto retained = admit(input, control);
    auto data = std::make_shared<DataRecordScopeData>();
    data->allocation = input;
    data->profile = profile;
    data->retained_bytes = retained;
    if (hint) {
        data->kind = hint->kind;
        data->fixed_size = *hint->record_bytes;
    }
    if (rebuilt_type)
        data->type_size = input.debug_type->size;
    data->comparison_size = input.size;
    detail::task_progress(control, "data-record-captured", 1, 1);
    // From here on all source reads use the sealed copy, including after callbacks.
    const auto& captured = data->allocation;
    if (rebuilt_type) {
        const auto size = *data->type_size;
        const bool storage =
            data_storage(captured, control) || (captured.storage == Storage::Bss && captured.bytes.empty() &&
                                                captured.storage_ranges.empty() && captured.unreachable_filler.empty());
        if (!storage) {
            data->state = RecordScopeState::UnsupportedStorage;
            data->explanation = "CodeView object extent requires ordinary data or BSS storage; allocation retained";
        } else if (size > captured.size) {
            data->state = RecordScopeState::BoundaryConflict;
            data->explanation = "CodeView object extent crosses the allocation boundary; no bytes were removed";
        } else if (!captured.diagnostics.empty()) {
            data->state = RecordScopeState::EvidenceIncomplete;
            data->explanation = "Diagnostics from reading the input prevent adopting the CodeView object extent; allocation retained";
        } else if (std::ranges::any_of(captured.references, [&](const auto& field) {
                       return !field.width || (field.offset < size && field.width > size - field.offset);
                   })) {
            data->state = RecordScopeState::BoundaryConflict;
            data->explanation =
                "A reference read from the input crosses the CodeView object boundary; all fields and decisions retained";
        } else {
            data->state = RecordScopeState::Typed;
            data->comparison_size = size;
            data->explanation = "Rebuilt CodeView declaration occupies " + std::to_string(size) +
                                " bytes; allocation " + std::to_string(captured.size) + " bytes retained with " +
                                std::to_string(captured.size - size) +
                                " unclassified trailing bytes. This does not confirm original ownership or padding";
        }
        if ((data->state == RecordScopeState::BoundaryConflict ||
             data->state == RecordScopeState::UnsupportedStorage) &&
            data->allocation.diagnostics.empty())
            data->allocation.diagnostics.push_back(data->explanation);
        detail::task_checkpoint(control);
        return data;
    }
    if (!hint) {
        data->state = RecordScopeState::Untyped;
        data->explanation = "No separate logical boundary confirmed on this side; the extent read from the input is unchanged";
        return data;
    }
    const auto fixed = *data->fixed_size;
    if (!data_storage(captured, control)) {
        data->state = RecordScopeState::UnsupportedStorage;
        data->explanation = "Fixed RTTI record requires initialized data; storage and extent read from the input are unchanged";
    } else if (stated_extent(captured.extent_source) &&
               captured.extent_source != ExtentSource::CoffDataAllocation) {
        data->state = RecordScopeState::Declared;
        data->explanation = "Stated input extent of " + std::to_string(captured.size) +
                            " bytes takes priority over the " + std::to_string(fixed) +
                            "-byte profile RTTI record; no bytes were removed";
    } else if (captured.size < fixed) {
        data->state = RecordScopeState::BoundaryConflict;
        data->explanation = "Fixed RTTI record crosses the allocation boundary or next symbol; no bytes were removed";
    } else if (!captured.diagnostics.empty()) {
        data->state = RecordScopeState::EvidenceIncomplete;
        data->explanation =
            "Diagnostics from reading the input prevent adopting the fixed RTTI record boundary; no bytes were removed";
    } else {
        const bool crossing = std::ranges::any_of(captured.references, [&](const auto& field) {
            return !field.width || (field.offset < fixed && field.width > fixed - field.offset);
        });
        if (crossing) {
            data->state = RecordScopeState::BoundaryConflict;
            data->explanation =
                "A reference read from the input crosses the fixed RTTI record boundary; numeric rejections are preserved";
        } else {
            data->state = RecordScopeState::Profile;
            data->comparison_size = fixed;
            data->explanation = "Fixed " + std::to_string(fixed) + "-byte RTTI record from profile " + data->profile +
                                "; allocation " + std::to_string(captured.size) + " bytes retained, including " +
                                std::to_string(captured.size - fixed) + " unclassified trailing bytes";
        }
    }
    detail::task_checkpoint(control);
    return data;
}
} // namespace
std::optional<DataRecordScope> capture_data_record_scope(const SymbolInput& input, std::string_view profile,
                                                         const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    if (input.lead) return {};
    const auto hint = record_hint(input.name, profile);
    if (!hint)
        return {};
    return DataRecordScope{capture_scope(input, profile, hint, control)};
}
std::optional<DataRecordPair> DataRecordPair::capture(const SymbolInput& target, const SymbolInput& base,
                                                      std::string_view profile, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    return capture(target, base, profile, std::string_view{}, control);
}
std::optional<DataRecordPair> DataRecordPair::capture(const SymbolInput& target, const SymbolInput& base,
                                                      std::string_view original_profile,
                                                      std::string_view rebuilt_profile,
                                                      const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    const auto left = record_hint(target.name, original_profile), right = record_hint(base.name, rebuilt_profile);
    const bool typed = base.extent_source == ExtentSource::CoffDataAllocation && base.debug_type &&
                       base.debug_type->size && *base.debug_type->size > 0;
    if (!left && !right && !typed)
        return {};
    const auto left_bytes = admit(target, control), right_bytes = admit(base, control);
    if (left_bytes > retained_limit - right_bytes)
        throw ValidationError("Paired data record retention limit exceeded");
    NativeTaskControl silent;
    if (control)
        silent.stop_token = control->stop_token;
    auto captured_left = capture_scope(target, original_profile, left, &silent);
    auto captured_right = capture_scope(base, rebuilt_profile, right, &silent, typed);
    DataRecordPair pair{DataRecordScope{std::move(captured_left)}, DataRecordScope{std::move(captured_right)}};
    detail::task_progress(control, "data-record-pair-captured", 1, 1);
    return pair;
}
DataRecordComparison compare_data_record_pair(const DataRecordPair& pair, CompareOptions options,
                                              const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    auto allocation_options = options;
    allocation_options.analyze_data_padding = false;
    auto allocation = compare(pair.target().allocation(), pair.base().allocation(), allocation_options, control);
    auto target = pair.target().record_input(control), base = pair.base().record_input(control);
    const auto record_options = slice_comparison_options(options, {0, target.size}, {0, base.size}, control);
    auto record = compare(target, base, record_options, control);
    std::optional<Result> trailing;
    if (pair.target().trailing_size() || pair.base().trailing_size()) {
        auto left = pair.target().trailing_input(control), right = pair.base().trailing_input(control);
        const auto empty = [](const DataRecordScope& scope) {
            SymbolInput out;
            out.storage = scope.allocation().storage;
            out.extent_source = ExtentSource::Inferred;
            out.address = scope.allocation().address + scope.comparison_size();
            out.pending_masks = scope.allocation().pending_masks;
            return out;
        };
        const auto left_empty = empty(pair.target()), right_empty = empty(pair.base());
        const auto& a = left ? *left : left_empty;
        const auto& b = right ? *right : right_empty;
        auto tail_options = slice_comparison_options(options, {pair.target().comparison_size(), a.size},
                                                     {pair.base().comparison_size(), b.size}, control);
        tail_options.analyze_data_padding = false;
        trailing = compare(a, b, tail_options, control);
        trailing->annotations.push_back({
            "Unclassified allocation context only; no logical definition or padding extent is confirmed"});
    }
    detail::task_checkpoint(control);
    return {pair, std::move(allocation), std::move(record), std::move(trailing)};
}
} // namespace diffzilla::diff
