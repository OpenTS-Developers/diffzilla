#include "symbol_lead.hpp"
#include "diff_unnamed_data.hpp"
#include "diff_repeated_bases.hpp"
#include "diffzilla/diff_object_settings.hpp"
#include "diff_incomplete_cause.hpp"
#include "diffzilla/diff_literals.hpp"
#include "diffzilla/diff_generated.hpp"
#include "diffzilla/toolchain_profile.hpp"
#include "compiler_fill.hpp"
#include "diff_project.hpp"
#include "diff_object_data.hpp"
#include "diff_code_labels.hpp"
#include "diff_project_bytes.hpp"
#include "fold_bytes.hpp"
#include "diff_literal_bytes.hpp"
#include "diff_project_weak.hpp"
#include "data_view.hpp"
#include "diff_replicated_object.hpp"
#include "diff_replica_routes.hpp"
#include "project_read_access.hpp"
#include "replicated_export_projection.hpp"
#include "switch_storage_v2.hpp"
#include "code_fields.hpp"
#include "named_index.hpp"
#include "image_table_leads.hpp"
#include "mapped_place.hpp"
#include "format_constants.hpp"
#include <sstream>
#include <charconv>

#include <algorithm>
#include <functional>
#include <map>
#include <unordered_map>
#include <set>
#include <typeindex>
#include <unordered_set>

namespace diffzilla::diff {
namespace {
template<class T> const T* find(const ProjectRecords<T>& records, std::string_view id)
{
    if (records.has_id_index()) return records.find_id(id);
    const auto at = std::ranges::find(records, id, &T::id);
    return at == records.end() ? nullptr : &*at;
}
// Rows of a retained view keep no ID index; the project's fixed index finds them instead of a scan.
template<class T> const T* find(const ProjectReadView& model, const ProjectRecords<T>& records, std::string_view id)
{
    if constexpr (name_indexed_by_id<T>)
        if (!records.has_id_index())
            if (const auto index = model.fixed_name_index()) return find_by_id(index.get(), records, id);
    return find(records, id);
}
Storage storage(SectionKind kind)
{
    switch (kind) {
    case SectionKind::Code: return Storage::Code;
    case SectionKind::ReadOnlyData: return Storage::ReadOnlyData;
    case SectionKind::Data: return Storage::Data;
    case SectionKind::Bss: return Storage::Bss;
    }
    throw ValidationError("Invalid diff storage kind");
}
// The original's storage of [begin, end): the mapping's kind, except that bytes wholly past their section's stored
// bytes (SizeOfRawData) are zero-filled at load, so they are uninitialized whatever the mapping records.
Storage original_storage(const PeImage& image, Storage recorded, std::uint64_t begin, std::uint64_t end)
{
    return recorded != Storage::Code && recorded != Storage::Bss && section_fill(image, begin, end) == SectionFill::ZeroFilled
        ? Storage::Bss : recorded;
}
// Says on the original side when the section header decided the storage, or could not.
void note_section_fill(SymbolInput& input, const PeImage& image, Storage recorded, std::uint64_t begin, std::uint64_t end,
                       bool mapped)
{
    if (recorded == Storage::Code) return;
    const auto fill = section_fill(image, begin, end);
    const std::string kind = recorded == Storage::Data ? "data" : recorded == Storage::ReadOnlyData ? "read-only data" : "BSS";
    if (fill == SectionFill::ZeroFilled && recorded != Storage::Bss)
        input.annotations.push_back("Past its section's stored bytes (SizeOfRawData): uninitialized in the original, so compared as BSS"
            + (mapped ? ". The mapping records " + kind + "; set the allocation's kind to BSS" : std::string{}));
    else if (fill == SectionFill::Both)
        input.annotations.push_back("Starts in its section's stored bytes and ends past them (SizeOfRawData): the header cannot "
            "tell initialized from uninitialized storage, so compared as " + kind
            + (mapped ? ", as the mapping records it" : ", as the section header gives it"));
}
}
std::string_view selection_id(const SymbolInput& input) noexcept
{
    return input.native_emission.empty() ? std::string_view(input.native_symbol) : std::string_view(input.native_emission);
}
std::string_view pair_id(const SymbolInput& input) noexcept
{
    return input.native_member.empty() ? std::string_view(input.native_symbol) : std::string_view(input.native_member);
}
bool restricted_alias(std::string_view name)
{
    return name.starts_with("__real@") || name.starts_with("??_C@")
        || name.starts_with("$SG") || name.starts_with("$T")
        || name.starts_with("??_G") || name.starts_with("??_E");
}
StableId reference_unit(const ProjectReadView& model, const SymbolInput& original)
{
    // A given unit is the project's own, so it needs no lookup through every unit.
    return original.native_unit.empty() && !original.native_owner.empty() ? symbol_unit(model, original) : original.native_unit;
}
StableId symbol_unit(const ProjectReadView& model, const SymbolInput& input)
{
    if (!input.native_unit.empty()) {
        const auto unit = resolve_comparison_unit(model, input.native_unit);
        if (unit.id != input.native_unit) throw ValidationError("Unknown comparison-unit ID");
        return unit.id;
    }
    const auto* owner = find(model, model.contributions(), input.native_owner);
    if (!owner) throw ValidationError("Missing mapped diff owner");
    return owner->module_id;
}
CompareOptions configured_options(const DiffConfiguration& configuration)
{
    const auto& p = configuration.preferences();
    CompareOptions result;
    result.criteria = {p.name, p.mapped_address, p.data_value, p.addend, p.storage, p.type, p.relax_externals};
    result.padding=parse_padding_policy(p.padding);
    return result;
}
std::optional<std::filesystem::path> configured_object_path(const ProjectReadView& model, std::string_view unit,
                                                            std::optional<std::filesystem::path> rebuilt_root)
{
    const auto resolved_settings=resolved_object_settings(model.diff_configuration(),model);
    const auto& object_settings=resolved_settings->units;
    const auto selected = resolve_comparison_unit(model, unit);
    const auto& config = model.diff_configuration();
    std::string object;
    auto settings = object_settings.find(selected.id);
    if (settings == object_settings.end() && unit == selected.module_id) settings = object_settings.find(selected.module_id);
    if (settings != object_settings.end()) object = settings->second.object_path;
    if (object.empty()) {
        if (!rebuilt_root && config.rebuilt_root().empty()) return std::nullopt;
        object = selected.object_path;
    }
    // Keep dot components until worker-side input capture resolves directory links.
    return resolve_settings_path(rebuilt_root.value_or(resolve_settings_path(model.root(), config.rebuilt_root())), object);
}
std::optional<std::filesystem::path> configured_type_pdb_path(const ProjectReadView& model, std::string_view unit,
                                                              std::optional<std::filesystem::path> rebuilt_root)
{
    const auto resolved_settings=resolved_object_settings(model.diff_configuration(),model);
    const auto& object_settings=resolved_settings->units;
    const auto selected = resolve_comparison_unit(model, unit);
    const auto& config = model.diff_configuration();
    const auto found = object_settings.find(selected.id);
    if (found == object_settings.end() || found->second.type_pdb_path.empty())
        return {};
    return resolve_settings_path(rebuilt_root.value_or(resolve_settings_path(model.root(), config.rebuilt_root())), found->second.type_pdb_path);
}
SymbolPair select_base_pair(const Object& object, const ProjectReadView& model, const SymbolInput& target,
    std::optional<std::string_view> explicit_name, const NativeTaskControl* control)
{
    const auto unit = symbol_unit(model, target);
    const auto owner_module = resolve_comparison_unit(model, unit).module_id;
    const auto identity = pair_id(target);
    std::size_t work = 0;
    const auto charge = [&](std::size_t count) {
        if (count > 4000000 - work) throw ValidationError("Automatic pairing reached its work limit. Choose a pair");
        work += count; detail::task_checkpoint(control);
    };
    auto rule = explicit_name ? PairingRule::Explicit : PairingRule::Exact;
    if (!explicit_name)
        for (const auto& pair : model.diff_configuration().pairs())
            if (pair.unit == unit && pair.target == identity) { explicit_name = pair.base_symbol; rule = PairingRule::Saved; break; }
    const auto exact = [&](std::string_view name)->std::optional<std::size_t> {
        charge(object.symbols().size());
        return find_definition(object, name, control);
    };
    if (const auto selected = exact(explicit_name ? *explicit_name : std::string_view(target.name))) return {*selected,rule};
    if (explicit_name) throw MissingRebuiltDefinition("Your object does not define the symbol from the selected pair");
    if (const auto normalized = find_anonymous_definition(object,target.name,control)) {
        const auto key = *anonymous_namespace_key(target.name,control);
        const auto selected_unit = resolve_comparison_unit(model,unit);
        const bool owns_layout = comparison_unit_owns_layout(model,selected_unit);
        const auto lookup = [&]<class T>(const ProjectRecords<T>& rows,std::string_view id) {
            charge(rows.has_id_index()?1:rows.size());return find(rows,id);
        };
        for(const auto& manual:model.diff_configuration().pairs()) {
            charge(1);if(manual.unit!=unit || manual.target==identity || manual.base_symbol!=object.symbols()[*normalized].name)continue;
            bool defined=false;
            if(owns_layout)if(const auto* reserved=lookup(model.symbols(),manual.target);reserved && reserved->rva) {
                const auto* owner=lookup(model.contributions(),reserved->contribution_id);
                defined=owner && owner->module_id==owner_module;
            }
            for(const auto& emission:model.fold_emissions()) {
                charge(1);defined|=emission.enabled && emission.unit_id==unit && emission.member_id==manual.target;
            }
            if(defined)throw ValidationError("Rebuilt definition is reserved by another manual pair in this unit");
        }
        std::unordered_set<std::string_view> active_ids;std::vector<const FoldGroup*> active;
        const auto same_key = [&](std::string_view name) {
            charge(1+name.size());const auto candidate=anonymous_namespace_key(name,control);return candidate && *candidate==key;
        };
        for(const auto& emission:model.fold_emissions()) {
            charge(1);if(!emission.enabled)continue;
            const auto* member=lookup(model.fold_members(),emission.member_id);
            const auto* group=member?lookup(model.fold_groups(),member->group_id):nullptr;
            if(!group)throw ValidationError("Normalized pairing has a missing fold dependency");
            if(active_ids.insert(group->id).second)active.push_back(group);
            if(emission.unit_id==unit && member->id!=identity && same_key(member->name))
                throw ValidationError("Several symbols in your object have this anonymous-namespace name. Choose a pair");
        }
        if(owns_layout)for(const auto& symbol:model.symbols()) {
            charge(1);if(symbol.id==identity || !symbol.rva || symbol.contribution_id.empty() || !same_key(symbol.name))continue;
            const auto* owner=lookup(model.contributions(),symbol.contribution_id);
            if(!owner || owner->module_id!=owner_module)continue;
            bool withdrawn=false;
            for(const auto* group:active) {
                charge(1);if(group->contribution_id==symbol.contribution_id && symbol.rva->value>=group->start.value
                    && std::uint64_t(symbol.rva->value)<std::uint64_t(group->start.value)+group->size) { withdrawn=true;break; }
            }
            if(!withdrawn)throw ValidationError("Several symbols in your object have this anonymous-namespace name. Choose a pair");
        }
        return {*normalized,PairingRule::MsvcAnonymous};
    }
    if (restricted_alias(target.name)) throw ValidationError("Pair a compiler-generated literal or destructor by identical linkage name or review the pair by hand");
    std::optional<std::size_t> selected;
    std::size_t aliases = 0;
    for (const auto& table : model.extra_tables()) {
        if (!table.path.starts_with("aliases/")) continue;
        for (const auto& row : table.rows) {
            detail::task_checkpoint(control);
            if (row.size() != 5 || row[1] != identity || restricted_alias(row[2])) continue;
            if (++aliases > 256) throw ValidationError("Too many observed names for automatic pairing. Choose a pair");
            const auto candidate = exact(row[2]);
            if (!candidate) continue;
            charge(model.symbols().size());
            for (const auto& symbol : model.symbols()) {
                detail::task_checkpoint(control);
                if (symbol.id == identity || symbol.name != row[2]) continue;
                charge(model.contributions().has_id_index() ? 1 : model.contributions().size());
                const auto* owner = find(model, model.contributions(), symbol.contribution_id);
                if (owner && owner->module_id == owner_module) throw ValidationError("Observed alias collides with a current unit definition");
            }
            for (const auto& other : model.extra_tables()) {
                if (!other.path.starts_with("aliases/")) continue;
                charge(other.rows.size());
                for (const auto& alias : other.rows) {
                    detail::task_checkpoint(control);
                    if (alias.size() != 5 || alias[2] != row[2] || alias[1] == identity) continue;
                    charge(model.symbols().has_id_index() ? 1 : model.symbols().size());
                    const auto* symbol = find(model, model.symbols(), alias[1]);
                    charge(model.contributions().has_id_index() ? 1 : model.contributions().size());
                    const auto* owner = symbol ? find(model, model.contributions(), symbol->contribution_id) : nullptr;
                    if (owner && owner->module_id == owner_module) throw ValidationError("Observed alias is ambiguous within this unit");
                }
            }
            if (selected && *selected != *candidate) throw ValidationError("Several observed aliases match definitions in your object. Choose a pair");
            selected = candidate;
        }
    }
    if (!selected) throw MissingRebuiltDefinition("No rebuilt definition matches this mapped symbol or its observed aliases");
    return {*selected,PairingRule::ObservedAlias};
}
std::size_t select_base_symbol(const Object& object,const ProjectReadView& model,const SymbolInput& target,
    std::optional<std::string_view> explicit_name,const NativeTaskControl* control)
{
    return select_base_pair(object,model,target,explicit_name,control).index;
}
// Storage that competes with an original range: overlapping contributions and
// folded groups. The owner is null for bytes no contribution maps.
static void range_storage_diagnostics(SymbolInput& input, const ProjectReadView& model, const Listing& listing,
    const Contribution* owner, std::uint32_t begin, std::uint64_t end, std::string_view permitted_fold)
{
    if (const auto inspection = owner ? listing.contribution(owner->id) : std::nullopt;
        inspection && inspection->overlapping_contribution_count)
        input.diagnostics.push_back("Competing storage inside the owning contribution");
    for (const auto& group : model.fold_groups())
        if (input.diagnostics.size() < 256 && group.id != permitted_fold && group.start.value < end
            && std::uint64_t(group.start.value) + group.size > begin)
            input.diagnostics.emplace_back(incomplete_text::folded_preview);
}

// Original bytes and the reference fields of [begin, end), as recorded in the
// mapping. Fields of other contributions are reported, not compared.
static void capture_range(SymbolInput& input, const ProjectReadView& model, const PeImage& image, const Listing& listing,
    const Contribution* owner, std::uint32_t begin, std::uint64_t end, ProjectCaptureLimits limits,
    const PostLinkPatchSet* compiler, const NativeTaskControl* control)
{
    const std::string_view owner_id = owner ? std::string_view(owner->id) : std::string_view{};
    if (input.storage != Storage::Bss) {
        if (!image.file_offset(Rva{begin}, static_cast<std::size_t>(input.size)))
            input.diagnostics.push_back("Selected extent has incomplete initialized backing");
        else if(compiler) {
            NativeTaskControl silent; if(control)silent.stop_token=control->stop_token;
            input.bytes = read_pre_link(image,*compiler,PostLinkLocation::Rva,begin,input.size,{},&silent).bytes;
        } else input.bytes = image.read(Rva{begin}, static_cast<std::size_t>(input.size));
    }
    if(compiler && input.storage==Storage::Bss) {
        std::uint64_t initialized=0;
        const auto visit=[&](std::uint64_t start,std::uint64_t size,bool check) {
            const auto first=std::max<std::uint64_t>(begin,start), last=std::min(end,start+size);
            if(first>=last)return;
            if(!check) {
                if(last-first>limits.initialized_bytes-initialized)
                    throw ValidationError("The initialized BSS backing exceeds the limit for reading compiler bytes");
                initialized+=last-first;return;
            }
            NativeTaskControl silent;if(control)silent.stop_token=control->stop_token;
            for(auto at=first;at<last;) {
                const auto count=std::min<std::uint64_t>(65536,last-at);
                const auto data=read_pre_link(image,*compiler,PostLinkLocation::Rva,at,count,{},&silent).bytes;
                if(std::ranges::any_of(data,[](auto byte){return byte!=std::byte{0};}))
                    throw ValidationError("BSS compiler backing contains nonzero bytes");
                at+=count;
            }
        };
        for(bool check:{false,true}) {
            visit(0,image.header_size(),check);
            for(const auto& section:image.sections())visit(section.rva,section.raw_size,check);
        }
    }
    ReferenceQuery query;
    query.mode = ReferenceQueryMode::SourceFieldsTouching; query.begin = Rva{begin}; query.end = end;
    const auto handle = listing.query_references(query);
    const auto view_owners = detail::ordinary_data_view_owners(model, control);
    if (handle.total() > limits.reference_fields)
        throw ValidationError("The selected comparison has more relocations than the limit (" +
                              std::to_string(limits.reference_fields) + " fields)");
    for (std::size_t offset = 0;;) {
        detail::task_checkpoint(control);
        const auto page = listing.reference_page(handle, offset, 128);
        for (const auto& info : page.entries) {
            const auto& value = info.reference;
            if (value.source.value < begin || std::uint64_t(value.source.value) + 4 > end
                || value.contribution_id != owner_id) {
                // A rejected candidate is numeric data. Its fragment has no
                // relocation to normalize; competing ownership still matters.
                if ((value.state != diffzilla::ReferenceState::Rejected || value.contribution_id != owner_id)
                    && input.diagnostics.size() < 256) input.diagnostics.push_back("Crossing or competing reference field");
                continue;
            }
            Reference reference;
            reference.offset = value.source.value - begin;
            reference.type = value.kind == RelocationKind::Dir32 ? 6 : 20;
            // Listing labels are for the mapper; comparisons need the exact
            // linkage spelling used by native exports for contribution anchors.
            reference.target_name = value.target_id.starts_with("anchor:")
                ? stored_format::anchor_prefix + value.target_id.substr(7) : info.target_name;
            reference.addend = value.addend; reference.native_id = value.id;
            reference.native_target = value.target_id;
            // The record's ID; apply_project_weak_projections gives its name.
            if (value.state != diffzilla::ReferenceState::Rejected) reference.recorded_alias = value.alias_id;
            if (value.state == diffzilla::ReferenceState::Accepted && info.target_name.empty() && !info.anchor && !info.absolute_anchor) {
                reference.target_name.clear();
                reference.no_name = true;
                if (value.observed_target) reference.observed_address = std::uint64_t{image.image_base()} + value.observed_target->value;
                else if (value.observed_absolute_value) reference.observed_address = *value.observed_absolute_value;
            }
            if (const auto view = view_owners.find(value.target_id); view != view_owners.end())
                if (const auto* view_owner = find(model, model.symbols(), view->second.first)) {
                    reference.target_view_owner = view_owner->name;
                    reference.target_view_offset = static_cast<std::int64_t>(view->second.second);
                }
            if (value.state == diffzilla::ReferenceState::Accepted && (!info.target_name.empty() || info.anchor || info.absolute_anchor) && (compiler ||
                (value.source.value - begin <= input.bytes.size() && 4 <= input.bytes.size() - (value.source.value - begin)))) {
                if(compiler) {
                    if(input.storage==Storage::Bss && input.diagnostics.size()<256)
                        input.diagnostics.push_back("BSS comparison cannot confirm a symbolic initializer");
                    std::optional<TargetValue> target;
                    if(info.absolute_anchor)target=TargetValue{*info.absolute_anchor,true};
                    else if(info.anchor)target=TargetValue{info.anchor->value,false};
                    NativeTaskControl silent; if(control)silent.stop_token=control->stop_token;
                    const auto audit=audit_post_link_reference(image,*compiler,value,target,{},&silent);
                    if(audit.observations_match==false && input.diagnostics.size()<256)
                        input.diagnostics.push_back("Raw reference observation disagrees with original field: "+value.id);
                    if((audit.invalid_intent || !audit.expected_value || audit.intent_matches!=true) && input.diagnostics.size()<256)
                        input.diagnostics.push_back("Accepted reference intent disagrees with compiler field: "+value.id);
                } else {
                std::uint32_t raw = 0;
                const auto field_offset = value.source.value - begin;
                for (unsigned n = 0; n < 4; ++n) raw |= std::to_integer<std::uint32_t>(input.bytes[field_offset + n]) << (n * 8);
                const auto observed = value.kind == RelocationKind::Dir32
                    ? std::int64_t(raw) - (info.absolute_anchor ? 0 : image.image_base())
                    : std::int64_t(value.source.value) + 4 + static_cast<std::int32_t>(raw);
                if (observed < 0 || observed > UINT32_MAX
                    || (info.absolute_intended ? observed != *info.absolute_intended : !info.intended_target || observed != info.intended_target->value)
                    || (value.observed_absolute_value && observed != *value.observed_absolute_value)
                    || (value.observed_target && observed != value.observed_target->value))
                    if (input.diagnostics.size() < 256) {
                        const auto address = [](std::uint64_t value) {
                            std::ostringstream text;
                            text << "0x" << std::hex << value;
                            return text.str();
                        };
                        const std::uint64_t base_address = image.image_base();
                        const auto intended = info.absolute_intended ? std::uint64_t(*info.absolute_intended)
                            : info.intended_target ? base_address + info.intended_target->value : std::uint64_t{0};
                        const auto read = std::uint64_t(observed) + (info.absolute_anchor ? 0 : base_address);
                        input.diagnostics.push_back("Accepted reference intent/observation disagrees with original field: " + value.id
                            + " at " + address(base_address + value.source.value) + ": the mapping says " + address(intended)
                            + ", the bytes say " + address(read));
                    }
                }
            }
            switch (value.state) {
            case diffzilla::ReferenceState::Accepted: reference.state = ReferenceState::Accepted; break;
            case diffzilla::ReferenceState::Unresolved: reference.state = ReferenceState::Unresolved; break;
            case diffzilla::ReferenceState::Rejected: reference.state = ReferenceState::Rejected; break;
            }
            reference.target_absolute_value = info.absolute_anchor;
            // The object of the module that defines an absolute symbol defines it (COFF section -1), as export
            // writes it. Routing to a comparison unit applies the same rule to that unit.
            if (info.absolute_anchor && owner)
                if (const auto* target = find(model, model.symbols(), value.target_id);
                    target && target->absolute_value && !target->absolute_module_id.empty()
                    && target->absolute_module_id == owner->module_id)
                    reference.coff_target_location = Location::Absolute;
            if (info.anchor) reference.target_address = std::uint64_t(image.image_base()) + info.anchor->value;
            if (info.intended_target && info.intended_target->value >= begin
                && info.intended_target->value < end) reference.local_target_offset = info.intended_target->value - begin;
            if (!info.target_contribution_id.empty())
                if (const auto* target = find(model, model.contributions(), info.target_contribution_id); target && owner) {
                    if (target->module_id == owner->module_id) {
                        const auto* symbol = find(model, model.symbols(), value.target_id);
                        // The address the reference points to decides, so a target in the zero-filled tail of an
                        // allocation that starts in stored bytes is BSS. Outside the allocation, its start decides.
                        const auto start = symbol && symbol->rva ? symbol->rva->value : target->rva.value;
                        const auto at = info.intended_target && info.intended_target->value >= target->rva.value &&
                                                std::uint64_t(info.intended_target->value) <
                                                    std::uint64_t(target->rva.value) + target->size
                                            ? info.intended_target->value
                                            : start;
                        reference.target_storage = original_storage(image, storage(target->kind), at, std::uint64_t(at) + 1);
                        reference.mapped_own_static = symbol && symbol->binding == SymbolBinding::Local;
                    } else
                        reference.mapped_in_another_module = true;
                }
            input.references.push_back(std::move(reference));
        }
        if (!page.next_offset) break;
        offset = *page.next_offset;
    }
}

static void name_original_branches(SymbolInput& input, const ProjectReadView& model, const Listing& listing, std::uint32_t entry,
                                   std::string_view module, const NativeTaskControl* control)
{
    const std::uint64_t image_base = model.image().image_base;
    name_branch_places(input, [&](std::uint64_t address) -> std::optional<BranchPlace> {
        if (address < image_base || address - image_base >= model.image().image_size) return {};
        const auto at = static_cast<std::uint32_t>(address - image_base);
        const auto start = listing.symbol_start_before(Rva{at});
        if (!start) return {};
        BranchPlace place;
        place.addend = std::int64_t(at) - start->value;
        if (start->value == entry) place.names.emplace_back();
        else for (const auto& id : listing.symbol_ids_at(*start, 64))
            if (const auto* symbol = find(model, model.symbols(), id)) {
                place.names.push_back(symbol->name);
                const auto* owner = find(model, model.contributions(), symbol->contribution_id);
                if (!owner) continue;
                place.owned.push_back(symbol->id);
                if (module.empty()) continue;
                if (owner->module_id != module) place.other_module = true;
                else if (symbol->binding == SymbolBinding::Local) place.static_names.push_back(symbol->name);
            }
        return place;
    }, control);
}
namespace {
const ImageSection* loaded_section_at(const PeImage& image, std::uint32_t rva);
std::uint32_t little32(std::span<const std::byte> bytes, std::size_t at);
void name_nothing(Reference& reference, std::uint64_t address);
}
// Watcom gives strings and other constants no name, so nothing in the mapping can be the target of a reference to one, and
// a scan records none. The base relocation shows that such a field is an address.
static void add_unnamed_addresses(SymbolInput& input, const ProjectReadView& model, const PeImage& image, const Listing& listing,
                                  std::uint32_t begin, const NativeTaskControl* control)
{
    if (toolchain_profile(model.toolchain()).names != NameScheme::Watcom || input.storage != Storage::Code) return;
    const auto tables = listing.table_leads(image, control);
    std::vector<std::uint32_t> taken;
    for (const auto& reference : input.references) taken.push_back(reference.offset);
    std::ranges::sort(taken);
    const auto bytes = std::span<const std::byte>(input.bytes);
    for (auto at = std::ranges::lower_bound(tables->fields, begin); at != tables->fields.end() && std::uint64_t{*at - begin} + 4 <= bytes.size(); ++at) {
        detail::task_checkpoint(control);
        const auto offset = *at - begin;
        if (const auto near = std::ranges::lower_bound(taken, offset < 3 ? 0 : offset - 3); near != taken.end() && *near < offset + 4) continue;
        const auto address = std::uint64_t{little32(bytes, offset)} - image.image_base();
        const auto* section = address < image.image_size() ? loaded_section_at(image, static_cast<std::uint32_t>(address)) : nullptr;
        if (!section || section->characteristics & 0x20000000u) continue;
        // An address that a symbol does cover is a reference that the mapping lacks. The row shows the number.
        const auto start = listing.symbol_start_before(Rva{static_cast<std::uint32_t>(address)});
        if (start && (start->value == address || std::ranges::any_of(listing.symbol_ids_at(*start, 64), [&](const auto& id) {
                const auto* symbol = find(model, model.symbols(), id);
                return symbol && symbol->extent_end() > address;
            }))) continue;
        Reference reference;
        reference.offset = offset;
        reference.type = 6;
        reference.address_in_image = true;
        name_nothing(reference, address + image.image_base());
        input.references.push_back(std::move(reference));
    }
    std::ranges::stable_sort(input.references, {}, &Reference::offset);
}
// A stored target can be one symbol and a distance to where another one starts, or past that start.
static void add_named_starts(SymbolInput& input, const ProjectReadView& model, const PeImage& image, const Listing& listing)
{
    if (toolchain_profile(model.toolchain()).names != NameScheme::Watcom) return;
    for (auto& reference : input.references) {
        auto address = led_to(input, reference, image.image_base());
        // A target without a distance says itself which symbol starts there. Only the size is missing.
        const bool target = !address && !reference.addend && reference.target_address && *reference.target_address >= image.image_base()
            && reference.state != ReferenceState::Rejected;
        if (target) address = static_cast<std::uint32_t>(*reference.target_address - image.image_base());
        if (!address || *address >= image.image_size()) continue;
        const auto start = listing.symbol_start_before(Rva{*address});
        if (!start || (target && start->value != *address)) continue;
        bool first = true, sized = true;
        for (const auto& id : listing.symbol_ids_at(*start, 64)) {
            const auto* symbol = find(model, model.symbols(), id);
            if (!symbol) continue;
            if (std::exchange(first, false) && !target) set_nearest(reference, symbol->name, *start, *address, image.image_base());
            // Without a size, it can't be larger than an allocation that starts with it.
            auto size = symbol->size;
            if (!size)
                if (const auto* owner = find(model, model.contributions(), symbol->contribution_id); owner && owner->rva == *start) size = owner->size;
            sized &= size.has_value();
            if (sized) reference.nearest_size = std::max(reference.nearest_size.value_or(0), *size);
            else reference.nearest_size.reset();
        }
    }
}
static SymbolInput physical_symbol_input(const ProjectReadView& model, const PeImage& image, const Listing& listing,
    std::string_view selector, std::string_view module, const NativeTaskControl* control, bool exact_id,
    std::string_view permitted_fold, ProjectCaptureLimits limits, ProjectSymbolBounds* observed_bounds,
    const PostLinkPatchSet* compiler, detail::FunctionStorageReads* storage_reads)
{
    detail::task_checkpoint(control);
    if (!model.structurally_validated() || image.sha256() != model.image().sha256 || image.image_base() != model.image().image_base
        || image.image_size() != model.image().image_size)
        throw ValidationError("Diff requires the mapping's verified original image");
    const auto* selected = find(model, model.symbols(), selector);
    if (!selected && exact_id) throw ValidationError("The selected symbol was removed from the mapping. Choose a new pair");
    if (!selected) {
        for (const auto& symbol : model.symbols()) {
            detail::task_checkpoint(control);
            if (symbol.name != selector || !symbol.rva || symbol.contribution_id.empty()) continue;
            const auto* owner = find(model, model.contributions(), symbol.contribution_id);
            if (!owner || (!module.empty() && owner->module_id != module)) continue;
            if (selected) throw ValidationError("Several modules have a symbol with this name. Choose the module, or the symbol by its ID");
            selected = &symbol;
        }
    }
    if (!selected || !selected->rva || selected->contribution_id.empty())
        throw MissingMappedSymbol("No allocated mapped symbol for this selection");
    const auto* owner = find(model, model.contributions(), selected->contribution_id);
    if (!owner || (!module.empty() && owner->module_id != module))
        throw ValidationError("Selected symbol belongs to another module");
    const auto owner_end = std::uint64_t(owner->rva.value) + owner->size;
    if (selected->lead) detail::validate_symbol_lead_image(*selected, image);
    const auto begin = selected->extent_start().value;
    if (begin < owner->rva.value || begin >= owner_end) throw ValidationError("Mapped symbol is outside its contribution");
    const auto data_layout = selected->kind == SymbolKind::Data
        ? detail::ordinary_data_view_layout(model,selected->id,control) : std::nullopt;
    const auto function_layout = owner->kind != SectionKind::Code ? std::nullopt
        : selected->kind==SymbolKind::Function
            ? (storage_reads ? storage_reads->owner(selected->id,control) : detail::function_storage_layout(model,image,selected->id,control))
            : (storage_reads ? storage_reads->member(selected->id,control) : detail::function_storage_member_layout(model,image,selected->id,control));
    const bool complete_envelope=function_layout && function_layout->function_id==selected->id;
    const auto* carrier=function_layout?find(model, model.symbols(),function_layout->function_id):nullptr;
    if(function_layout && (!carrier || !carrier->rva))throw ValidationError("Function storage has no original carrier");
    auto end = owner_end;
    auto source = ExtentSource::Inferred;
    if (complete_envelope) {
        end = function_layout->storage_end;
        source = ExtentSource::Mapping;
    } else if (selected->size && *selected->size) {
        if (*selected->size > owner_end - selected->rva->value) throw ValidationError("Mapped symbol extent crosses its contribution");
        end = selected->extent_end();
        source = ExtentSource::Mapping;
    } else if (data_layout) {
        end = std::uint64_t(data_layout->owner_rva.value) + data_layout->owner_size;
    } else {
        const auto handle = listing.query_owned_symbols(owner->id);
        std::size_t offset = 0;
        do {
            detail::task_checkpoint(control);
            const auto page = listing.symbol_page(handle, offset, 128);
            for (const auto& symbol : page.entries)
                if (symbol.rva && symbol.extent_start().value > begin) end = std::min(end, std::uint64_t(symbol.extent_start().value));
            if (!page.next_offset) break;
            offset = *page.next_offset;
        } while (true);
    }
    if (!complete_envelope && !(selected->size && *selected->size) && !data_layout
        && model.required_features().contains("create-module") && owner->provenance.ends_with(":size-from-object"))
        source = ExtentSource::FromObject;
    const auto established = original_storage(image, storage(owner->kind), begin, end);
    if (observed_bounds)
        *observed_bounds = {std::uint64_t(image.image_base()) + begin, end - begin, established, source, true};
    if (established != Storage::Bss && end - begin > limits.initialized_bytes)
        throw ValidationError("The selected range exceeds the limit for reading original bytes (" +
                              std::to_string(limits.initialized_bytes) + " bytes)");
    SymbolInput input;
    input.name = selected->name; input.native_symbol = selected->id; input.native_owner = owner->id;
    input.address = std::uint64_t(image.image_base()) + begin;
    input.lead = selected->lead;
    input.size = end - begin; input.extent_source = source; input.storage = established;
    note_section_fill(input, image, storage(owner->kind), begin, end, true);
    if (data_layout) {
        if (data_layout->is_owner) input.annotations.push_back("Mapping-declared ordinary data owner: " + std::to_string(data_layout->view_count)
            + " views; overlapping views share this allocation");
        else input.annotations.push_back("Mapping-declared ordinary data view of " + data_layout->owner_id.substr(0,512)
            + " at byte offset " + std::to_string(data_layout->byte_offset)
            + (data_layout->extent ? "; declared extent " + std::to_string(*data_layout->extent)
                : "; extent unconfirmed, preview limited to the owner"));
    }
    if (function_layout) {
        std::uint64_t data_bytes=0;
        for(const auto& span:function_layout->ranges)if(span.kind!=FunctionStorageRangeKind::Executable) {
            const auto first=std::max<std::uint64_t>(begin,span.start.value);
            const auto last=std::min(end,std::uint64_t(span.start.value)+span.size);
            if(first>=last)continue;
            input.storage_ranges.push_back({static_cast<std::uint32_t>(first-begin),static_cast<std::uint32_t>(last-first),
                span.kind==FunctionStorageRangeKind::Padding?StorageRangeKind::Padding:StorageRangeKind::Data});
            if(span.kind!=FunctionStorageRangeKind::Padding)data_bytes+=last-first;
        }
        if(!complete_envelope && data_bytes!=input.size)throw ValidationError("Selected storage identity is not completely covered by verified data");
        if(complete_envelope)input.annotations.push_back("Native checked function storage: "+std::to_string(function_layout->executable_size)
            +" executable bytes, "+std::to_string(input.size)+" comparison bytes");
        else input.annotations.push_back("Native checked storage member of "+carrier->name.substr(0,512)+": "+std::to_string(input.size)
            +" data bytes at byte offset "+std::to_string(begin-function_layout->start.value));
        if (function_layout->comparison_only) {
            input.annotations.push_back("Runtime index domains are unproved (comparison-only storage contract)");
            for (const auto call : function_layout->unresolved_calls) {
                char digits[8]; const auto converted = std::to_chars(digits,digits+sizeof(digits),call.value,16);
                input.annotations.push_back("Unproved indirect call site (original RVA): 0x" + std::string(digits,converted.ptr));
            }
        }
    }
    if(!function_layout && selected->kind==SymbolKind::Data && selected->size && *selected->size && input.storage==Storage::Code) {
        input.storage_ranges.push_back({0,static_cast<std::uint32_t>(input.size),StorageRangeKind::Data});
        input.annotations.push_back("Mapping-declared data in executable storage; no function-owned relation");
    }
    if (selected->kind == SymbolKind::Function && selected->lead) {
        if (function_layout) throw ValidationError("A function with a symbol lead cannot also have a function storage record");
        input.storage_ranges.push_back({0, selected->lead, StorageRangeKind::Data});
    }
    if (selected->kind == SymbolKind::Function && input.storage == Storage::Code)
        if (auto problem = detail::table_lead_problem(*listing.table_leads(image, control), image.image_base(), selected->rva->value,
                                                      selected->lead, end); !problem.empty())
            input.diagnostics.push_back(std::move(problem));
    const auto owners = listing.query_owners(Rva{begin});
    if (owners.total() != 1) input.diagnostics.push_back("Competing ownership at the selected symbol");
    range_storage_diagnostics(input, model, listing, owner, begin, end, permitted_fold);
    const auto fixed = input.storage == Storage::Code && !function_layout ? model.fixed_name_index() : nullptr;
    if (fixed) {
        // One line per declaring row, as reading the rows gives.
        for (auto rows = std::ranges::equal_range(fixed->storage_evidence_symbols, std::string_view(selected->id)); !rows.empty(); rows.advance(1))
            if (input.diagnostics.size() < 256)
                input.diagnostics.push_back("Mapping declares function-owned comparison storage; this preview uses only the mapped executable extent");
    } else if (input.storage == Storage::Code && !function_layout) for (const auto& table : model.extra_tables()) {
        if (!table.path.starts_with("evidence/")) continue;
        for (const auto& row : table.rows) {
            detail::task_checkpoint(control);
            if (input.diagnostics.size() < 256 && row.size() == 6 && row[2] == selected->id
                && (row[1] == "function-owned-switch-storage-v2"
                    || row[1] == "function-owned-comparison-storage-v1"))
                input.diagnostics.push_back("Mapping declares function-owned comparison storage; this preview uses only the mapped executable extent");
        }
    }
    capture_range(input, model, image, listing, owner, begin, end, limits, compiler, control);
    if (selected->kind == SymbolKind::Function) add_unnamed_addresses(input, model, image, listing, begin, control);
    add_named_starts(input, model, image, listing);
    if (function_layout) for (auto& reference : input.references) {
        if (reference.state != ReferenceState::Accepted || std::ranges::find(function_layout->internal_symbol_ids,
            reference.native_target) == function_layout->internal_symbol_ids.end()) continue;
        if (!reference.target_address) throw ValidationError("Function storage reference has no original anchor");
        // Export carries native table/selector identities on the function symbol.
        // Keep the original bytes and reference ID; use its exact emitted expression.
        const auto addend = static_cast<std::int64_t>(*reference.target_address) + reference.addend
            - static_cast<std::int64_t>(std::uint64_t(image.image_base())+carrier->rva->value);
        if (addend < INT32_MIN || addend > INT32_MAX) throw ValidationError("Function storage addend exceeds i386 range");
        reference.target_name = carrier->name; reference.native_target = carrier->id;
        reference.target_address = std::uint64_t(image.image_base())+carrier->rva->value; reference.addend = addend; reference.target_storage = Storage::Code;
    }
    if (selected->kind == SymbolKind::Function) name_original_branches(input, model, listing, selected->rva->value, owner->module_id, control);
    return input;
}

// An original address range without a symbol: storage of one contribution, or
// bytes no contribution maps. A range across a contribution boundary refuses.
static SymbolInput physical_range_input(const ProjectReadView& model, const PeImage& image, const Listing& listing,
    OriginalRange range, std::string_view module, const NativeTaskControl* control, ProjectCaptureLimits limits,
    const PostLinkPatchSet* compiler)
{
    detail::task_checkpoint(control);
    if (!model.structurally_validated() || image.sha256() != model.image().sha256 || image.image_base() != model.image().image_base
        || image.image_size() != model.image().image_size)
        throw ValidationError("Diff requires the mapping's verified original image");
    if (range.size == 0) throw ValidationError("Choose a nonempty original address range");
    const auto begin = range.start.value;
    const auto end = std::uint64_t(begin) + range.size;
    const ImageSection* section = nullptr;
    for (const auto& value : image.sections())
        if (begin >= value.rva && end <= std::uint64_t(value.rva) + std::max(value.virtual_size, value.raw_size)) section = &value;
    if (!section) throw ValidationError("Original address range is not inside one image section");
    const Contribution* owner = nullptr;
    for (const auto& value : model.contributions()) {
        detail::task_checkpoint(control);
        const auto value_end = std::uint64_t(value.rva.value) + value.size;
        if (value.rva.value >= end || value_end <= begin) continue;
        if (value.rva.value > begin || value_end < end)
            throw ValidationError("Original address range crosses the boundary of contribution " + value.id);
        if (owner) throw ValidationError("Competing contributions own the original address range");
        owner = &value;
    }
    if (owner && !module.empty() && owner->module_id != module)
        throw ValidationError("Original address range belongs to another module");
    SymbolInput input;
    char digits[2][9];
    const auto va = std::to_chars(digits[0], digits[0] + 8, std::uint64_t(image.image_base()) + begin, 16);
    const auto count = std::to_chars(digits[1], digits[1] + 8, range.size, 16);
    input.name = "range_" + std::string(digits[0], va.ptr) + "_" + std::string(digits[1], count.ptr);
    input.native_owner = owner ? owner->id : std::string();
    input.address = std::uint64_t(image.image_base()) + begin;
    input.size = range.size;
    input.extent_source = ExtentSource::Mapping; // The caller's range is the whole comparison, not a guess.
    constexpr std::uint32_t code = 0x00000020, executable = 0x20000000, uninitialized = 0x00000080, writable = 0x80000000;
    const auto recorded = owner ? storage(owner->kind)
        : section->characteristics & (code | executable) ? Storage::Code
        : section->characteristics & uninitialized ? Storage::Bss
        : section->characteristics & writable ? Storage::Data : Storage::ReadOnlyData;
    input.storage = original_storage(image, recorded, begin, end);
    input.annotations.push_back(owner ? "Chosen address range inside contribution " + owner->id.substr(0, 512)
                                      : "Chosen address range that no contribution maps; section " + section->name.substr(0, 64));
    note_section_fill(input, image, recorded, begin, end, owner != nullptr);
    if (input.storage != Storage::Bss && range.size > limits.initialized_bytes)
        throw ValidationError("The selected range exceeds the limit for reading original bytes (" +
                              std::to_string(limits.initialized_bytes) + " bytes)");
    if (owner && listing.query_owners(Rva{begin}).total() != 1) input.diagnostics.push_back("Competing ownership at the selected range");
    range_storage_diagnostics(input, model, listing, owner, begin, end, {});
    capture_range(input, model, image, listing, owner, begin, end, limits, compiler, control);
    return input;
}

namespace {
// Single-policy data copies and placed aliases retarget by exact reviewed
// identity to their home output, keeping the original signed addend. Weak
// fallbacks keep their projected arithmetic; only the fallback placement changes.
bool route_replica_reference(Reference& field, const ProjectReplicaRoutes& routes, const PeImage& image,
                             const ComparisonUnit& unit, const std::function<void(std::string_view)>& diagnose)
{
    if (field.weak_target) {
        if (!field.native_target.starts_with("weak:")) return false;
        const auto weak = routes.rules.weak.find(std::string_view(field.native_target).substr(5));
        if (weak == routes.rules.weak.end()) return false;
        const auto* alias = replica_alias(routes, weak->second.fallback);
        const auto* definition = replica_definition(routes, weak->second.fallback);
        if (!alias && !definition) throw ValidationError("Reviewed weak fallback has no replica output");
        apply_replica_weak_fallback(field, replica_target(routes, alias, definition), unit.id);
        return true;
    }
    const auto* alias = replica_alias(routes, field.native_target);
    const auto* definition = alias ? nullptr : replica_definition(routes, field.native_target);
    if (!alias && !definition) return false;
    apply_replica_target(field, replica_target(routes, alias, definition), unit.id, image.image_base(), diagnose);
    return true;
}

// The selected original definition takes its emitted identity; omitted copies
// and coalesced aliases have no definition in this unit.
void route_replica_selection(SymbolInput& input, const ProjectReplicaRoutes& routes, const ProjectReadView& model,
                             const ComparisonUnit& unit)
{
    const auto& id = input.native_symbol;
    if (const auto* alias = replica_alias(routes, id)) {
        if (!replica_alias_defined(*alias, unit.id))
            throw ValidationError("replicated-copy-omitted: placed alias " + id + " is emitted as " +
                                  alias->output_symbol + " in unit " + alias->home_unit);
        input.name = alias->name;
        return;
    }
    if (replica_symbol_hidden(routes, model, unit.id, id)) {
        const auto* definition = replica_definition(routes, id);
        throw ValidationError("replicated-copy-omitted: " + id + " is omitted from unit " + unit.id +
                              (definition ? "; its single definition is " + definition->home_symbol + " in unit " +
                                                definition->home_unit
                                          : std::string("; it lies inside an omitted replica copy")));
    }
    if (const auto* definition = replica_definition(routes, id)) input.name = definition->name;
}

void route_unit_references(SymbolInput& input, const ProjectReadView& model, const PeImage& image,
    const FoldEmission* emission, const FoldGroup* source, const ComparisonUnit& unit, const NativeTaskControl* control,
    const ProjectReplicaRoutes* replicas = nullptr, const std::shared_ptr<const PostLinkPatchSet>& compiler = {},
    ReplicaRouteReads* replica_reads = nullptr)
{
    if (input.references.empty()) return;
    // This is an occurrence view of accepted intent. Original bytes, decisions
    // and reference IDs remain canonical; no full project/export is materialized.
    std::size_t work = 0;
    const auto charge = [&](std::size_t count = 1) {
        detail::task_checkpoint(control);
        if (count > 4000000 - work) throw ValidationError("Fold preview routing work limit exceeded");
        work += count;
    };
    // A view without a stable-ID index is indexed here on first use, so a
    // function with many references pays one pass per family, not one per field.
    // One record family per type; the rows stay owned by the retained model.
    std::unordered_map<std::type_index, std::unordered_map<std::string_view, const void*>> indexes;
    const auto shared = model.fixed_name_index();
    const auto lookup = [&]<class T>(const ProjectRecords<T>& records, std::string_view id) -> const T* {
        // The project keeps every family's IDs indexed once; a hash table per call is only for views without it.
        if constexpr (std::is_same_v<T, ProjectSymbol> || std::is_same_v<T, Contribution> || std::is_same_v<T, ProjectReference>
                      || std::is_same_v<T, OpaqueType> || std::is_same_v<T, FoldGroup> || std::is_same_v<T, FoldMember>
                      || std::is_same_v<T, FoldEmission>)
            if (!records.has_id_index() && shared) {
                charge();
                return find_by_id(shared.get(), records, id);
            }
        if (records.has_id_index()) {
            charge();
            return records.find_id(id);
        }
        auto [at, fresh] = indexes.try_emplace(std::type_index(typeid(T)));
        if (fresh) {
            charge(records.size());
            at->second.reserve(records.size());
            for (const auto& row : records) at->second.try_emplace(row.id, &row);
        }
        charge();
        const auto row = at->second.find(id);
        return row == at->second.end() ? nullptr : static_cast<const T*>(row->second);
    };
    const auto diagnose = [&](const Reference& field, std::string_view reason) {
        if (input.diagnostics.size() < 256) input.diagnostics.push_back(std::string(reason) + ": " + field.native_id);
    };
    std::unordered_set<std::string_view> defined_members, members_elsewhere, active_ids;
    std::vector<const FoldGroup*> active_groups;
    for (const auto& copy : model.fold_emissions()) {
        charge();
        if (!copy.enabled) continue;
        const auto* member = lookup(model.fold_members(), copy.member_id);
        const auto* group = member ? lookup(model.fold_groups(), member->group_id) : nullptr;
        if (!group) throw ValidationError("Fold preview has a missing source dependency");
        (copy.unit_id == unit.id ? defined_members : members_elsewhere).insert(member->id);
        if (active_ids.insert(group->id).second) active_groups.push_back(group);
        if (defined_members.size() > 65536 || members_elsewhere.size() > 65536 || active_groups.size() > 65536)
            throw ValidationError("Fold preview routing index limit exceeded");
    }
    std::unordered_map<std::string_view, const FoldReferenceChoice*> choices;
    for (const auto& choice : model.fold_choices()) {
        charge();
        if (choice.unit_id != unit.id) continue;
        const bool exact = emission && choice.context == FoldSourceContext::Emission && choice.source_id == emission->id;
        const bool member = emission && choice.context == FoldSourceContext::Member && choice.source_id == emission->member_id;
        const bool canonical = !emission && choice.context == FoldSourceContext::Canonical;
        if (!exact && !member && !canonical) continue;
        const auto at = choices.find(choice.reference_id);
        if (at == choices.end()) choices.emplace(choice.reference_id, &choice);
        else if (exact) at->second = &choice; // Emission choices override member defaults, as in export.
        if (choices.size() > 65536) throw ValidationError("Fold preview choice index limit exceeded");
    }
    const bool owns_layout = comparison_unit_owns_layout(model, unit);
    std::unordered_map<std::string_view, bool> verified;
    if (source) verified.emplace(source->id, true);
    const auto verified_group = [&](const FoldGroup& group) {
        const auto known = verified.find(group.id);
        if (known != verified.end()) return known->second;
        if (verified.size() >= 64) throw ValidationError("The fold preview exceeded the limit for verifying relocation targets");
        const auto proof = compiler ? detail::preview_fold_with_bytes(model,image,group.id,compiler,control)
            : preview_fold_verification(model, image, group.id, control);
        const bool valid = proof.valid && !group.verification_digest.empty() && group.verification_digest == proof.dependency_digest;
        verified.emplace(group.id, valid);
        return valid;
    };
    for (auto& field : input.references) {
        charge();
        if (field.state == ReferenceState::Rejected) continue;
        if (replicas && field.state == ReferenceState::Accepted && !field.target_absolute_value) {
            if (replica_reads) {
                const auto weak = field.weak_target && field.native_target.starts_with("weak:");
                replica_reads->insert({weak ? ReplicaRouteRead::Kind::Weak : ReplicaRouteRead::Kind::Target,
                                       weak ? field.native_target.substr(5) : field.native_target, {}});
            }
            const bool chosen = choices.contains(field.native_id);
            if (route_replica_reference(field, *replicas, image, unit,
                                        [&](std::string_view reason) { diagnose(field, reason); })) {
                if (chosen) diagnose(field, "Replica target conflicts with a fold choice");
                continue;
            }
        }
        if (field.weak_target) continue;
        if (field.no_name && field.native_id.empty()) continue; // From add_unnamed_addresses.
        if (field.state != ReferenceState::Accepted) { diagnose(field, "Unresolved copied reference requires review"); continue; }
        if (field.no_name && !emission) continue; // In its own module, a reference without a target compares as it does without units.
        if (field.target_absolute_value) {
            // Fixed constants remain external across physical and copied units.
            // They have no image address, local branch offset or folded target.
            if (field.type != 6 || field.width != 4 || field.target_address || field.target_storage
                || field.local_target_offset || choices.contains(field.native_id))
                diagnose(field, "The image, storage or fold details conflict with the fixed relocation");
            // Only the object of the unit that owns the defining module's layout defines the symbol; other
            // units, copied emissions included, refer to it as an undefined external.
            if (const auto* target = lookup(model.symbols(), field.native_target); target && target->absolute_value) {
                if (owns_layout && !target->absolute_module_id.empty() && target->absolute_module_id == unit.module_id)
                    field.coff_target_location = Location::Absolute;
                else if (field.coff_target_location == Location::Absolute)
                    field.coff_target_location.reset();
            }
            continue;
        }
        if (!field.target_address || *field.target_address < image.image_base()) {
            diagnose(field, "Copied reference has no original target anchor"); continue;
        }
        const auto destination = static_cast<std::int64_t>(*field.target_address - image.image_base()) + field.addend;
        if (destination < 0 || destination > UINT32_MAX) { diagnose(field, "Copied reference destination exceeds RVA coordinates"); continue; }
        if (const auto at = choices.find(field.native_id); at != choices.end()) {
            const auto* member = lookup(model.fold_members(), at->second->target_member_id);
            const auto* group = member ? lookup(model.fold_groups(), member->group_id) : nullptr;
            if (!group || member->declaration != DeclarationStatus::Verified || !verified_group(*group)) {
                diagnose(field, "The copied relocation target needs a current verification record and declaration"); continue;
            }
            const bool defined = defined_members.contains(member->id);
            if (!defined && member->binding == SymbolBinding::Local) {
                diagnose(field, "Copied local target has no definition in this comparison unit"); continue;
            }
            const auto addend = destination - group->start.value;
            if (addend < INT32_MIN || addend > INT32_MAX) { diagnose(field, "Copied target addend exceeds signed i386 range"); continue; }
            field.target_name = member->name; field.native_target = member->id; field.addend = addend;
            field.target_address = std::uint64_t(image.image_base()) + group->start.value;
            field.target_storage = defined ? std::optional{Storage::Code} : std::nullopt;
            // The member decides, not the module where the linker put the body: a local member that the unit defines is
            // the unit's own static, and an external that the unit doesn't define is another object's.
            field.mapped_own_static = member->binding == SymbolBinding::Local;
            const auto* body = lookup(model.contributions(), group->contribution_id);
            field.mapped_in_another_module = !field.mapped_own_static && !defined
                && ((body && body->module_id != unit.module_id) || members_elsewhere.contains(member->id));
            field.local_target_offset.reset();
            if (emission && source && field.type == 20 && member->id == emission->member_id && destination >= source->start.value
                && destination < std::int64_t(source->start.value) + static_cast<std::int64_t>(source->size))
                field.local_target_offset = static_cast<std::uint32_t>(destination - source->start.value);
            continue;
        }
        if (source && emission && field.type == 20 && field.offset && field.offset <= input.bytes.size()
            && input.bytes[field.offset - 1] != std::byte{0xe8} && destination >= source->start.value
            && destination < std::int64_t(source->start.value) + static_cast<std::int64_t>(source->size)) {
            const auto* owner = lookup(model.contributions(), source->contribution_id);
            const auto* section = owner ? lookup(model.sections(), owner->section_id) : nullptr;
            if (!section) throw ValidationError("Copied branch has no source section");
            field.target_name = section->name; field.native_target = "emission:" + emission->id;
            field.target_address = std::uint64_t(image.image_base()) + source->start.value;
            field.target_storage = Storage::Code; field.addend = destination - source->start.value;
            field.local_target_offset = static_cast<std::uint32_t>(field.addend);
            continue;
        }
        bool folded = false;
        for (const auto* group : active_groups) {
            charge();
            if (field.native_target == group->body_symbol_id || (destination >= group->start.value
                && destination < std::int64_t(group->start.value) + static_cast<std::int64_t>(group->size))) { folded = true; break; }
        }
        if (folded) { diagnose(field, "Active folded target requires a reviewed choice for this occurrence"); continue; }
        // Physical dependencies are defined only in the unit's owned residual
        // layout. A foreign emission must not borrow its source module's storage.
        const ProjectSymbol* symbol = nullptr;
        const Contribution* owner = nullptr;
        std::optional<Rva> address;
        if (field.native_target.starts_with("anchor:")) {
            owner = lookup(model.contributions(), std::string_view(field.native_target).substr(7));
            if (owner) { address = owner->rva; field.target_name = stored_format::anchor_prefix + owner->id; }
        } else {
            symbol = lookup(model.symbols(), field.native_target);
            if (symbol) { address = symbol->rva; owner = lookup(model.contributions(), symbol->contribution_id); }
        }
        bool defined = owns_layout && owner && address && owner->module_id == unit.module_id;
        if (defined) for (const auto* group : active_groups) {
            charge();
            if (group->contribution_id == owner->id && address->value >= group->start.value
                && address->value < std::uint64_t(group->start.value) + group->size) { defined = false; break; }
        }
        // A copy's references were read in the module of the body. In this unit, its own module decides.
        if (owner) {
            field.mapped_in_another_module = owner->module_id != unit.module_id;
            field.mapped_own_static = !field.mapped_in_another_module && symbol && symbol->binding == SymbolBinding::Local;
        }
        field.target_storage = defined
            ? std::optional{original_storage(image, storage(owner->kind), address->value, std::uint64_t(address->value) + 1)}
            : std::nullopt;
        if (!defined && symbol && symbol->binding == SymbolBinding::Local)
            diagnose(field, "Local physical dependency is outside this comparison unit");
    }
}
} // namespace

namespace {
// Image normalization dependency proofs retain this full source-field query
// range. Keep that footprint current when adding mapping-dependent reads here.
void original_literal_values(SymbolInput& input,const PeImage& image,const Listing& listing,const NativeTaskControl* control,
    const PostLinkPatchSet* compiler) {
    capture_real_literal_values_source(input,image,compiler,control);
    capture_numbered_data_source(input,image,compiler,control);
    std::set<std::pair<std::uint64_t,std::uint8_t>> checked;
    for(const auto& field:input.references) {
        detail::task_checkpoint(control);
        if(field.state==ReferenceState::Rejected || !field.target_value_hash || !field.target_address)continue;
        const auto literal=parse_real_literal_name(field.target_name);
        if(literal.status!=RealNameStatus::Value || !checked.emplace(*field.target_address,literal.width).second)continue;
        const auto begin=static_cast<std::uint32_t>(*field.target_address-image.image_base());
        ReferenceQuery query;query.mode=ReferenceQueryMode::SourceFieldsTouching;query.begin=Rva{begin};query.end=std::uint64_t(begin)+literal.width;
        const auto handle=listing.query_references(query);
        if(handle.total()>128) {if(input.diagnostics.size()<256)input.diagnostics.push_back("Competing source fields in a mapped real literal");continue;}
        const auto page=listing.reference_page(handle,0,128);
        if(std::ranges::any_of(page.entries,[](const auto& info){return info.reference.state==diffzilla::ReferenceState::Accepted;}))
            if(input.diagnostics.size()<256)input.diagnostics.push_back("Mapped real literal overlaps an accepted symbolic field");
    }
}
}

namespace {
// Routes the references of a unit. A route that gives a field another target leaves it without its library alias: the
// object then refers to that target's name.
template <class Route> void route_with_aliases(SymbolInput& input, const Route& route)
{
    std::map<std::uint32_t, StableId> aliased;
    for (const auto& field : input.references)
        if (!field.recorded_alias.empty()) aliased.emplace(field.offset, field.native_target);
    route();
    if (aliased.empty()) return;
    for (auto& field : input.references)
        if (const auto at = aliased.find(field.offset); at != aliased.end() && at->second != field.native_target) field.recorded_alias.clear();
}
}

SymbolInput project_symbol_input(const ProjectReadView& model, const PeImage& image, const Listing& listing,
    std::string_view selector, std::string_view module, const NativeTaskControl* control, bool exact_id,
    std::string_view comparison_unit, ProjectCaptureLimits limits, ProjectSymbolBounds* observed_bounds,
    const ProjectReplicaRoutes* replicas, const GroupedSectionNames* grouped, ProjectByteCache* compiler_cache,
    detail::FunctionStorageReads* storage_reads, ProjectWeakReads* weak_reads, ReplicaRouteReads* replica_reads)
{
    if (observed_bounds) *observed_bounds = {};
    if (limits.initialized_bytes > ProjectCaptureLimits::maximum_bytes ||
        limits.reference_fields > ProjectCaptureLimits::maximum_fields)
        throw ValidationError("One or more limits for reading the original are above the supported maximum");
    detail::task_checkpoint(control);
    if (!model.structurally_validated()) throw ValidationError("Open a validated mapping before comparing");
    const auto compiler = compiler_cache ? compiler_cache->capture(model,image,control) : nullptr;
    std::shared_ptr<const ProjectReplicaRoutes> prepared;
    if (model.required_features().contains("replicated-definitions")) {
        if (!replicas) replicas = (prepared = project_replica_routes(model, image, control)).get();
        else if (!replicas->matches(model, image))
            throw ValidationError("Replica routes describe another revision or image");
    } else if (replicas)
        throw ValidationError("Replica routes supplied for a model without replicated definitions");
    // A member of a group whose recorded policy is stale compares as recorded and says why (Model D, D10 and D20).
    const auto noted = [&](SymbolInput input) {
        if (replicas && replicas->stale_notes)
            if (const auto at = replicas->stale_notes->find(input.native_symbol); at != replicas->stale_notes->end()) {
                input.annotations.push_back(at->second);
                input.stale_replica_reason = at->second;
            }
        return input;
    };
    std::optional<GroupedSectionNames> owned_grouped;
    if (model.required_features().contains("grouped-section-names") && !grouped)
        grouped = &owned_grouped.emplace(grouped_section_names(model, {}, control));
    // The emitted COFF section: a reviewed grouped name, else the logical section.
    const auto place = [&](SymbolInput& input) {
        if(compiler)input.annotations.push_back("Compiler-preimage bytes; raw source "+compiler->image_sha256()+"; patch set "+compiler->sha256());
        else if (model.required_features().contains("post-link-patches"))
            input.diagnostics.push_back("Post-link mapping is present; diffzilla uses raw executable bytes without expected-patch handling");
        const auto* owner = find(model, model.contributions(), input.native_owner);
        const auto* section = owner ? find(model, model.sections(), owner->section_id) : nullptr;
        if (section) input.section_name = section->name;
        if (!grouped || !owner) return;
        input.grouped_sections_reviewed = true;
        if (const auto at = grouped->names.find(owner->id); at != grouped->names.end()) input.section_name = at->second.name;
    };
    const auto physical = [&](bool pinned) {
        auto input = physical_symbol_input(model, image, listing, selector, module, control, pinned, {}, limits, observed_bounds, compiler.get(), storage_reads);
        // Only these can send a reference somewhere else. A weak alias alone changes nothing about the other references.
        const bool routed = !comparison_unit.empty() || !model.fold_groups().empty() || !model.comparison_units().empty() || replicas;
        if (routed || model.required_features().contains("weak-externals")) {
            const auto* owner = find(model, model.contributions(), input.native_owner);
            // A representative alias output is defined in its home unit, at the
            // projected home placement of its reviewed (byte-equal) original.
            const auto* moved = replicas ? replica_alias(*replicas, input.native_symbol) : nullptr;
            if (moved && (!replica_alias_output(*moved) ||
                          (!comparison_unit.empty() && resolve_comparison_unit(model, comparison_unit).id != moved->home_unit)))
                moved = nullptr;
            const auto unit = resolve_comparison_unit(model, moved ? std::string_view(moved->home_unit)
                : comparison_unit.empty() ? std::string_view(owner->module_id) : comparison_unit);
            if (!moved && unit.module_id != owner->module_id) throw ValidationError("Physical symbol belongs to another unit's module");
            if (!comparison_unit_owns_layout(model, unit))
                throw ValidationError("Selected unit does not own this physical layout; select its emitted occurrence instead");
            input.native_unit = unit.id;
            if (replicas && replica_reads)
                replica_reads->insert({ReplicaRouteRead::Kind::Definition, input.native_symbol, unit.id});
            apply_project_weak_projections(input, model, image, listing, unit, nullptr, nullptr, control, replicas,
                                           weak_reads, storage_reads, replica_reads);
            if (routed) route_with_aliases(input, [&] {
                route_unit_references(input, model, image, nullptr, nullptr, unit, control, replicas, compiler, replica_reads);
            });
            if (replicas) route_replica_selection(input, *replicas, model, unit);
            if (moved) input.address = std::uint64_t(image.image_base()) + moved->home_start.value;
        }
        original_literal_values(input,image,listing,control,compiler.get());
        annotate_generated_symbol(input,model.toolchain(),control);
        input.pending_masks=model.diff_configuration().mask_policy().enabled && !model.diff_configuration().masks().empty();
        place(input);
        return input;
    };
    if (find(model, model.symbols(), selector)) return noted(physical(true));
    const auto* emission = find(model, model.fold_emissions(), selector);
    if (!emission) return noted(physical(exact_id));
    if (!emission->enabled) throw ValidationError("Selected fold emission is disabled");
    const auto* member = find(model, model.fold_members(), emission->member_id);
    const auto* group = member ? find(model, model.fold_groups(), member->group_id) : nullptr;
    if (!member || !group) throw ValidationError("Selected emission has missing declaration/source dependencies");
    const auto unit = resolve_comparison_unit(model, emission->unit_id);
    if (!comparison_unit.empty() && resolve_comparison_unit(model, comparison_unit).id != unit.id)
        throw ValidationError("Selected emission belongs to another comparison unit");
    if (!module.empty() && unit.module_id != module) throw ValidationError("Selected emission belongs to another module");
    const auto proof = compiler ? detail::preview_fold_with_bytes(model,image,group->id,compiler,control)
        : preview_fold_verification(model, image, group->id, control);
    if (!proof.valid || group->verification_digest.empty() || group->verification_digest != proof.dependency_digest
        || member->declaration != DeclarationStatus::Verified)
        throw ValidationError("The selected copy needs a current source verification record and declaration");
    auto input = physical_symbol_input(model, image, listing, group->body_symbol_id, {}, control, true, group->id, limits, observed_bounds, compiler.get(), storage_reads);
    if (input.size != group->size || member->size != group->size)
        throw ValidationError("Selected emission extent disagrees with its verified physical source");
    input.name = member->name; input.native_member = member->id;
    input.native_emission = emission->id; input.native_unit = unit.id;
    apply_project_weak_projections(input, model, image, listing, unit, emission, group, control, replicas, weak_reads,
                                   storage_reads);
    route_with_aliases(input, [&] { route_unit_references(input, model, image, emission, group, unit, control, replicas, compiler); });
    std::unordered_set<std::string_view> other_members;
    for (const auto& other : model.fold_emissions()) {
        detail::task_checkpoint(control);
        if (other.enabled && other.unit_id == unit.id && other.id != emission->id) other_members.insert(other.member_id);
    }
    for (const auto& declaration : model.fold_members()) {
        detail::task_checkpoint(control);
        if (other_members.contains(declaration.id) && declaration.name == member->name) {
            input.diagnostics.push_back("Several emitted identities share this linkage name in the selected unit");
            break;
        }
    }
    original_literal_values(input,image,listing,control,compiler.get());
    annotate_generated_symbol(input,model.toolchain(),control);
    input.pending_masks=model.diff_configuration().mask_policy().enabled && !model.diff_configuration().masks().empty();
    place(input);
    return noted(std::move(input));
}

namespace {
// The image section that holds an address once loaded.
const ImageSection* loaded_section_at(const PeImage& image, std::uint32_t rva)
{
    for (const auto& section : image.sections())
        if (rva >= section.rva && rva < std::uint64_t(section.rva) + loaded_section_size(section)) return &section;
    return nullptr;
}
Storage section_storage(const ImageSection& section)
{
    constexpr std::uint32_t code = 0x00000020, executable = 0x20000000, uninitialized = 0x00000080, writable = 0x80000000;
    return section.characteristics & (code | executable) ? Storage::Code
        : section.characteristics & uninitialized ? Storage::Bss
        : section.characteristics & writable ? Storage::Data : Storage::ReadOnlyData;
}
// The bytes of [begin, end) as loading maps them: what the file holds, then the zeros the rest of the section gets.
std::vector<std::byte> loaded_bytes(const PeImage& image, const ImageSection& section, std::uint32_t begin, std::uint64_t end)
{
    std::vector<std::byte> bytes(static_cast<std::size_t>(end - begin));
    const auto in_file = std::min<std::uint64_t>(end, std::uint64_t(section.rva) + std::min(section.raw_size, loaded_section_size(section)));
    if (in_file > begin) {
        const auto read = image.read(Rva{begin}, in_file - begin);
        std::ranges::copy(read, bytes.begin());
    }
    return bytes;
}
std::uint32_t little32(std::span<const std::byte> bytes, std::size_t at)
{
    std::uint32_t value = 0;
    for (unsigned n = 0; n < 4; ++n) value |= std::to_integer<std::uint32_t>(bytes[at + n]) << (n * 8);
    return value;
}
// A binder's target as a comparison names it: the symbol's linkage name, or an anchor's exported spelling.
// None when the target has no name: the field is then marked as having none (Reference::no_name).
std::optional<std::string> bound_name(const ProjectReadView& model, const StableId& target)
{
    if (target.starts_with("anchor:")) return stored_format::anchor_prefix + target.substr(7);
    const auto* symbol = find(model, model.symbols(), target);
    return symbol && !symbol->name.empty() ? std::optional(symbol->name) : std::nullopt;
}
// Whether `jmp [slot]` is here, with a slot of the import address table.
bool import_jump(const PeImage& image, std::uint32_t address)
{
    if (!image.file_offset(Rva{address}, 6)) return false;
    const auto bytes = image.read(Rva{address}, 6);
    if (bytes[0] != std::byte{0xff} || bytes[1] != std::byte{0x25}) return false;
    const auto slot = std::uint64_t{little32(bytes, 2)} - image.image_base();
    const auto slots = import_address_table(image);
    return slots && slot >= slots->start.value && slot < slots->end;
}
// Watcom functions share code, so a branch or a table slot can lead into the middle of another function. A names list
// gives that function no size, so the binder does not say that the address is in it. It is, if no other name is between.
// The jumps to imported functions that a linker adds are in no function.
std::optional<ReferenceBinding> inside_unsized_function(const ProjectReadView& model, const detail::NamedSymbolIndex& index,
                                                        const PeImage& image, std::uint32_t address)
{
    if (import_jump(image, address)) return std::nullopt;
    const auto section = index.section_of(Rva{address});
    if (!section) return std::nullopt;
    const auto starts = index.named_starts(*section);
    const auto after = std::ranges::upper_bound(starts, address);
    if (after == starts.begin()) return std::nullopt;
    const auto start = *std::prev(after);
    auto binding = index.binder().bind(Rva{start});
    if (!binding || binding->addend) return std::nullopt;
    const auto* function = find(model, model.symbols(), binding->target_id);
    if (!function || function->kind != SymbolKind::Function || function->size) return std::nullopt;
    binding->addend = std::int64_t{address} - start;
    return binding;
}
// A field holding an address that nothing in the original names: compared as no name, shown with the address.
void name_nothing(Reference& reference, std::uint64_t address)
{
    reference.target_name.clear();
    reference.no_name = true;
    reference.observed_address = address;
}
}

namespace {
std::shared_ptr<const NoModuleOriginal> capture_ownerless_symbol(const ProjectReadView& model, const PeImage& image,
    const Listing& listing, std::string_view symbol_id, const detail::NamedSymbolIndex& index,
    ProjectCaptureLimits limits, bool match_by_name, const NativeTaskControl* control)
{
    if (limits.initialized_bytes > ProjectCaptureLimits::maximum_bytes ||
        limits.reference_fields > ProjectCaptureLimits::maximum_fields)
        throw ValidationError("One or more limits for reading the original are above the supported maximum");
    detail::task_checkpoint(control);
    if (!model.structurally_validated() || image.sha256() != model.image().sha256 || image.image_base() != model.image().image_base
        || image.image_size() != model.image().image_size)
        throw ValidationError("Diff requires the mapping's verified original image");
    if (index.image_sha256() != image.sha256() || index.model().mapping_digest() != model.mapping_digest())
        throw ValidationError("The named index belongs to another revision or image");
    const auto key = std::string(symbol_id) + '\0' + std::to_string(limits.initialized_bytes) + '\0'
        + std::to_string(limits.reference_fields) + (match_by_name ? "name-pair" : "rank-only");
    if (auto kept = index.ownerless(key)) return kept;
    const auto* symbol = find(model, model.symbols(), symbol_id);
    if (!symbol) throw MissingMappedSymbol("No mapped symbol has this stable ID");
    if (!symbol->contribution_id.empty()) throw ValidationError("A module owns this symbol; compare it through its module");
    if (match_by_name && !index.ownership().eligible(*symbol))
        throw ValidationError("A module owns a symbol of this name; compare it through its module");
    if (!symbol->rva) throw MissingMappedSymbol("This symbol has no address in the original");
    // A function's jump tables, if it has a lead, come before its entry.
    if (symbol->lead) detail::validate_symbol_lead_image(*symbol, image);
    const auto entry = symbol->rva->value;
    const auto begin = symbol->extent_start().value;
    const auto* section = loaded_section_at(image, entry);
    if (!section) throw ValidationError("The symbol's address is outside every section of the original");
    const auto section_end = std::uint64_t(section->rva) + loaded_section_size(*section);
    auto result = std::make_shared<NoModuleOriginal>();
    auto& input = result->input;
    input.name = symbol->name;
    input.native_symbol = symbol->id;
    input.address = std::uint64_t(image.image_base()) + begin;
    input.lead = symbol->lead;
    input.storage = section_storage(*section);
    result->kind = symbol->kind;
    result->seh_by_toolchain = toolchain_profile(model.toolchain()).except_list;
    const auto logical = index.section_of(*symbol->rva);
    if (logical) input.section_name = model.sections()[*logical].name;
    // The window: up to the next name, else to the end of the logical section.
    std::uint64_t window = logical ? std::min(section_end, model.sections()[*logical].end) : section_end;
    if (const auto next = index.next_named_start(*symbol->rva)) window = std::min<std::uint64_t>(window, *next);
    const bool code = input.storage == Storage::Code && symbol->kind == SymbolKind::Function;
    std::uint64_t end = 0;
    if (symbol->size && *symbol->size) {
        if (*symbol->size > section_end - entry) throw ValidationError("The names list gives this symbol a size past the end of its section");
        end = entry + *symbol->size;
        input.extent_source = ExtentSource::Mapping;
        result->extent = "mapped";
    } else if (code) {
        // Discovery stops at every named function, so its end is the original's own. It finds only the code that the entry
        // leads to. A Watcom function can have more code, which only other functions jump to, so its end has to show fill.
        const auto profile = toolchain_profile(model.toolchain());
        const bool filled = profile.function_fill.alignment != 0;
        const auto found = index.discover(image, *symbol->rva, control);
        if (found->complete && found->safe_layout && !found->membership_ambiguous && !found->limited
            && found->primary.start.value == entry && found->primary.end > entry && found->primary.end <= window
            && (found->primary.end == window || !filled || detail::compiler_fill_size(loaded_bytes(image, *section, static_cast<std::uint32_t>(found->primary.end),
                    std::min<std::uint64_t>(window, found->primary.end + 32)), found->primary.end, profile, true))) {
            end = found->primary.end;
            input.extent_source = ExtentSource::Inferred;
            result->extent = "discovered";
        }
    }
    if (!end) {
        result->window_pending = true;
        end = window;
        input.extent_source = ExtentSource::Inferred;
        if (input.storage != Storage::Bss && end - begin > limits.initialized_bytes) {
            end = begin + limits.initialized_bytes;
            result->window_capped = true;
        }
    }
    if (input.storage != Storage::Bss && end - begin > limits.initialized_bytes)
        throw ValidationError("The selected range exceeds the limit for reading original bytes (" +
                              std::to_string(limits.initialized_bytes) + " bytes)");
    input.size = end - begin;
    const auto recorded = input.storage;
    input.storage = original_storage(image, recorded, begin, end);
    note_section_fill(input, image, recorded, begin, end, false);
    if (input.storage != Storage::Bss) input.bytes = loaded_bytes(image, *section, begin, end);
    if (code && symbol->lead) input.storage_ranges.push_back({0, symbol->lead, StorageRangeKind::Data});
    input.annotations.push_back(match_by_name
        ? "No module owns this symbol: the symbol comparison pairs it by its exact name"
        : "No module owns this symbol");
    if (code) {
        detail::CodeFieldRequest request;
        request.begin = begin;
        request.end = end;
        request.fields_begin = begin;
        request.fields_end = end;
        request.label = symbol->name;
        if (logical) {
            const auto starts = index.named_starts(*logical);
            const auto first = std::ranges::lower_bound(starts, begin);
            const auto last = std::ranges::lower_bound(starts, end);
            request.starts = std::span<const std::uint32_t>(first, last);
        }
        request.seh = "comparison";
        request.note_room = 0;
        auto found = detail::propose_code_fields(index.model(), image, request, index.binder(), index.metadata(), control);
        // The jump through a table can be in another function that this one runs into. The proof has already read the slots.
        const auto tables = listing.table_leads(image, control);
        if (const auto* lead = symbol->lead ? tables->at(entry) : nullptr)
            if (lead->size == symbol->lead) {
                std::erase_if(found.fields, [&](const detail::CodeField& field) { return field.source < entry; });
                for (const auto at : lead->slots())
                    found.fields.push_back({at, RelocationKind::Dir32, little32(input.bytes, at - begin) - image.image_base(), false, {}});
            }
        // An immediate reads as a number above when nothing in the mapping is at its address. A base relocation says that
        // it is an address, and constants without a name need to know that.
        std::ranges::sort(found.fields, {}, &detail::CodeField::source);
        const auto known = found.fields.size();
        for (auto at = std::ranges::lower_bound(tables->fields, begin); at != tables->fields.end() && *at + 4ull <= end; ++at) {
            const auto same = std::ranges::lower_bound(found.fields.begin(), found.fields.begin() + known, *at, {}, &detail::CodeField::source);
            if (same == found.fields.begin() + known || same->source != *at)
                found.fields.push_back({*at, RelocationKind::Dir32, little32(input.bytes, *at - begin) - static_cast<std::uint32_t>(image.image_base()), false, {}});
        }
        if (found.limited) input.diagnostics.push_back("Code analysis of the original reached a resource ceiling");
        if (found.fields.size() > limits.reference_fields)
            throw ValidationError("The selected comparison has more relocations than the limit (" +
                                  std::to_string(limits.reference_fields) + " fields)");
        const bool before = toolchain_profile(model.toolchain()).jump_tables == JumpTables::BeforeFunction;
        for (const auto& field : found.fields) {
            Reference reference;
            reference.offset = field.source - begin;
            reference.type = field.kind == RelocationKind::Dir32 ? 6 : 20;
            reference.address_in_image = before && (reference.type == 20 || std::ranges::binary_search(tables->fields, field.source));
            if (field.absolute) {
                reference.target_name = "__except_list";
                reference.target_absolute_value = 0;
                result->seh.push_back(std::move(reference));
                continue;
            }
            // Relocations in code are real where they are found. A field the binder names nothing for compares as no name.
            name_nothing(reference, std::uint64_t(image.image_base()) + field.observed);
            auto binding = index.binder().bind(Rva{field.observed});
            if (!binding && before && (field.kind == RelocationKind::Rel32 || field.source < entry))
                binding = inside_unsized_function(model, index, image, field.observed);
            if (binding)
                if (auto name = bound_name(model, binding->target_id)) {
                    reference.no_name = false;
                    reference.observed_address.reset();
                    reference.addend = binding->addend;
                    reference.native_target = binding->target_id;
                    reference.target_name = std::move(*name);
                    reference.target_address = std::uint64_t(image.image_base()) + field.observed - binding->addend;
                }
            if (field.observed >= begin && field.observed < end) reference.local_target_offset = field.observed - begin;
            input.references.push_back(std::move(reference));
        }
        std::ranges::sort(input.references, {}, &Reference::offset);
        std::ranges::sort(result->seh, {}, &Reference::offset);
    }
    if (model.required_features().contains("post-link-patches"))
        input.diagnostics.push_back("Post-link mapping is present; diffzilla uses raw executable bytes without expected-patch handling");
    add_named_starts(input, model, image, listing);
    original_literal_values(input, image, listing, control, nullptr);
    annotate_generated_symbol(input, model.toolchain(), control);
    input.pending_masks = model.diff_configuration().mask_policy().enabled && !model.diff_configuration().masks().empty();
    return index.keep_ownerless(key, std::move(result));
}
} // namespace

std::shared_ptr<const NoModuleOriginal> ownerless_symbol_input(const ProjectReadView& model, const PeImage& image,
    const Listing& listing, std::string_view symbol_id, const detail::NamedSymbolIndex& index,
    ProjectCaptureLimits limits, const NativeTaskControl* control)
{
    return capture_ownerless_symbol(model, image, listing, symbol_id, index, limits, true, control);
}

std::shared_ptr<const NoModuleOriginal> ownerless_ranking_input(const ProjectReadView& model, const PeImage& image,
    const Listing& listing, std::string_view symbol_id, const detail::NamedSymbolIndex& index,
    ProjectCaptureLimits limits, const NativeTaskControl* control)
{
    return capture_ownerless_symbol(model, image, listing, symbol_id, index, limits, false, control);
}

NoModulePair complete_with_object(const NoModuleOriginal& original, const SymbolInput& yours, const PeImage& image,
                                  const Listing& listing, const detail::NamedSymbolIndex& index,
                                  const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    NoModulePair out{original.input, original.extent};
    auto& input = out.original;
    const bool code = input.storage == Storage::Code && original.kind == SymbolKind::Function;
    if (original.window_pending) {
        // The next name and the capture limit only bound what is read: a name can sit inside the symbol, and the
        // limit is no end at all. So nothing here says where the original ends, and the size never confirms.
        input.extent_source = ExtentSource::FromObject;
        // The jump tables in a function's lead are each side's own. Only the code after them gets the object's size.
        if (const auto size = yours.size - yours.lead + input.lead; size <= input.size) {
            input.size = size;
            out.extent = "from-object";
            input.annotations.push_back("Nothing records where the original ends, so its size is your object's: size unconfirmed");
        } else {
            out.extent = "next-name";
            input.annotations.push_back("Nothing records where the original ends, so it is read up to the next name: size unconfirmed");
            if (original.window_capped && yours.size > input.size)
                input.diagnostics.push_back("The original's end lies past the limit for reading original bytes");
        }
        if (input.bytes.size() > input.size) input.bytes.resize(static_cast<std::size_t>(input.size));
        std::erase_if(input.references, [&](const Reference& field) { return field.offset + std::uint64_t(field.width) > input.size; });
    }
    if (code) {
        const auto entry = static_cast<std::uint32_t>(input.address - image.image_base() + input.lead);
        name_original_branches(input, index.model(), listing, entry, {}, control);
        if (auto problem = detail::table_lead_problem(*listing.table_leads(image, control), image.image_base(), entry, input.lead,
                                                      input.address - image.image_base() + input.size); !problem.empty())
            input.diagnostics.push_back(std::move(problem));
    }
    if (code && !original.seh.empty()
        && (original.seh_by_toolchain || std::ranges::any_of(yours.references, [](const Reference& field) {
               return field.target_name == "__except_list"; })))
        for (const auto& field : original.seh)
            if (field.offset + std::uint64_t(field.width) <= input.size) input.references.push_back(field);
    if (!code && input.storage != Storage::Bss) {
        // Data is positional: each of your address fields is checked against the original's bytes at its offset.
        const auto& fields = out.data_fields.emplace(detail::data_field_evidence(input.bytes, input.size, yours, image, index, control));
        for (const auto& field : fields) {
            Reference reference;
            reference.offset = field.offset;
            reference.type = 6;
            if (field.agrees) {
                reference.target_name = field.your_target;
                reference.addend = field.your_addend;
                if (field.your_target_address &&
                    field.original_value == static_cast<std::uint32_t>(*field.your_target_address + field.your_addend)) {
                    reference.target_address = field.your_target_address;
                    reference.native_target = field.your_target_id;
                } else {
                    reference.target_absolute_value = field.your_absolute_value;
                }
            } else {
                // The bytes are some other address, or none: shown, and never equal.
                reference.state = ReferenceState::Observed;
                name_nothing(reference, field.original_value);
                if (!field.original_is_address) {
                    reference.observed_address.reset(); // Not an address in the original at all.
                } else if (!field.original_target.empty()) {
                    reference.no_name = false;
                    reference.observed_address.reset();
                    reference.target_name = field.original_target;
                    reference.addend = field.original_addend;
                    reference.native_target = field.original_target_id;
                    reference.target_address = std::uint64_t(field.original_value) - field.original_addend;
                }
            }
            input.references.push_back(std::move(reference));
        }
        if (!fields.empty()) original_literal_values(input, image, listing, control, nullptr);
    }
    if (input.storage == Storage::Code && !code && input.size) {
        input.storage_ranges.push_back({0, static_cast<std::uint32_t>(input.size), StorageRangeKind::Data});
        input.annotations.push_back("Named data in executable storage");
    }
    std::ranges::stable_sort(input.references, {}, &Reference::offset);
    return out;
}

std::string object_key(std::string_view path, std::optional<std::string_view> member)
{
    std::string key = "object:";
    key.reserve(key.size() + path.size() + (member ? member->size() + 1 : 0));
    for (const char c : path) key += c == '\\' ? '/' : c;
    if (member) {
        key += '|';
        key += *member;
    }
    return key;
}

bool comdat_symbol(const Object& object, const Symbol& symbol)
{
    if (!symbol.section) return false;
    const auto& section = object.sections()[*symbol.section];
    return (section.characteristics & 0x1000) != 0 || section.selection != 0;
}

bool rebuilt_definition(const Object& object, const Symbol& symbol)
{
    if (symbol.section_symbol || symbol.marker() || symbol.name.empty()) return false;
    // Exported contribution anchors name storage, not a definition.
    if (symbol.name.starts_with(stored_format::anchor_prefix)) return false;
    if (symbol.location != Location::Defined && symbol.location != Location::Common) return false;
    if (!symbol.section) return symbol.location == Location::Common;
    const auto storage = object.sections()[*symbol.section].storage;
    if (storage == Storage::Metadata) return false;
    return symbol.function() || storage != Storage::Code || symbol.storage_class == 2;
}

bool discardable_comdat(const Object& object, const Symbol& symbol)
{
    return symbol.storage_class == 2 && !symbol.section_symbol && comdat_symbol(object, symbol) &&
           !numbered_compiler_name(symbol.name);
}

std::string comdat_copy_digest(const Object& object, const Symbol& symbol)
{
    if (!symbol.section) return {};
    const auto& section = object.sections()[*symbol.section];
    std::string text = std::to_string(symbol.value) + ':' + std::to_string(section.size) + ':';
    const auto bytes = object.bytes(section);
    text.append(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    for (const auto& relocation : section.relocations) {
        text += '\x1e' + std::to_string(relocation.offset) + ':' + std::to_string(relocation.raw_type) + ':' +
                std::to_string(relocation.addend) + ':';
        if (relocation.target < object.symbols().size()) {
            const auto& target = object.symbols()[relocation.target];
            text += numbered_compiler_name(target.name) ? std::string("numbered") : target.name;
        }
    }
    return sha256(text);
}

std::string object_identity(const ProjectReadView& model, const std::filesystem::path& file)
{
    const auto text = [](const std::filesystem::path& value) {
        const auto bytes = value.generic_u8string();
        return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    };
    const auto whole = std::filesystem::absolute(file).lexically_normal();
    if (const auto& configured = model.diff_configuration().rebuilt_root(); !configured.empty()) {
        const auto root = std::filesystem::absolute(
            resolve_settings_path(model.root(), configured)
                .lexically_normal());
        const auto inside = whole.lexically_relative(root);
        if (!inside.empty() && *inside.begin() != "..") return text(inside);
    }
    return text(whole);
}

namespace {
thread_local std::uint64_t decision_work = 0;
// Each comparison unit with the object it names: an explicit unit, else a module's own.
template <class Visit> void units_with_objects(const ProjectReadView& model, Visit visit)
{
    const auto resolved_settings=resolved_object_settings(model.diff_configuration(),model);
    const auto& object_settings=resolved_settings->units;
    std::set<std::string_view> explicit_modules;
    const auto object_of = [&](std::string_view id, const std::string& path) {
        const auto found = object_settings.find(StableId(id));
        return found != object_settings.end() && !found->second.object_path.empty() ? found->second.object_path : path;
    };
    for (const auto& unit : model.comparison_units()) {
        explicit_modules.insert(unit.module_id);
        ++decision_work;
        visit(unit.id, object_of(unit.id, unit.object_path));
    }
    for (const auto& module : model.modules())
        if (++decision_work, !explicit_modules.contains(module.id)) visit(module.id, object_of(module.id, module.object_path));
}
} // namespace

ObjectDecisions::ObjectDecisions(const ProjectReadView& model, const NativeTaskControl* control)
{
    units_with_objects(model, [&](std::string_view id, const std::string&) { taken_.emplace(id); });
    for (const auto& module : model.modules()) {
        ++decision_work;
        taken_.emplace(module.id);
    }
    // Only an object's key starts so; pairs and then masks, each in their saved order.
    for (const auto& pair : model.diff_configuration().pairs()) {
        ++decision_work;
        detail::task_checkpoint(control);
        if (pair.unit.starts_with("object:")) kept_[pair.unit].push_back({"pair", pair.id, pair.base_symbol});
    }
    for (const auto& mask : model.diff_configuration().masks()) {
        ++decision_work;
        detail::task_checkpoint(control);
        if (!mask.unit.starts_with("object:")) continue;
        const auto* symbol = mask.symbol.empty() ? nullptr : find(model, model.symbols(), mask.symbol);
        kept_[mask.unit].push_back({"mask", mask.id, symbol ? symbol->name : mask.symbol});
    }
}

std::optional<std::string> ObjectDecisions::key(std::string_view identity, std::optional<std::string_view> member) const
{
    ++decision_work;
    auto key = object_key(identity, member);
    return taken_.contains(key) ? std::nullopt : std::optional(std::move(key));
}

std::vector<StrandedDecision> ObjectDecisions::stranded(std::string_view identity, std::optional<std::string_view> member) const
{
    const auto key = this->key(identity, member);
    if (!key) return {};
    const auto found = kept_.find(*key);
    return found == kept_.end() ? std::vector<StrandedDecision>{} : found->second;
}

std::optional<std::string> object_decision_key(const ProjectReadView& model, std::string_view identity,
                                               std::optional<std::string_view> member)
{
    return ObjectDecisions(model).key(identity, member);
}

std::vector<StrandedDecision> stranded_object_decisions(const ProjectReadView& model, std::string_view identity,
                                                        std::optional<std::string_view> member)
{
    return ObjectDecisions(model).stranded(identity, member);
}

std::uint64_t object_decision_work() noexcept { return decision_work; }
void add_object_decision_work(std::size_t records) noexcept { decision_work += records; }

std::optional<StableId> ownerless_selection(const ProjectReadView& model, std::string_view selector,
                                            const NativeTaskControl* control, const detail::NameOwnership* names)
{
    // A name a module owns compares through its module, whichever of its symbols is selected.
    std::optional<detail::NameOwnership> built;
    const auto& ownership = names ? *names : built.emplace(model, control);
    if (const auto* symbol = find(model, model.symbols(), selector))
        return symbol->rva && ownership.eligible(*symbol) ? std::optional<StableId>(symbol->id) : std::nullopt;
    if (!ownership.eligible(selector)) return std::nullopt;
    const ProjectSymbol* found = nullptr;
    for (const auto& symbol : model.symbols()) {
        detail::task_checkpoint(control);
        if (symbol.name != selector || !symbol.rva) continue;
        if (found) throw ValidationError("Several symbols that no module owns have this name; select one by its stable ID");
        found = &symbol;
    }
    return found ? std::optional<StableId>(found->id) : std::nullopt;
}

SymbolPair select_base_pair_by_name(const Object& object, const ProjectReadView& model, const SymbolInput& original,
    std::string_view key, std::optional<std::string_view> explicit_name, const NativeTaskControl* control,
    const detail::NameOwnership* names)
{
    auto rule = explicit_name ? PairingRule::Explicit : PairingRule::Exact;
    if (!explicit_name)
        for (const auto& pair : model.diff_configuration().pairs())
            if (pair.unit == key && pair.target == original.native_symbol && (!names || !names->owned(pair.base_symbol))) {
                explicit_name = pair.base_symbol;
                rule = PairingRule::Saved;
                break;
            }
    if (const auto selected = find_definition(object, explicit_name ? *explicit_name : std::string_view(original.name), control)) {
        // Your static is never the original's external, nor your external the original's static: by name alone
        // they are not one symbol. A saved or explicit pair decides on its own.
        const auto* symbol = find(model, model.symbols(), original.native_symbol);
        const bool yours_external = object.symbols()[*selected].storage_class == 2;
        if (rule == PairingRule::Exact && symbol && (symbol->binding == SymbolBinding::External) != yours_external)
            throw MissingRebuiltDefinition(yours_external
                                               ? "Your object's definition with this name is external, and the original's is a static"
                                               : "Your object's definition with this name is a static, and the original's is external");
        return {*selected, rule};
    }
    if (explicit_name) throw MissingRebuiltDefinition("Your object does not define the symbol from the selected pair");
    throw MissingRebuiltDefinition("Your object has no definition with this linkage name");
}

NoModuleInputs no_module_inputs(const ProjectReadView& model, const PeImage& image, const Listing& listing,
                                const detail::NamedSymbolIndex& index, std::string_view symbol_id, const Object& object,
                                std::size_t base_index, ProjectCaptureLimits limits, const NativeTaskControl* control,
                                const OtherStatic& other_static)
{
    const auto original = ownerless_symbol_input(model, image, listing, symbol_id, index, limits, control);
    auto yours = read_paired_rebuilt_symbol(object, base_index, original->input, control);
    annotate_generated_symbol(yours, model.toolchain(), control);
    resolve_reference_addresses(yours, model, control, {}, {}, other_static);
    auto pair = complete_with_object(*original, yours, image, listing, index, control);
    trim_fill(pair.original, yours, object.symbols()[base_index].function() && original->kind == SymbolKind::Function, model.toolchain(), control);
    match_unnamed_data(pair.original, yours, object, image, model.toolchain(), control);
    match_repeated_bases(pair.original, yours, object, base_index, &image, model.toolchain(), control);
    if (pair.data_fields)
        std::erase_if(*pair.data_fields, [&](const detail::DataFieldEvidence& field) {
            return field.offset + 4ull > pair.original.size || field.offset + 4ull > pair.original.bytes.size();
        });
    return {std::move(pair.original), std::move(yours), std::move(pair.extent), std::move(pair.data_fields)};
}

bool function_symbol(const ProjectReadView& model, std::string_view id)
{
    const auto* symbol = find(model, model.symbols(), id);
    return symbol && symbol->kind == SymbolKind::Function;
}
namespace {
bool numbered_code_label(const Reference& field)
{
    const std::string_view name = field.target_name;
    return field.type == 6 && field.width == 4 && field.target_storage == Storage::Code
        && !field.local_target_offset && !field.weak_target && !field.coff_section_target
        && name.starts_with("$L") && name.size() > 2
        && std::ranges::all_of(name.substr(2), [](char c) { return c >= '0' && c <= '9'; });
}

// The size the object records for a function, also one that runs too far to be used for
// its extent: a label it reaches can belong to more than one function.
std::uint32_t function_length(const Symbol& symbol)
{
    return symbol.size ? static_cast<std::uint32_t>(*symbol.size) : symbol.refused_size.value_or(0);
}
}

struct CodeLabelIndex::Data {
    struct Module {
        std::vector<const ProjectSymbol*> functions;
        std::unordered_set<std::string_view> ambiguous;
        std::vector<std::uint64_t> reach;
    };
    struct Decisions {
        std::map<std::string_view, std::string_view> saved, reserved;
    };
    std::map<std::string_view, Decisions> decisions;
    std::map<std::string, Module, std::less<>> modules;
    std::unordered_set<std::string_view> excluded;
    std::shared_ptr<const ProjectNameIndex> fixed;
    std::unordered_map<std::string_view, std::vector<const ProjectSymbol*>> by_module;

    Data(const ProjectReadView& model, const NativeTaskControl* control) : fixed(model.fixed_name_index())
    {
        for (const auto& group : model.fold_groups()) excluded.insert(group.body_symbol_id);
        if (model.required_features().contains("replicated-definitions"))
            for (const auto& table : model.extra_tables()) if (table.path.starts_with("evidence/"))
                for (const auto& row : table.rows) {
                    detail::task_checkpoint(control);
                    if (row.size() == 6 && (row[1] == "replicated-copy-v1" || row[1] == "replicated-role-v1"))
                        excluded.insert(row[2]);
                }
        for (const auto& pair : model.diff_configuration().pairs()) {
            auto& [saved, reserved] = decisions[pair.unit];
            saved.emplace(pair.target, pair.base_symbol);
            if (!reserved.emplace(pair.base_symbol, pair.target).second) reserved[pair.base_symbol] = {};
        }
        if (!fixed) {
            std::unordered_map<std::string_view, std::string_view> owners;
            for (const auto& c : model.contributions()) owners.emplace(c.id, c.module_id);
            for (const auto& s : model.symbols()) {
                detail::task_checkpoint(control);
                if (s.kind != SymbolKind::Function || !s.rva) continue;
                if (auto owner = owners.find(s.contribution_id); owner != owners.end())
                    by_module[owner->second].push_back(&s);
            }
        }
    }

    const Module& functions_in(const std::string& module)
    {
        if (auto it = modules.find(module); it != modules.end()) return it->second;
        Module entry;
        auto& [functions, ambiguous, reach] = entry;
        if (fixed) {
            for (const auto& [key, s] : rows_named(fixed->symbols_by_module, module))
                if (s->kind == SymbolKind::Function && s->rva) functions.push_back(s);
        } else if (auto it = by_module.find(module); it != by_module.end()) functions = std::move(it->second);
        const auto start = [](const ProjectSymbol* s) { return s->rva->value; };
        std::ranges::sort(functions, {}, start);
        std::unordered_set<std::string_view> seen;
        for (const auto* s : functions) {
            if (!seen.insert(s->name).second) ambiguous.insert(s->name);
            reach.push_back(std::max(reach.empty() ? std::uint64_t{} : reach.back(), start(s) + s->size.value_or(0)));
        }
        return modules.emplace(module, std::move(entry)).first->second;
    }
};

std::optional<CodeLabelInputs> code_label_inputs(const ProjectReadView& model, const Object& object,
    std::size_t index, const SymbolInput& target, const SymbolInput& base, const NativeTaskControl* control,
    const CompareOptions& options)
{
    return CodeLabelIndex{}.inputs(model, object, index, target, base, control, options);
}

std::optional<CodeLabelInputs> CodeLabelIndex::inputs(const ProjectReadView& model, const Object& object,
    std::size_t index, const SymbolInput& target, const SymbolInput& base, const NativeTaskControl* control,
    const CompareOptions& options)
{
    if (!object.sections_in_file() || index >= object.symbols().size() || target.native_owner.empty() || !target.native_member.empty()
        || !base.storage_ranges.empty() || !target.storage_ranges.empty()) return {};
    const auto symbols = object.symbols();
    const auto source = symbols[index].section;
    if (!source) return {};
    const auto& fields = object.sections()[*source].relocations;
    const auto order = object.relocations_by_offset(*source);

    struct Candidate { std::size_t field, host; std::int64_t relative; };
    std::vector<Candidate> candidates;
    std::map<std::size_t, std::vector<std::uint64_t>> section_reach;
    for (std::size_t n = 0; n < base.references.size(); ++n) {
        const auto& right = base.references[n];
        if (!numbered_code_label(right)) continue;
        detail::task_checkpoint(control);
        const auto slot = std::ranges::equal_range(order, base.address + right.offset, {},
            [&](std::uint32_t i) { return fields[i].offset; });
        if (slot.size() != 1) continue;
        const auto& field = fields[slot.front()];
        const auto& label = symbols[field.target];
        if (field.raw_type != 6 || field.addend != right.addend || label.name != right.target_name
            || !label.section || label.section_symbol || label.function() || label.location != Location::Defined
            || (label.storage_class != 3 && label.storage_class != 6)) continue;
        const auto hosts = object.section_functions(*label.section);
        const auto value = [&](std::uint32_t i) { return symbols[i].value; };
        const auto after = std::ranges::upper_bound(hosts, label.value, {}, value);
        if (after == hosts.begin()) continue;
        const auto& host = symbols[after[-1]];
        const auto length = function_length(host);
        const auto end = std::uint64_t(host.value) + length;
        const auto relative = std::int64_t(label.value) - host.value + field.addend;
        if (!length || label.value >= end || relative < 0 || relative >= length
            || end > object.sections()[*label.section].size || (after != hosts.end() && value(*after) < end)
            || (host.storage_class != 2 && host.storage_class != 3)) continue;
        auto [bounds, fresh] = section_reach.try_emplace(*label.section);
        if (fresh) {
            std::uint64_t last = 0;
            for (auto i : hosts) {
                detail::task_checkpoint(control);
                add_symbol_extent_work(1);
                last = std::max(last, std::uint64_t(value(i)) + function_length(symbols[i]));
                bounds->second.push_back(last);
            }
        }
        const auto h = std::size_t(after - hosts.begin() - 1);
        if (h && (bounds->second[h-1] > host.value || value(after[-2]) == host.value)) continue;
        candidates.push_back({n, after[-1], relative});
    }
    if (candidates.empty()) return {};

    const bool code = base.storage == Storage::Code;
    std::map<std::uint32_t, std::size_t> original;
    for (std::size_t n = 0; n < target.references.size(); ++n)
        if (!original.emplace(target.references[n].offset, n).second) return {};
    std::vector<std::size_t> eligible;
    const auto consider = [&](std::size_t n) {
        const auto& left = target.references[n];
        if (left.type == 6 && left.width == 4 && left.state == ReferenceState::Accepted && left.target_address
            && !left.local_target_offset && !left.weak_target && !left.target_view_owner && !left.mapped_in_another_module
            && !left.native_target.empty() && left.target_storage == Storage::Code && left.addend >= 0
            && left.addend <= UINT32_MAX) eligible.push_back(n);
    };
    if (code) {
        for (std::size_t n = 0; n < target.references.size(); ++n) consider(n);
    } else for (const auto& candidate : candidates) {
        auto at = original.find(base.references[candidate.field].offset);
        if (at != original.end()) consider(at->second);
    }
    if (eligible.empty()) return {};

    ++model_reads;
    if (!data_) data_ = std::make_shared<Data>(model, control);
    const auto& excluded = data_->excluded;
    if (excluded.contains(target.native_symbol)) return {};
    const auto unit = reference_unit(model, target);
    const auto module = resolve_comparison_unit(model, unit).module_id;
    const auto& [functions, ambiguous, reach] = data_->functions_in(module);
    const auto decision = data_->decisions.find(unit);
    const Data::Decisions empty;
    const auto& [saved, reserved] = decision == data_->decisions.end() ? empty : decision->second;
    const auto start = [](const ProjectSymbol* s) { return s->rva->value; };
    // Index exact definitions once, even when a table refers to many different functions.
    std::unordered_map<std::string_view, std::optional<std::size_t>> definitions;
    for (std::size_t i = 0; i < symbols.size(); ++i) {
        detail::task_checkpoint(control);
        const auto& s = symbols[i];
        if (!s.section_symbol && !s.marker() && (s.section || s.location == Location::Common)
            && !definitions.emplace(s.name, i).second) definitions[s.name].reset();
    }
    std::unordered_set<std::size_t> hosts;
    for (const auto& candidate : candidates) hosts.insert(candidate.host);
    struct Match { const ProjectSymbol* function; std::size_t host; std::uint64_t offset; };
    std::map<std::uint32_t, Match> matches;
    std::map<const ProjectSymbol*, std::optional<std::size_t>> pairs;
    for (auto i : eligible) {
        detail::task_checkpoint(control);
        const auto& left = target.references[i];
        if (excluded.contains(left.native_id) || *left.target_address < model.image().image_base) continue;
        const auto destination = *left.target_address - model.image().image_base + left.addend;
        const auto next = std::ranges::upper_bound(functions, destination, {}, start);
        if (next == functions.begin()) continue;
        const auto* fn = next[-1];
        const auto pos = std::size_t(next - functions.begin() - 1);
        const auto offset = destination - start(fn);
        if (offset >= fn->size.value_or(0) || fn->name.empty() || fn->name.size() > 1024 || excluded.contains(fn->id)
            || (ambiguous.contains(fn->name) && !saved.contains(fn->id))
            || (pos && (reach[pos-1] > start(fn) || start(next[-2]) == start(fn)))
            || (next != functions.end() && start(*next) < start(fn) + *fn->size)) continue;
        const auto* owner = find(model, model.contributions(), fn->contribution_id);
        if (!owner || owner->module_id != module || owner->kind != SectionKind::Code
            || start(fn) < owner->rva.value || start(fn) + *fn->size > std::uint64_t(owner->rva.value) + owner->size
            || (left.native_target != fn->id && left.native_target != "anchor:" + owner->id)) continue;
        if (*left.target_address - model.image().image_base != (left.native_target == fn->id ? start(fn) : owner->rva.value)) continue;

        auto [pair, untested] = pairs.try_emplace(fn);
        if (untested) {
            const auto manual = saved.find(fn->id);
            const auto exact = definitions.find(manual == saved.end() ? std::string_view(fn->name) : manual->second);
            if (exact != definitions.end()) pair->second = exact->second;
            else if (manual == saved.end()) {
                SymbolInput function;
                function.name = fn->name; function.native_symbol = fn->id; function.native_owner = owner->id;
                function.native_unit = unit;
                try { pair->second = select_base_pair(object, model, function, {}, control).index; }
                catch (const ValidationError&) { continue; }
            }
        }
        if (!pair->second || !hosts.contains(*pair->second)) continue;
        const auto& host = symbols[*pair->second];
        if (host.storage_class != (fn->binding == SymbolBinding::Local ? 3 : 2)) continue;
        if (const auto claim = reserved.find(host.name); claim != reserved.end() && claim->second != fn->id) continue;
        matches.emplace(left.offset, Match{fn, *pair->second, offset});
    }
    if (matches.empty()) return {};

    // An instruction may have moved. Only the raw comparison can establish the
    // operand pair, and its links must still refer to the compiler's labels.
    std::optional<Result> raw_code;
    std::map<std::uint32_t, std::uint32_t> operands;
    if (base.storage == Storage::Code) {
        ++code_comparisons;
        raw_code = compare(target, base, options, control);
        for (const auto& operand : raw_code->name_operands)
            operands.emplace(operand.base_offset, operand.original_offset);
    }
    std::optional<CodeLabelInputs> result;
    for (const auto& [n, host_index, relative] : candidates) {
        const auto& right = base.references[n];
        const auto operand = operands.find(right.offset);
        if (code && operand == operands.end()) continue;
        const auto at = original.find(code ? operand->second : right.offset);
        if (at == original.end()) continue;
        const auto match = matches.find(at->first);
        if (match == matches.end() || match->second.host != host_index) continue;
        const auto* fn = match->second.function;
        const auto offset = match->second.offset;
        const auto& host = symbols[host_index];
        if (!result) result.emplace(CodeLabelInputs{target, base, std::move(raw_code)});
        auto& a = result->original.references[at->second];
        auto& b = result->rebuilt.references[n];
        a.target_name = b.target_name = fn->name;
        a.native_target = b.native_target = fn->id;
        a.target_address = b.target_address = std::uint64_t(model.image().image_base) + start(fn);
        a.addend = static_cast<std::int64_t>(offset); b.addend = relative;
        b.coff_target_own_static = host.storage_class == 3;
        b.target_data.reset(); b.target_data_relocated.clear();
        if (result->rebuilt.annotations.size() < 256) {
            std::ostringstream note;
            note << std::hex << "Field +0x" << right.offset << " compares " << fn->name << "+0x" << offset
                 << " with " << fn->name << "+0x" << relative;
            result->rebuilt.annotations.push_back(note.str());
        }
    }
    return result;
}

bool defines_apart_from(const Object& object, std::string_view name, std::string_view other)
{
    const auto symbols = object.symbols();
    return std::ranges::any_of(symbols, [&](const Symbol& symbol) {
        if (symbol.storage_class != 2 || symbol.name != name || symbol.location == Location::Undefined) return false;
        return symbol.location != Location::Defined || std::ranges::none_of(symbols, [&](const Symbol& same) {
            return same.storage_class == 2 && same.name == other && same.location == Location::Defined
                && same.section == symbol.section && same.value == symbol.value;
        });
    });
}
void resolve_reference_addresses(SymbolInput& input, const ProjectReadView& model, const NativeTaskControl* control,
    std::string_view comparison_unit, const std::function<bool(std::string_view, std::string_view)>& rebuilt_defines,
    const OtherStatic& other_static)
{
    detail::task_checkpoint(control);
    struct Match {
        std::size_t count = 0; std::optional<std::uint64_t> address; StableId id; std::optional<std::uint32_t> absolute;
        bool defined = false; // A symbol with an address or value, or a verified fold member, has this name.
        const ProjectNameIndex::LinkAlias* alias = nullptr;
        std::size_t own_copies = 0; // Verified local fold members that this unit emits, and the last one's row.
        StableId own_copy; std::uint64_t own_copy_address = 0;
        std::optional<bool> copy_decides; // own_copy_decides()'s answer, once asked.
        bool folded = false; // The last match is a verified fold member.
        bool local = false; // A static with an address has this name.
        struct Place { std::shared_ptr<const std::vector<StableId>> other_statics; std::string unproved; bool by_address = true; };
        std::optional<Place> place; // place_static()'s answer, once asked.
        std::optional<std::shared_ptr<const std::vector<StableId>>> owned_statics; // For an external.
    };
    std::unordered_map<std::string, Match> requested;
    for (auto& field : input.references) {
        field.link_alias_default.clear();
        field.link_alias_module.clear();
        field.mapped_address.reset();
        field.other_statics.reset();
        field.unproved_static.clear();
        if (field.native_id.empty() && !field.native_target.empty()) {
            field.native_target.clear();
            field.target_address.reset();
            // Mapped undefined externals are decorations of this revision/unit,
            // unlike fixed values actually defined by the captured COFF object.
            if (field.coff_undefined_external && field.coff_target_location == Location::Undefined)
                field.target_absolute_value.reset();
        }
        if (field.target_absolute_value || field.weak_target) continue;
        if (!field.target_address && !field.target_name.empty()) requested.try_emplace(field.target_name);
    }
    if (requested.empty()) return;
    // This runs per compared symbol, so it looks names up instead of walking the project.
    std::optional<ProjectNameIndex> borrowed;
    const auto fixed = model.fixed_name_index();
    if (!fixed) borrowed = model.name_index_where([&](std::string_view name) { return requested.contains(std::string(name)); });
    const auto& names = fixed ? *fixed : *borrowed;
    for (auto& [name, match] : requested) {
        detail::task_checkpoint(control);
        for (const auto& [unused, symbol] : rows_named(names.symbols, name)) {
            ++match.count; match.id = symbol->id; match.absolute = symbol->absolute_value;
            if (symbol->rva) match.address = std::uint64_t(model.image().image_base) + symbol->rva->value;
            match.defined |= symbol->rva || symbol->absolute_value;
            match.local |= symbol->rva && symbol->binding == SymbolBinding::Local;
        }
    }
    for (auto& [name, match] : requested) {
        if (restricted_alias(name)) continue;
        for (const auto& [unused, alias] : rows_named(names.aliases, name)) {
            const auto& row = *alias;
            if (match.count > 1 || (match.count == 1 && match.id == row[1])) continue;
            const auto* symbol = find(model, model.symbols(), row[1]);
            if (!symbol || restricted_alias(symbol->name)) continue; // Retained aliases are not compiler/link-context proof.
            ++match.count; match.id = symbol->id; match.absolute = symbol->absolute_value;
            if (symbol->rva) match.address = std::uint64_t(model.image().image_base) + symbol->rva->value;
        }
    }
    // Export's exact anchor linkage names use canonical contribution IDs,
    // never raw COFF section offsets. Share the match count with symbols and
    // aliases so a collision remains ambiguous. Index only requested IDs and
    // scan the retained contributions once, rather than once per field.
    constexpr std::string_view prefix = stored_format::anchor_prefix;
    std::unordered_map<std::string_view, Match*> anchors;
    for (auto& [name, match] : requested) {
        detail::task_checkpoint(control);
        if (name.starts_with(prefix) && name.size() > prefix.size())
            anchors.emplace(std::string_view(name).substr(prefix.size()), &match);
    }
    const auto anchor = [&](const Contribution& owner, Match& match) {
        ++match.count; match.id = "anchor:" + owner.id;
        match.address = std::uint64_t(model.image().image_base) + owner.rva.value;
    };
    // With the project's index each anchor is one lookup; without it, one pass over the contributions.
    if (fixed || model.contributions().has_id_index()) {
        for (const auto& [id, match] : anchors)
            if (const auto* owner = find_by_id(fixed.get(), model.contributions(), id)) anchor(*owner, *match);
    } else if (!anchors.empty()) for (const auto& owner : model.contributions()) {
        detail::task_checkpoint(control);
        if (const auto at = anchors.find(owner.id); at != anchors.end()) anchor(owner, *at->second);
    }
    if (!comparison_unit.empty() && !names.fold_members.empty()) {
        // Resolving the unit reads every unit and module, so only a fold member asks for it.
        std::optional<ComparisonUnit> resolved;
        const auto unit_id = [&]() -> const StableId& {
            if (!resolved) resolved = resolve_comparison_unit(model, comparison_unit);
            return resolved->id;
        };
        std::unordered_map<std::string_view, bool> current_groups;
        for (auto& [name, match] : requested) {
            detail::task_checkpoint(control);
            for (const auto& [unused, row] : rows_named(names.fold_members, name)) {
                const auto& member = *row;
                if (member.declaration != DeclarationStatus::Verified
                    || (member.binding == SymbolBinding::Local
                        && !std::ranges::binary_search(names.enabled_emissions,
                               std::pair<std::string_view, std::string_view>(unit_id(), member.id)))) continue;
                const auto* group = find(model, model.fold_groups(), member.group_id);
                if (!group) continue;
                auto current = current_groups.find(group->id);
                if (current == current_groups.end())
                    current = current_groups.emplace(group->id, !group->verification_digest.empty()
                        && group->verification_digest == fold_dependency_digest(model, group->id, control)).first;
                if (!current->second) continue;
                ++match.count; match.id = member.id; match.folded = true;
                match.address = std::uint64_t(model.image().image_base) + group->start.value;
                if (member.binding == SymbolBinding::Local) {
                    ++match.own_copies; match.own_copy = member.id; match.own_copy_address = *match.address;
                }
            }
        }
    }
    // A library alias applies only where nothing defines the name: not the mapping, not a verified fold member,
    // and not a rebuilt object of this comparison. Observed aliases in aliases/ are no definitions.
    if (!names.link_aliases.empty())
        for (auto& [name, match] : requested) {
            detail::task_checkpoint(control);
            if (match.defined) continue;
            const auto found = std::ranges::lower_bound(names.link_aliases, std::string_view(name), {},
                [](const ProjectNameIndex::LinkAlias& alias) { return std::string_view(alias.name); });
            if (found == names.link_aliases.end() || found->name != name) continue;
            if (std::ranges::any_of(rows_named(names.fold_members, name),
                    [](const auto& row) { return row.second->declaration == DeclarationStatus::Verified; })) continue;
            if (rebuilt_defines && rebuilt_defines(name, found->default_name)) continue;
            match.alias = &*found;
        }
    // A static of your object is a symbol of the unit's module: one of another module with the same name is not it, so
    // a name alone gives it no address there. Without a unit no module owns the original, and the name decides.
    std::optional<StableId> unit_module;
    const auto own_module = [&]() -> const StableId& {
        if (!unit_module) {
            const auto* unit = find(model, model.comparison_units(), comparison_unit);
            unit_module = unit ? unit->module_id : StableId(comparison_unit); // An implicit unit is its module.
        }
        return *unit_module;
    };
    const auto in_unit_module = [&](const Match& match) {
        if (comparison_unit.empty()) return true;
        own_module();
        if (match.id.starts_with("anchor:")) {
            const auto* owner = find(model, model.contributions(), std::string_view(match.id).substr(7));
            return owner && owner->module_id == *unit_module;
        }
        if (const auto* symbol = find(model, model.symbols(), match.id)) {
            const auto* owner = symbol->contribution_id.empty() ? nullptr : find(model, model.contributions(), symbol->contribution_id);
            return owner && owner->module_id == *unit_module;
        }
        // A verified fold member: a local one is already this unit's emission, and an external one is no static.
        const auto* member = find(model, model.fold_members(), match.id);
        return member && member->binding == SymbolBinding::Local;
    };
    // Identical statics of one name are often folded, so the body in another module has the same name as this unit's copy.
    // The copy is the static of your object, unless the unit's own module has that name at another address too: as a
    // symbol's name, an observed alias or an allocation's export name.
    const auto own_copy_decides = [&](std::string_view name, Match& match) {
        if (match.count < 2 || match.own_copies != 1) return false;
        if (match.copy_decides) return *match.copy_decides;
        const auto elsewhere = [&](StableId id, const std::optional<Rva>& at) {
            Match other;
            other.id = std::move(id);
            return in_unit_module(other) && (!at || std::uint64_t(model.image().image_base) + at->value != match.own_copy_address);
        };
        bool rival = std::ranges::any_of(rows_named(names.symbols, name), [&](const auto& row) { return elsewhere(row.second->id, row.second->rva); });
        if (!rival && !restricted_alias(name))
            rival = std::ranges::any_of(rows_named(names.aliases, name), [&](const auto& row) {
                const auto* symbol = find(model, model.symbols(), (*row.second)[1]);
                return symbol && !restricted_alias(symbol->name) && elsewhere(symbol->id, symbol->rva);
            });
        if (!rival && name.starts_with(prefix))
            if (const auto* owner = find_by_id(fixed.get(), model.contributions(), name.substr(prefix.size())))
                rival = elsewhere("anchor:" + owner->id, owner->rva);
        match.copy_decides = !rival;
        return !rival;
    };
    // A folded body is a function, so your data, or one of your sections, is not it.
    const auto can_be_function = [](const Reference& field) {
        return !field.coff_section_target && field.coff_target_location != Location::Common
            && (!field.target_storage || *field.target_storage == Storage::Code);
    };
    const auto module_of = [&](const ProjectSymbol& symbol) -> std::string_view {
        const auto* owner = symbol.contribution_id.empty() ? nullptr : find(model, model.contributions(), symbol.contribution_id);
        return owner ? std::string_view(owner->module_id) : std::string_view{};
    };
    // Which symbol of the mapping a static of your object can be. A symbol is another one only when that is certain. Where two
    // answers exclude each other, the match is open; other doubts are notes. A function with a module tells the statics of
    // modules apart already (mapped_in_another_module). by_address: whether the static can match by its address.
    const auto place_static = [&](const Reference& field) {
        Match::Place out;
        std::vector<StableId> others;
        std::size_t unowned = 0;
        for (const auto& [unused, symbol] : rows_named(names.symbols, field.target_name)) unowned += symbol->rva && symbol->contribution_id.empty();
        // Hundreds of modules can have a static of one name, so their modules are only looked up when they matter.
        if (!unowned && !comparison_unit.empty()) return out;
        bool here = false, doubt = false;
        for (const auto& [unused, symbol] : rows_named(names.symbols, field.target_name)) {
            if (!symbol->rva || symbol->contribution_id.empty()) continue;
            const auto module = module_of(*symbol);
            if (!comparison_unit.empty()) {
                if (module == own_module()) return out;
            } else if (const auto state = other_static ? other_static(field.target_name, module).state : StaticPlace::State::Unknown;
                       state == StaticPlace::State::Here) here = true;
            else if (state == StaticPlace::State::Elsewhere && !input.shared_copy) others.push_back(symbol->id);
            else doubt = true;
        }
        if (!others.empty()) out.other_statics = std::make_shared<const std::vector<StableId>>(std::move(others));
        if (here) return out;
        const auto place = unowned == 1 && other_static ? other_static(field.target_name, {}) : StaticPlace{};
        const bool open = unowned > 1 || (unowned == 1 && place.state == StaticPlace::State::Elsewhere);
        if (input.shared_copy) {
            if (doubt || open || (unowned && place.state != StaticPlace::State::Here)) note_shared_copy(input, field);
        } else if (open) {
            const auto name = field.target_name.substr(0, 256);
            out.unproved = unowned > 1
                ? "The mapping has " + std::to_string(unowned) + " symbols named " + name + " without a module, and nothing shows which one "
                    "is the static of your object, so the match is not certain. Give them and the functions that use them their modules"
                : "No module owns " + name + " in the mapping, and " + place.objects + " a static of that name too. At most one "
                    "of them is this symbol, so the match is not certain. Give " + name + " and the functions that use it their modules";
        } else if (doubt) note_unknown_module(input, field);
        else if (unowned && place.state == StaticPlace::State::Unknown) note_unchecked_static(input, field);
        out.by_address = !open;
        return out;
    };
    std::unordered_map<std::string_view, std::string> module_names;
    const bool place_decides = toolchain_profile(model.toolchain()).names == NameScheme::Watcom;
    for (auto& field : input.references) {
        if (field.target_absolute_value || field.weak_target) continue;
        const auto at = requested.find(field.target_name);
        if (at != requested.end() && at->second.alias && field.coff_undefined_external
            && field.coff_target_location == Location::Undefined) {
            const auto& alias = *at->second.alias;
            const auto* symbol = find(model, model.symbols(), alias.default_id);
            if (!symbol || !symbol->rva) continue;
            auto module = module_names.find(alias.module_id);
            if (module == module_names.end()) {
                const auto* row = find(model, model.modules(), alias.module_id);
                module = module_names.emplace(alias.module_id, row ? row->name : alias.module_id).first;
            }
            field.target_address = std::uint64_t(model.image().image_base) + symbol->rva->value;
            field.native_target = symbol->id;
            field.link_alias_default = symbol->name;
            field.link_alias_module = module->second;
            continue;
        }
        // The body of a fold can be stored as the static of one module and also be the external of another.
        if (at != requested.end() && at->second.local && field.coff_undefined_external && field.coff_target_location == Location::Undefined)
        {
            auto& shared = at->second.owned_statics;
            if (!shared) {
                std::vector<StableId> owned;
                if (std::ranges::none_of(rows_named(names.fold_members, field.target_name), [](const auto& row) {
                        return row.second->binding == SymbolBinding::External && row.second->declaration == DeclarationStatus::Verified;
                    }))
                    for (const auto& [unused, symbol] : rows_named(names.symbols, field.target_name))
                        if (symbol->rva && symbol->binding == SymbolBinding::Local && !symbol->contribution_id.empty()) owned.push_back(symbol->id);
                shared.emplace(owned.empty() ? nullptr : std::make_shared<const std::vector<StableId>>(std::move(owned)));
            }
            field.other_statics = *shared;
        }
        if (at != requested.end() && field.coff_target_own_static && can_be_function(field)
            && own_copy_decides(at->first, at->second)) {
            field.target_address = at->second.own_copy_address;
            field.native_target = at->second.own_copy;
            continue;
        }
        bool by_address = true;
        if (at != requested.end() && field.coff_target_own_static && !field.coff_section_target && !at->second.own_copies) {
            auto& place = at->second.place;
            if (!place) place = place_static(field);
            field.other_statics = place->other_statics;
            field.unproved_static = place->unproved;
            by_address = place->by_address;
        }
        if (at != requested.end() && at->second.count == 1) {
            if (at->second.folded && !can_be_function(field)) continue;
            // The name is another object's, so it is no address of this static.
            if (field.coff_target_own_static && field.other_statics) continue;
            const auto* symbol = place_decides && at->second.address ? find(model, model.symbols(), at->second.id) : nullptr;
            if (symbol && symbol->name == field.target_name) {
                const bool owned = !symbol->contribution_id.empty();
                // Without a unit nothing says that a static of a module is this object's. Without a module, it can be that
                // of any object with a static of that name.
                if (field.coff_target_own_static ? owned ? !comparison_unit.empty() && in_unit_module(at->second)
                                                         : by_address
                                                 : !owned || symbol->binding != SymbolBinding::Local)
                    field.mapped_address = at->second.address;
            }
            if (field.coff_target_own_static && !in_unit_module(at->second)) continue;
            field.target_address = at->second.address;
            if (at->second.absolute && field.coff_undefined_external && field.coff_target_location == Location::Undefined)
                field.target_absolute_value = at->second.absolute;
            field.native_target = at->second.id;
        }
    }
}
std::optional<OriginalRange> parse_original_range(std::string_view text)
{
    const auto number = [](std::string_view digits) -> std::optional<std::uint32_t> {
        if (digits.starts_with("0x") || digits.starts_with("0X")) digits.remove_prefix(2);
        std::uint32_t value = 0;
        const auto parsed = std::from_chars(digits.data(), digits.data() + digits.size(), value, 16);
        if (digits.empty() || parsed.ec != std::errc{} || parsed.ptr != digits.data() + digits.size()) return {};
        return value;
    };
    const auto plus = text.find('+');
    if (plus == std::string_view::npos) return {};
    const auto start = number(text.substr(0, plus));
    const auto size = number(text.substr(plus + 1));
    if (!start || !size || *size == 0) return {};
    return OriginalRange{Rva{*start}, *size};
}
OriginalPair compare_original_pair(const ProjectReadView& model, const PeImage& image, std::string_view target,
                                   std::string_view base, std::string_view module, const CompareOptions& options,
                                   bool exact_id, const NativeTaskControl* control)
{
    return compare_original_pair(model, image, OriginalSelection{std::string(target)}, OriginalSelection{std::string(base)},
                                 module, options, exact_id, control);
}
OriginalPair compare_original_pair(const ProjectReadView& model, const PeImage& image, const OriginalSelection& target,
                                   const OriginalSelection& base, std::string_view module, const CompareOptions& options,
                                   bool exact_id, const NativeTaskControl* control)
{
    Listing listing(model, &image);
    ProjectByteCache compiler_cache;
    const auto capture = [&](const OriginalSelection& selection) {
        if (!selection.range)
            return project_symbol_input(model, image, listing, selection.symbol, module, control, exact_id, {},
                                        ProjectCaptureLimits::batch(), nullptr, nullptr, nullptr, &compiler_cache);
        const auto compiler = compiler_cache.capture(model, image, control);
        auto input = physical_range_input(model, image, listing, *selection.range, module, control,
                                          ProjectCaptureLimits::batch(), compiler.get());
        if (compiler) input.annotations.push_back("Compiler-preimage bytes; raw source " + compiler->image_sha256() + "; patch set " + compiler->sha256());
        if (const auto* owner = find(model, model.contributions(), input.native_owner))
            if (const auto* section = find(model, model.sections(), owner->section_id)) input.section_name = section->name;
        return input;
    };
    OriginalPair pair;
    pair.target = capture(target);
    pair.base = capture(base);
    if (pair.target.native_symbol == pair.base.native_symbol && pair.target.address == pair.base.address
        && pair.target.size == pair.base.size)
        throw ValidationError("Choose two different original definitions");
    pair.compiler_bytes = compiler_cache.patches() != nullptr;
    pair.result = compare(pair.target, pair.base, options, control);
    return pair;
}
} // namespace diffzilla::diff

namespace diffzilla::detail {
std::vector<DataFieldEvidence> data_field_evidence(std::span<const std::byte> original_bytes, std::uint64_t original_size,
                                                   const diff::SymbolInput& yours, const PeImage& image,
                                                   const NamedSymbolIndex& index, const NativeTaskControl* control)
{
    std::vector<DataFieldEvidence> fields;
    for (const auto& field : yours.references) {
        task_checkpoint(control);
        if (field.type != 6 || field.width != 4 || field.offset + 4ull > original_size ||
            field.offset + 4ull > original_bytes.size())
            continue;
        DataFieldEvidence evidence;
        evidence.offset = field.offset;
        evidence.original_value = diff::little32(original_bytes, field.offset);
        evidence.your_target = field.target_name;
        evidence.your_target_id = field.native_target;
        evidence.your_addend = field.addend;
        evidence.your_target_address = field.target_address;
        evidence.your_absolute_value = field.target_absolute_value;
        evidence.own_section = field.coff_section_target;
        const auto is = [&](std::uint64_t value) {
            return evidence.original_value == static_cast<std::uint32_t>(value + field.addend);
        };
        evidence.agrees = !field.target_name.empty() && ((field.target_address && is(*field.target_address)) ||
                                                         (field.target_absolute_value && is(*field.target_absolute_value)));
        const auto raw = evidence.original_value;
        evidence.original_is_address = raw >= image.image_base() && raw - image.image_base() < image.image_size();
        // A field that agrees is your target plus your addend, so only a field that does not agree is read again.
        if (evidence.original_is_address && !evidence.agrees)
            if (const auto binding = index.binder().bind(Rva{raw - image.image_base()}))
                if (auto name = diff::bound_name(index.model(), binding->target_id)) {
                    evidence.original_target = std::move(*name);
                    evidence.original_target_id = binding->target_id;
                    evidence.original_addend = binding->addend;
                }
        fields.push_back(std::move(evidence));
    }
    return fields;
}
} // namespace diffzilla::detail
