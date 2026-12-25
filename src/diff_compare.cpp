#include "diff_incomplete_cause.hpp"
#include "diff_operand_links.hpp"
#include "diff_unnamed_data.hpp"
#include "diff_repeated_bases.hpp"
#include "absolute_reference.hpp"
#include "compiler_fill.hpp"
#include "diffzilla/diff.hpp"
#include "diffzilla/diff_generated.hpp"
#include "diffzilla/diff_weak_declarations.hpp"
#include "diff_mask_usage.hpp"
#include "diff_object_data.hpp"
#include "diff_padding_detail.hpp"
#include "diff_storage_ranges.hpp"
#include "diffzilla/diff_literals.hpp"
#include "diffzilla/image.hpp"
#include "diffzilla/toolchain_profile.hpp"
#include "format_constants.hpp"
#include "x86_decoder.hpp"

#include <Zydis/Zydis.h>
#include <algorithm>
#include <array>
#include <bit>
#include <charconv>
#include <cmath>
#include <map>
#include <set>
#include <numeric>
#include <span>
#include <tuple>
#include <unordered_map>
#include <unordered_set>

namespace diffzilla::diff {
namespace {
constexpr std::uint32_t numbered_data_bytes=16;
thread_local std::uint64_t extent_work=0;
}
std::uint64_t symbol_extent_work() noexcept { return extent_work; }
void add_symbol_extent_work(std::size_t records) noexcept { extent_work+=records; }
std::optional<std::size_t> find_definition(const Object& object, std::string_view name, const NativeTaskControl* control)
{
    std::optional<std::size_t> result;
    for (std::size_t i = 0; i < object.symbols().size(); ++i) {
        detail::task_checkpoint(control); const auto& symbol = object.symbols()[i];
        if (symbol.name != name || symbol.section_symbol || symbol.marker()
            || (!symbol.section && symbol.location != Location::Common)
            || (symbol.section && object.sections()[*symbol.section].storage == Storage::Metadata)) continue;
        if (result) throw ValidationError("More than one definition has this linkage name. Choose one by ID"); result = i;
    }
    return result;
}
// Plain data the procedure's code stops short of, and never branches past, follows the procedure.
// Code reads through a table inside it, and a table's entries are relocations.
bool follows_procedure(const Object& object, const Section& section, std::uint32_t start, std::uint32_t label, std::uint64_t end)
{
    for (const auto& field : section.relocations) {
        if (!field.raw_type) continue;
        if (field.offset >= label && field.offset < end) return false;
        if (field.offset < start || field.offset >= label || field.raw_type != 20) continue;
        const auto& target = object.symbols()[field.target];
        if (target.section && target.location == Location::Defined
            && &object.sections()[*target.section] == &section && std::int64_t(target.value) + field.addend >= label) return false;
    }
    auto decoder = detail::code_decoder();
    const auto bytes = object.bytes(section);
    bool stops = false;
    for (auto at = start; at < label;) {
        ZydisDecodedInstruction instruction{};
        std::array<ZydisDecodedOperand, ZYDIS_MAX_OPERAND_COUNT> operands{};
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, bytes.data() + at, label - at, &instruction, operands.data()))) return false;
        const auto category = instruction.meta.category;
        stops = category == ZYDIS_CATEGORY_RET || category == ZYDIS_CATEGORY_UNCOND_BR;
        if (category == ZYDIS_CATEGORY_COND_BR || category == ZYDIS_CATEGORY_UNCOND_BR)
            for (unsigned n = 0; n < instruction.operand_count_visible; ++n) {
                ZyanU64 destination = 0;
                if (operands[n].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && operands[n].imm.is_relative
                    && (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&instruction, &operands[n], at, &destination))
                        || (destination >= label && destination < end))) return false;
            }
        at += instruction.length;
    }
    return stops;
}
SymbolInput read_symbol(const Object& object, std::size_t index, const NativeTaskControl* control, std::optional<SymbolExtent> known_extent, std::uint32_t lead)
{
    detail::task_checkpoint(control);
    if (index >= object.symbols().size()) throw ValidationError("Diff symbol index out of range");
    const auto& symbol = object.symbols()[index];
    if (lead > symbol.value || (lead && symbol.location != Location::Defined)) throw ValidationError("Invalid COFF symbol lead");
    if (known_extent && symbol.location != Location::Defined) throw ValidationError("Known extent requires a defined symbol");
    if (symbol.location == Location::Common) {
        SymbolInput input;
        input.name = symbol.name; input.storage = Storage::Bss; input.size = symbol.value;
        input.extent_source = ExtentSource::CommonDeclaration;
        return input;
    }
    if (!symbol.section || symbol.section_symbol) throw ValidationError("Diff requires a defined non-section symbol");
    const auto& section = object.sections()[*symbol.section];
    SymbolInput input;
    const auto begin = symbol.value - lead;
    input.name = symbol.name; input.address = begin; input.storage = section.storage;
    input.lead = lead;
    input.section_name = section.name;
    input.extent_source = symbol.extent_source;
    std::uint64_t end = section.size;
    if (known_extent) {
        if (known_extent->size > std::uint64_t(section.size) - symbol.value) throw ValidationError("Known symbol extent crosses section");
        end = symbol.value + known_extent->size; input.extent_source = known_extent->source;
    } else if (symbol.size) end = symbol.value + *symbol.size;
    else {
        input.extent_source = ExtentSource::Inferred;
        // A static data label inside an assembler procedure names inline data
        // (a jump table), not the end of the function that contains it.
        const bool function_code = symbol.function() && section.storage == Storage::Code;
        auto first_label = end;
        // Its section's symbols come in value order, so the walk stops at the first that ends it.
        const auto& symbols = object.symbols();
        const auto in_section = object.section_symbols(*symbol.section, symbol.marker());
        for (auto at = std::ranges::upper_bound(in_section, symbol.value, {}, [&](std::uint32_t i) { return symbols[i].value; });
             at != in_section.end(); ++at) {
            detail::task_checkpoint(control);
            add_symbol_extent_work(1);
            const auto& candidate = symbols[*at];
            if (candidate.value >= end) break;
            // A label ends where the next one starts. Anything else runs past labels, which sit inside it.
            if (candidate.marker() && !symbol.marker()) continue;
            if (function_code && candidate.storage_class == 3 && !candidate.function())
                first_label = std::min(first_label, std::uint64_t(candidate.value));
            else {
                end = object.table_leads(*symbol.section).start_of(candidate.value);
                break;
            }
        }
        if (first_label < end && follows_procedure(object, section, symbol.value, static_cast<std::uint32_t>(first_label), end)) end = first_label;
    }
    input.size = end - begin;
    if (symbol.refused_size)
        input.annotations.push_back("The object records a size of " + std::to_string(*symbol.refused_size)
            + " bytes for this static function, which runs past the "
            + (*symbol.refused_size > section.size - symbol.value ? "end of its section" : "start of the next function")
            + ", so that size is not used");
    if (input.extent_source == ExtentSource::Inferred) {
        const auto aligned = std::uint64_t(section.alignment.value_or(1));
        input.end_alignment = static_cast<std::uint32_t>(end ? std::min(aligned, end & (~end + 1)) : aligned);
    }
    for (auto line : symbol.source_lines) {
        if (line.offset >= input.size - lead) continue;
        line.offset += lead;
        input.source_lines.push_back(std::move(line));
    }
    if (section.storage != Storage::Bss) {
        const auto bytes = object.bytes(section).subspan(begin, static_cast<std::size_t>(input.size));
        input.bytes.assign(bytes.begin(), bytes.end());
    }
    std::size_t retained = input.bytes.size();
    std::unordered_map<std::size_t,std::optional<std::string>> literal_values;
    std::unordered_map<std::size_t,std::optional<std::string>> weak_literal_problems;
    std::size_t literal_work=0;
    const auto literal_hash=[&](std::size_t target_index)->std::optional<std::string> {
        const auto found=literal_values.find(target_index);if(found!=literal_values.end())return found->second;
        constexpr auto cache_cost=sizeof(std::pair<const std::size_t,std::optional<std::string>>)*4+128;
        if(cache_cost>64*1024*1024-std::min(retained,std::size_t{64*1024*1024}))throw ValidationError("The comparison exceeded the memory limit for literal values");
        retained+=cache_cost;
        const auto& target=object.symbols()[target_index];const auto literal=parse_real_literal_name(target.name);
        std::optional<std::string> hash;
        if(literal.status==RealNameStatus::Value && target.section && target.location==Location::Defined) {
            const auto& allocation=object.sections()[*target.section];const auto start=target.value;
            if(allocation.storage!=Storage::Bss && allocation.storage!=Storage::Metadata && start<=allocation.size && literal.width<=allocation.size-start) {
                bool relocated=false,limited=false;
                for(const auto& field:allocation.relocations) {
                    detail::task_checkpoint(control);
                    if(++literal_work>4000000){limited=true;break;}
                    if(field.raw_type && field.offset<std::uint64_t(start)+literal.width
                        && (!field.width || std::uint64_t(field.offset)+field.width>start)){relocated=true;break;}
                }
                if(!relocated && !limited)hash=sha256(object.bytes(allocation).subspan(start,literal.width));
                else if(input.diagnostics.size()<256)input.diagnostics.push_back(limited
                    ? "Real literal value inspection work limit reached" : "Real literal overlaps a symbolic or unknown-width field");
            } else if(input.diagnostics.size()<256)input.diagnostics.push_back("Defined real literal has no complete initialized payload");
        }
        if(literal.status==RealNameStatus::Value && target.location!=Location::Defined && target.location!=Location::Undefined
            && input.diagnostics.size()<256)input.diagnostics.push_back("Real literal target is not a defined initialized scalar");
        literal_values.emplace(target_index,hash);return hash;
    };
    for (const auto& field : section.relocations) {
        detail::task_checkpoint(control);
        if (field.raw_type == 0 || !input.size || field.offset >= end) continue;
        if (field.offset < begin) {
            // No COFF relocation writes more than 8 bytes, so one of unknown type 8 or more bytes before the symbol
            // cannot reach it: it belongs to the code before, and only that code is incomplete.
            constexpr std::uint64_t widest_relocation = 8;
            if (!field.width && begin - field.offset >= widest_relocation) continue;
            if ((!field.width || field.width > begin - field.offset) && input.diagnostics.size() < 256)
                input.diagnostics.push_back(
                    "Relocation at section offset " + std::to_string(field.offset) +
                    (field.width ? " crosses symbol start"
                                 : " has unknown width; crossing the symbol start cannot be ruled out"));
            continue;
        }
        // DIR32NB (7) writes the target's offset from the image start: a reference like DIR32, with other bytes.
        if (!field.width || (!field.executable() && field.raw_type != 7) || field.width > end - field.offset) {
            if (input.diagnostics.size() < 256) {
                char type[8];
                const auto written = std::to_chars(type, type + sizeof type, field.raw_type, 16);
                const auto what = field.width > end - field.offset ? std::string("Relocation crossing the symbol end")
                                                                   : "Unsupported relocation type 0x" + std::string(type, written.ptr);
                input.diagnostics.push_back(what + " at +" + std::to_string(field.offset - begin));
            }
            continue;
        }
        const auto& target = object.symbols()[field.target];
        const auto weak_name_bytes = target.weak ? object.symbols()[target.weak->fallback].name.size() : 0;
        const auto cost = sizeof(Reference) * 2 + target.name.size() + weak_name_bytes + 128;
        if (cost > 64 * 1024 * 1024 - std::min(retained, std::size_t{64 * 1024 * 1024}))
            throw ValidationError("Diff symbol-input memory limit exceeded");
        retained += cost;
        Reference reference;
        reference.offset = field.offset - begin; reference.type = field.raw_type; reference.width = field.width;
        reference.target_name = target.name; reference.addend = field.addend;
        reference.coff_section_target = target.section_symbol;
        if(!target.weak && target.name.starts_with("__real@"))reference.target_value_hash=literal_hash(field.target);
        if(!target.weak && generated_data_name(target.name) && target.section && target.location==Location::Defined) {
            const auto& allocation=object.sections()[*target.section];
            const auto start=std::int64_t(target.value)+field.addend;
            if(allocation.storage!=Storage::Bss && allocation.storage!=Storage::Metadata && start>=0 && start<allocation.size) {
                const auto first=static_cast<std::uint32_t>(start),length=std::min(numbered_data_bytes,allocation.size-first);
                const auto bytes=object.bytes(allocation).subspan(first,length);
                reference.target_data=std::string(reinterpret_cast<const char*>(bytes.data()),bytes.size());
                for(const auto& other:allocation.relocations)if(other.raw_type) {
                    const auto width=std::max<unsigned>(other.width,1);
                    if(other.offset>=first+length || other.offset+width<=first)continue;
                    const auto from=std::max(other.offset,first),to=std::min(other.offset+width,first+length);
                    reference.target_data_relocated.emplace_back(static_cast<std::uint8_t>(from-first),static_cast<std::uint8_t>(to-from));
                }
            }
        }
        if (target.section) reference.target_storage = object.sections()[*target.section].storage;
        reference.coff_target_location = target.location;
        reference.coff_undefined_external = target.location == Location::Undefined && target.storage_class == 2 && !target.weak;
        if (target.location == Location::Absolute) reference.target_absolute_value = target.value;
        reference.coff_target_own_static = target.storage_class == 3 && target.location == Location::Defined;
        if (target.weak) {
            reference.weak_target = read_weak_contract(object, field.target);
            if(parse_real_literal_name(reference.weak_target->fallback_name).status!=RealNameStatus::Ordinary) {
                const auto fallback_index=target.weak->fallback;
                auto found=weak_literal_problems.find(fallback_index);
                if(found==weak_literal_problems.end()) {
                    constexpr auto weak_literal_cache_cost=sizeof(std::pair<const std::size_t,std::optional<std::string>>)*4+256;
                    if(weak_literal_cache_cost>64*1024*1024-std::min(retained,std::size_t{64*1024*1024}))
                        throw ValidationError("The comparison exceeded the memory limit for weak literal values");
                    retained+=weak_literal_cache_cost;
                    found=weak_literal_problems.emplace(fallback_index,real_literal_definition_problem(object,fallback_index,literal_work,control)).first;
                }
                if(found->second && input.diagnostics.size()<256
                    && std::ranges::find(input.diagnostics,*found->second)==input.diagnostics.end())
                    input.diagnostics.push_back(*found->second);
            }
        }
        const auto local = std::int64_t(target.value) + field.addend;
        // Branches and DIR32 fields (inline jump-table entries) inside this symbol
        // compare by symbol-relative destination, whatever label names it.
        if ((field.raw_type == 20 || field.raw_type == 6) && target.section == symbol.section && local >= begin
            && static_cast<std::uint64_t>(local) < end)
            reference.local_target_offset = static_cast<std::uint32_t>(local - begin);
        input.references.push_back(std::move(reference));
    }
    input.charged_bytes = retained;
    return input;
}

namespace {
std::string hex(std::uint64_t value)
{
    std::array<char, 24> text{};
    const auto parsed = std::to_chars(text.data(), text.data() + text.size(), value, 16);
    return "0x" + std::string(text.data(), parsed.ptr);
}
std::string signed_hex(std::int64_t value)
{
    return value < 0 ? "-" + hex(std::uint64_t{0} - static_cast<std::uint64_t>(value)) : hex(value);
}
using ReferenceIndex = std::map<std::uint32_t, const Reference*>;
ReferenceIndex reference_index(const SymbolInput& input)
{
    ReferenceIndex fields;
    for (const auto& reference : input.references) {
        if (reference.state == ReferenceState::Rejected) continue;
        if (reference.width != 4 || reference.offset > input.size || reference.width > input.size - reference.offset)
            throw ValidationError("Unsupported or out-of-range diff reference field");
        if (reference.offset > input.bytes.size() || reference.width > input.bytes.size() - reference.offset) continue;
        if (!fields.emplace(reference.offset, &reference).second)
            throw ValidationError("Ambiguous diff reference field");
    }
    return fields;
}
// Fields overlapping within one side are an input fault: that row can't be proved, and the run goes on.
void note_overlapping_fields(const ReferenceIndex& fields, bool& complete, std::vector<std::string>& diagnostics)
{
    std::uint64_t end = 0;
    for (const auto& [offset, reference] : fields) {
        if (offset < end) {
            complete = false;
            diagnostics.push_back("Reference fields overlap at +" + hex(offset));
        }
        end = std::max(end, std::uint64_t(offset) + reference->width);
    }
}
const Reference* reference_at(const ReferenceIndex& fields, std::uint32_t offset)
{
    const auto found = fields.find(offset);
    return found == fields.end() ? nullptr : found->second;
}
bool same_address(const Reference& a, const Reference& b)
{
    if (a.target_absolute_value || b.target_absolute_value)
        return a.target_absolute_value && b.target_absolute_value && a.target_absolute_value == b.target_absolute_value;
    return a.target_address && b.target_address && a.target_address == b.target_address;
}
bool address_known(const Reference& field)
{
    return field.target_absolute_value.has_value() || field.target_address.has_value();
}
bool image_target_known(const Reference& field)
{
    return field.target_address || field.target_storage || field.coff_target_location == Location::Defined
        || field.coff_target_location == Location::Common;
}
bool storage_equal(const Reference& a, const Reference& b, const Criteria& criteria)
{
    if (!criteria.storage) return true;
    if (!criteria.relax_externals && a.target_absolute_value && b.target_absolute_value
        && (a.coff_target_location == Location::Absolute) != (b.coff_target_location == Location::Absolute))
        return false;
    if (a.target_absolute_value.has_value() != b.target_absolute_value.has_value()) {
        const auto& other = a.target_absolute_value ? b : a;
        if (image_target_known(other) || !criteria.relax_externals) return false;
    }
    if (a.target_storage && b.target_storage) return a.target_storage == b.target_storage;
    return criteria.relax_externals || a.target_storage == b.target_storage;
}
bool conflicting_absolute(const Reference& a, const Reference& b)
{
    if (a.target_absolute_value && b.target_absolute_value)
        return a.target_absolute_value != b.target_absolute_value;
    return (a.target_absolute_value && image_target_known(b)) || (b.target_absolute_value && image_target_known(a));
}
// A field of the linked original holds what the link settled on, so a weak reference's default reads as the
// same reference there. This says nothing about whether the rebuilt link would define the primary instead.
// A reviewed decision that the reference is ordinary says the original's object had no weak record, so it stays a difference.
bool settled_on_default(const Reference& weak, const Reference& plain)
{
    return weak.weak_target && !plain.weak_target && plain.target_address && plain.native_ordinary_override.empty() && !weak.weak_target->fallback_weak
        // The original naming the alias itself means its link found a definition of the alias (owner's rule, B49).
        && (weak.weak_target->fallback_name == plain.target_name || weak.target_name == plain.target_name);
}
bool weak_contract_equal(const Reference* a, const Reference* b, const Criteria& criteria)
{
    const bool left = a && a->weak_target.has_value(), right = b && b->weak_target.has_value();
    if (left != right) return criteria.name && a && b && (settled_on_default(*a, *b) || settled_on_default(*b, *a));
    if (!left) return true;
    return weak_contract_differences(*a->weak_target, *b->weak_target,
        {criteria.storage, criteria.relax_externals}) == 0;
}
// A function-local static carries its scope in the mangled stem. A file-scope
// static needs the mapping and the COFF definition to establish its module.
bool same_target_name(const Reference& a, const Reference& b)
{
    if (a.no_name || b.no_name || a.target_name.empty() || b.target_name.empty()) return false;
    if (a.target_name == b.target_name) return true;
    // A library alias of the mapping: the link resolves the alias to its default.
    if ((!a.link_alias_default.empty() && a.link_alias_default == b.target_name)
        || (!b.link_alias_default.empty() && b.link_alias_default == a.target_name)) return true;

    const auto stem = [](std::string_view name) -> std::string_view {
        const auto at = name.rfind("$S");
        if (at == name.npos || at + 2 == name.size() ||
            !std::ranges::all_of(name.substr(at + 2), [](char c) { return c >= '0' && c <= '9'; })) return {};
        return name.substr(0, at);
    };
    const auto left = stem(a.target_name);
    if (left.empty() || left != stem(b.target_name)) return false;
    if (left.find('@') != left.npos) return true;
    if (a.target_name.starts_with('$') || a.target_name.starts_with("_$")) return false;
    return (a.mapped_own_static && b.coff_target_own_static && !b.coff_section_target) ||
           (b.mapped_own_static && a.coff_target_own_static && !a.coff_section_target);
}

// The original's reference leads to a symbol that yours can't mean: see Reference::other_statics. The module of a symbol
// and its binding are facts about names, so they decide only where names or addresses do.
bool other_symbol(const Reference& original, const Reference& yours, const Criteria& criteria)
{
    return (criteria.name || criteria.mapped_address) && !original.weak_target && !original.policy_definition
        && !original.native_target.empty() && yours.other_static(original.native_target);
}
// Your own static against the symbol of another module, for a function with a module and one without.
bool other_module_static(const Reference* original, const BranchPlace* place, const Reference* yours, const Criteria& criteria)
{
    if (!yours || !yours->coff_target_own_static) return false;
    if (original) return other_symbol(*original, *yours, criteria)
        || (original->mapped_in_another_module && original->target_name == yours->target_name);
    return place && place->other_module && std::ranges::find(place->names, yours->target_name) != place->names.end();
}
std::string other_symbol_cause(const Reference& yours)
{
    const auto name = yours.target_name.substr(0, 256);
    if (yours.coff_target_own_static)
        return "Your object uses its own static " + name + ", but in the mapping the " + name + " of the original belongs to the module of "
            "another object. Check the module of " + name + ", the modules of the functions that use it, and the object paths of these modules. "
            "If the linker folded " + name + " with other functions, check the binding of its fold member";
    return "Your object refers to " + name + " in another object, but the mapping says it is a static, which no other object can use. If "
        + name + " is not a static in the original, set its binding to External";
}
// The original's own static against an external of that name in your object.
bool needs_own_static(const Reference* original, const Reference* yours)
{
    return original && yours && original->mapped_own_static && yours->coff_undefined_external && original->target_name == yours->target_name;
}
std::string own_static_cause(const Reference& yours)
{
    const auto name = yours.target_name.substr(0, 256);
    return "Your object refers to " + name + " in another object, but in the mapping it is a static of the original's own module. Your object "
        "needs its own static " + name + ". If " + name + " is not a static in the original, set its binding, or the binding of its fold member, to External";
}
// The contents decide for a numbered name, and the other references of the function for a static guard.
bool unproved_static(const Reference* original, const Reference* yours)
{
    return yours && !yours->unproved_static.empty() && !static_guard_scope(yours->target_name)
        && !(original && original->target_data && yours->target_data);
}
bool static_scope_conflicts(const Reference& a, const Reference& b, const Criteria& criteria)
{
    if (other_symbol(a, b, criteria) || other_symbol(b, a, criteria)) return true;
    return (a.mapped_in_another_module && b.coff_target_own_static) ||
           (b.mapped_in_another_module && a.coff_target_own_static) ||
           (a.mapped_own_static && b.coff_undefined_external) ||
           (b.mapped_own_static && a.coff_undefined_external);
}
bool reference_equal(const Reference& a, const Reference& b, const Criteria& criteria, bool decisions = true)
{
    // An address and an offset from the image start are different bytes, whatever the criteria relax.
    if ((a.type == 7) != (b.type == 7)) return false;
    if (!weak_contract_equal(&a, &b, criteria)) return false;
    if (static_scope_conflicts(a, b, criteria)) return false;
    if (criteria.name && (settled_on_default(a, b) || settled_on_default(b, a)))
        return (!criteria.addend || a.addend == b.addend) && (!criteria.type || a.type == b.type)
            && (!decisions || (a.state == ReferenceState::Accepted && b.state == ReferenceState::Accepted));
    // DIR32 destinations inside the compared symbol (inline table entries) are
    // equal exactly when their symbol-relative offsets are; the offset already
    // includes the addend. Calls and branches keep their own identity rules.
    // Both offsets count from the start of the lead. That is the same as from the entry when the leads are equal. When
    // they are not, the tables differ and so does the result, and compare_core() first asks which row each address is on.
    if (a.type == 6 && b.type == 6 && a.local_target_offset && b.local_target_offset)
        return *a.local_target_offset == *b.local_target_offset && (!criteria.type || a.type == b.type)
            && (!decisions || (a.state == ReferenceState::Accepted && b.state == ReferenceState::Accepted));
    const auto through_view = [](const Reference& view, const Reference& other) {
        return view.target_view_owner && *view.target_view_owner == other.target_name
            && view.target_view_offset + view.addend == other.addend;
    };
    if (criteria.name && (through_view(a, b) || through_view(b, a)))
        return (!criteria.type || a.type == b.type) && storage_equal(a, b, criteria)
            && (!decisions || (a.state == ReferenceState::Accepted && b.state == ReferenceState::Accepted));
    bool target = !criteria.name && !criteria.mapped_address && !criteria.data_value;
    if (criteria.name && same_target_name(a, b)) target = true;
    if (criteria.mapped_address && same_address(a, b)) target = true;
    if (criteria.data_value && a.target_value_hash && b.target_value_hash && a.target_value_hash == b.target_value_hash) target = true;
    if (!target || (criteria.addend && (a.addend != b.addend
        || (a.target_absolute_value && b.target_absolute_value && a.target_absolute_value != b.target_absolute_value)))
        || (criteria.type && a.type != b.type)) return false;
    if (!storage_equal(a, b, criteria)) return false;
    return !decisions || (a.state == ReferenceState::Accepted && b.state == ReferenceState::Accepted);
}

bool target_evidence_missing(const Reference& a, const Reference& b, const Criteria& criteria)
{
    bool unknown = false;
    if (criteria.name) {
        if (settled_on_default(a, b) || settled_on_default(b, a)) return false;
        if (same_target_name(a, b)) return false;
        // A field with no name is known to have none; an empty name otherwise is not known.
        unknown |= (a.target_name.empty() && !a.no_name) || (b.target_name.empty() && !b.no_name);
    }
    if (criteria.mapped_address) {
        if (!conflicting_absolute(a, b)) {
            if (same_address(a, b)) return false;
            unknown |= !address_known(a) || !address_known(b);
        }
    }
    if (criteria.data_value) {
        if (a.target_value_hash && b.target_value_hash && a.target_value_hash == b.target_value_hash) return false;
        unknown |= !a.target_value_hash || !b.target_value_hash;
    }
    return unknown;
}

struct Argument {
    std::string shape, value;
    std::optional<std::int64_t> integer;
    const Reference* reference = nullptr;
    const BranchPlace* place = nullptr;
    std::uint16_t memory_bytes = 0; // Of the operand. `lea` has a size too, although it reads nothing.
    // What the operand reads: read_bytes wherever that is, place_bytes at the address in its field. A register moves the place.
    std::uint16_t read_bytes = 0, place_bytes = 0;
    std::optional<std::uint32_t> branch;
    // Of a call: where in this function it leads. `branch` is for jumps only, because a call also compares by its reference.
    std::optional<std::uint32_t> own_call;
    bool observed_destination = false, numeric_decision = false;
    std::size_t token_begin = 0, token_end = 0;
    std::uint16_t value_bits = 0, shape_bits = 0;
    bool encoding_known = false, register_value = false, seh_slot = false, thread_relative = false;
};
struct Instruction {
    Line line;
    std::uint64_t opcode = 0;
    std::uint64_t prefixes = 0;
    // Prefixes, opcode and ModRM: what picks this encoding, without the numbers that the arguments compare.
    std::string form;
    std::vector<Argument> arguments;
};
std::uint16_t byte_bits(unsigned offset, unsigned size)
{
    if (!size || offset>=16 || size>16-offset) return 0;
    return static_cast<std::uint16_t>(((std::uint32_t{1}<<size)-1)<<offset);
}
class MaskIndex {
public:
    explicit MaskIndex(std::vector<MaskSpan>& spans,const SymbolInput& input) : spans_(spans) {
        for(const auto& span:spans)if(!span.size || input.storage==Storage::Bss || span.offset>input.size
            || span.size>input.size-span.offset || span.offset>input.bytes.size() || span.size>input.bytes.size()-span.offset)
            throw ValidationError("Diff mask has no complete initialized backing");
        std::ranges::sort(spans,{},&MaskSpan::offset);
        std::size_t retained=0;
        for(const auto span:spans) {
            if(retained && span.offset<=spans[retained-1].offset+spans[retained-1].size)
                spans[retained-1].size=std::max(spans[retained-1].offset+spans[retained-1].size,span.offset+span.size)-spans[retained-1].offset;
            else spans[retained++]=span;
        }
        spans.resize(retained);
        for(const auto& span:spans)bytes_+=span.size;
    }
    std::uint64_t bytes() const noexcept {return bytes_;}
    bool contains(std::uint64_t at) const {
        const auto end=std::upper_bound(spans_.begin(),spans_.end(),at,[](auto value,const auto& span){return value<span.offset;});
        return end!=spans_.begin() && at<std::prev(end)->offset+std::prev(end)->size;
    }
    std::uint16_t bits(std::uint64_t at,unsigned size) const {
        std::uint16_t result=0;
        for(unsigned n=0;n<size;++n)if(contains(at+n))result|=byte_bits(n,1);
        return result;
    }
private:
    const std::vector<MaskSpan>& spans_;
    std::uint64_t bytes_=0;
};
void append_exclusion(std::vector<MaskSpan>& ranges,std::uint64_t at)
{
    if(!ranges.empty() && ranges.back().offset+ranges.back().size==at) {++ranges.back().size;return;}
    if(ranges.size()>=500000)throw ValidationError("Diff mask projected-range limit exceeded");
    ranges.push_back({at,1});
}
std::uint16_t raw_differences(const SymbolInput& target,const Line& a,const SymbolInput& base,const Line& b)
{
    if(a.length!=b.length)return byte_bits(0,std::max(a.length,b.length));
    std::uint16_t bits=0;
    for(unsigned n=0;n<a.length;++n)if(target.bytes[a.offset+n]!=base.bytes[b.offset+n])bits|=byte_bits(n,1);
    return bits;
}
struct MaskedArgument {bool shape=false,value=false; bool all()const{return shape&&value;}};
MaskedArgument masked_argument(const Argument& a,const Argument& b,bool payload_equal,std::uint16_t differences,
    std::uint16_t ignored,bool same_length)
{
    if(!same_length || !a.encoding_known || !b.encoding_known)return {};
    const auto covered=[&](std::uint16_t bits){return bits && (bits&ignored)==bits;};
    const auto component=[&](std::uint16_t bits,bool symbolic) {
        if(!symbolic && (differences&bits))bits&=differences;
        return covered(bits);
    };
    return {a.shape==b.shape || component(a.shape_bits|b.shape_bits,false),
        payload_equal || component(a.value_bits|b.value_bits,a.reference || b.reference || a.branch || b.branch || a.observed_destination || b.observed_destination)};
}
void masked_tokens(Line& line,const Argument& arg,MaskedArgument masked)
{
    for(auto i=arg.token_begin;i<arg.token_end;++i) {
        auto& t=line.tokens[i];
        const bool value=arg.register_value || t.kind==TokenKind::Number || t.kind==TokenKind::Symbol || t.kind==TokenKind::Address;
        if(t.differs && (masked.all() || (value?masked.value:masked.shape)))t.masked=true;
    }
}
void token(Line& line, std::string text, TokenKind kind = TokenKind::Text)
{
    line.tokens.push_back({std::move(text), kind, false});
}
// The wording other x86 tools print, so rows read the same beside them. Display only.
std::string memory_size_text(unsigned bits)
{
    switch (bits) {
    case 8: return "byte ptr ";
    case 16: return "word ptr ";
    case 32: return "dword ptr ";
    case 48: return "fword ptr ";
    case 64: return "qword ptr ";
    case 80: return "tbyte ptr ";
    case 128: return "xmmword ptr ";
    default: return std::to_string(bits) + "-bit ";
    }
}
const BranchPlace* place_at(const SymbolInput& input, std::uint32_t field)
{
    const auto found = std::ranges::lower_bound(input.branch_places, field, {}, &BranchPlace::offset);
    return found != input.branch_places.end() && found->offset == field ? &*found : nullptr;
}
std::string place_text(const std::string& name, std::int64_t addend)
{
    return name + (addend > 0 ? "+" : "") + (addend ? signed_hex(addend) : "");
}
// Where in its own function a call with this reference leads. A reference that was read from the bytes says it by its address.
std::optional<std::uint32_t> own_call(const SymbolInput& input, const Reference& reference)
{
    if (reference.type != 20 || reference.weak_target) return {};
    if (reference.state == ReferenceState::Accepted) return reference.local_target_offset;
    if (reference.state != ReferenceState::Observed || !reference.target_address) return {};
    const auto offset = *reference.target_address + static_cast<std::uint64_t>(reference.addend) - input.address;
    return offset < input.size ? std::optional(static_cast<std::uint32_t>(offset)) : std::nullopt;
}
void symbol_token(Line& line, const Reference& reference)
{
    const auto begin = line.tokens.size();
    // An address no name covers reads as that address plus "(no name)"; the text is never compared as a name.
    if (reference.no_name && reference.observed_address) token(line, hex(*reference.observed_address) + " ", TokenKind::Address);
    token(line, reference.target_name.empty() ? "(no name)" : reference.target_name, TokenKind::Symbol);
    if (reference.addend) token(line, (reference.addend > 0 ? "+" : "") + signed_hex(reference.addend), TokenKind::Number);
    if (reference.weak_target) {
        token(line, " {weak -> ");
        token(line, reference.weak_target->fallback_name, TokenKind::Symbol);
        token(line, ", search ");
        token(line, std::to_string(reference.weak_target->search), TokenKind::Number);
        token(line, "}");
    }
    if (!reference.link_alias_default.empty()) {
        token(line, " {alias of ");
        token(line, reference.link_alias_default, TokenKind::Symbol);
        token(line, "}");
    }
    for (auto at = begin; at < line.tokens.size(); ++at) {
        line.tokens[at].field = reference.offset;
        line.tokens[at].observed = reference.state == ReferenceState::Observed;
    }
}
// Puts the library aliases that the mapping records into the original's finished rows: _stricmp {alias of __stricmp}.
// Pairing rows and marking their differences read the text, so it has only the target's name until both are done.
void show_recorded_aliases(Result& result, const SymbolInput& target)
{
    std::map<std::uint32_t, const Reference*> aliased;
    for (const auto& reference : target.references)
        if (!reference.recorded_alias.empty() && !reference.target_name.empty()) aliased.emplace(reference.offset, &reference);
    if (aliased.empty()) return;
    for (auto& row : result.rows) {
        if (!row.target || row.target->kind != Line::Kind::Code) continue;
        auto& tokens = row.target->tokens;
        for (std::size_t n = 0; n < tokens.size(); ++n) {
            if (!tokens[n].field || tokens[n].kind != TokenKind::Symbol) continue;
            const auto at = aliased.find(*tokens[n].field);
            if (at == aliased.end() || tokens[n].text != at->second->target_name) continue;
            auto open = tokens[n], name = tokens[n], close = tokens[n];
            tokens[n].text = at->second->recorded_alias;
            open.text = " {alias of ";
            close.text = "}";
            open.kind = close.kind = TokenKind::Text;
            // The addend goes with the alias, as in a rebuilt object's line.
            const auto after = n + 1 < tokens.size() && tokens[n + 1].kind == TokenKind::Number && tokens[n + 1].field == tokens[n].field ? n + 2 : n + 1;
            const std::array added{std::move(open), std::move(name), std::move(close)};
            tokens.insert(tokens.begin() + static_cast<std::ptrdiff_t>(after), added.begin(), added.end());
            n = after + added.size() - 1;
        }
    }
}
struct DecodeBudget {
    static constexpr std::size_t limit = 128 * 1024 * 1024;
    std::size_t remaining = limit;
    std::uint64_t target_size = 0, base_size = 0;
    void charge(std::size_t bytes) {
        if (bytes > remaining)
            throw ValidationError("Not compared: decoding " + std::to_string(target_size) + " and " + std::to_string(base_size)
                + " bytes needs more than the " + std::to_string(limit / (1024 * 1024)) + " MiB decoded-record memory limit");
        remaining -= bytes;
    }
};
using storage_detail::storage_after;
using storage_detail::storage_at;
using storage_detail::validated_storage_ranges;
bool whole_data_scope(const SymbolInput& input, const NativeTaskControl* control)
{
    // Physical code storage can contain an independently declared data symbol.
    // Exclude ordinary code/mixed envelopes before allocating validation state.
    std::uint64_t covered = 0;
    for (const auto& range : input.storage_ranges) {
        detail::task_checkpoint(control);
        if (range.kind != StorageRangeKind::Data || range.size > input.size - covered) return false;
        covered += range.size;
    }
    if (!covered || covered != input.size) return false;
    const auto ranges = validated_storage_ranges(input, control);
    std::uint64_t next = 0;
    for (const auto& range : ranges) {
        if (range.offset != next) return false;
        next += range.size;
    }
    return next == input.size;
}
std::vector<Instruction> decode(const SymbolInput& input, const CompareOptions& options, bool& complete,
    DecodeBudget& budget, std::vector<std::string>& diagnostics, const NativeTaskControl* control)
{
    auto decoder = detail::code_decoder();
    const auto fields = reference_index(input);
    note_overlapping_fields(fields, complete, diagnostics);
    budget.charge(input.storage_ranges.size() * sizeof(StorageRange) * 3);
    const auto ranges = validated_storage_ranges(input, control);
    std::vector<std::uint32_t> ordinals;
    ordinals.reserve(ranges.size());
    std::uint32_t data_ordinal = 0, padding_ordinal = 0;
    for (const auto& range : ranges) {
        ordinals.push_back(range.kind == StorageRangeKind::Data ? data_ordinal++ : padding_ordinal++);
    }
    std::unordered_set<std::uint32_t> rejected;
    for (const auto& field : input.references) if (field.state == ReferenceState::Rejected) rejected.insert(field.offset);
    // An incomplete row always says why.
    const auto unproved = [&](std::string_view why) {
        complete = false;
        if (diagnostics.size() < 256 && std::ranges::find(diagnostics, why) == diagnostics.end()) diagnostics.emplace_back(why);
    };
    std::vector<Instruction> result;
    std::size_t range_index = 0;
    for (std::size_t offset = 0; offset < input.bytes.size();) {
        detail::task_checkpoint(control);
        if (result.size() == options.instruction_limit) {
            complete = false;
            const std::string message = "Instruction analysis limit reached";
            if (std::ranges::find(diagnostics,message)==diagnostics.end()) diagnostics.push_back(message);
            break;
        }
        Instruction ins;
        ins.line.offset = static_cast<std::uint32_t>(offset);
        while (range_index < ranges.size() && offset >= std::uint64_t(ranges[range_index].offset) + ranges[range_index].size) ++range_index;
        const auto* range = range_index < ranges.size() && offset >= ranges[range_index].offset ? &ranges[range_index] : nullptr;
        const auto available = std::min(input.bytes.size() - offset, range ? std::size_t(range->offset) + range->size - offset
            : range_index < ranges.size() ? std::size_t(ranges[range_index].offset) - offset : input.bytes.size() - offset);
        if (const auto* reference = reference_at(fields, static_cast<std::uint32_t>(offset)); reference && reference->width == 4
            && available >= 4) {
            ins.opcode = 0x10000; ins.line.length = 4;
            ins.line.kind = Line::Kind::Data;
            token(ins.line, ".dword", TokenKind::Mnemonic); token(ins.line, " ");
            Argument arg; arg.shape = "inline-data"; arg.reference = reference;
            arg.value_bits=byte_bits(0,4);arg.encoding_known=true;
            arg.token_begin = ins.line.tokens.size(); symbol_token(ins.line, *reference); arg.token_end = ins.line.tokens.size();
            ins.arguments.push_back(std::move(arg));
        } else if (range) {
            ins.line.length = 1;
            ins.line.kind = range->kind == StorageRangeKind::Padding ? Line::Kind::Padding : Line::Kind::Data;
            token(ins.line, range->kind == StorageRangeKind::Padding ? ".padding" : ".byte", TokenKind::Mnemonic); token(ins.line, " ");
            Argument arg; arg.shape = "storage-byte"; arg.numeric_decision = true;
            arg.value_bits=1;arg.encoding_known=true;
            arg.integer = std::to_integer<unsigned>(input.bytes[offset]); arg.value = hex(static_cast<std::uint64_t>(*arg.integer));
            arg.token_begin = ins.line.tokens.size(); token(ins.line, arg.value, TokenKind::Number); arg.token_end = ins.line.tokens.size();
            ins.arguments.push_back(std::move(arg));
        } else {
            ZydisDecodedInstruction instruction{};
            std::array<ZydisDecodedOperand, ZYDIS_MAX_OPERAND_COUNT> operands{};
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, input.bytes.data() + offset,
                available, &instruction, operands.data()))) {
                ins.opcode = 0x10100 + std::to_integer<unsigned>(input.bytes[offset]);
                ins.line.length = 1; token(ins.line, ".byte", TokenKind::Mnemonic); token(ins.line, " ");
                token(ins.line, hex(std::to_integer<unsigned>(input.bytes[offset])), TokenKind::Number);
                unproved("Bytes that do not decode as an instruction");
            } else {
                ins.opcode = instruction.mnemonic;
                const bool far_branch = instruction.meta.branch_type == ZYDIS_BRANCH_TYPE_FAR;
                if (far_branch) ins.opcode |= std::uint64_t{1} << 32;
                // Zydis shares RET's mnemonic across near/far and 16/32-bit
                // forms. These change the stack/control transfer semantics.
                if (instruction.mnemonic == ZYDIS_MNEMONIC_RET)
                    ins.opcode |= std::uint64_t{instruction.operand_width} << 40;
                ins.prefixes = instruction.attributes & (ZYDIS_ATTRIB_HAS_LOCK | ZYDIS_ATTRIB_HAS_REP
                    | ZYDIS_ATTRIB_HAS_REPE | ZYDIS_ATTRIB_HAS_REPNE | ZYDIS_ATTRIB_HAS_BND
                    | ZYDIS_ATTRIB_HAS_XACQUIRE | ZYDIS_ATTRIB_HAS_XRELEASE | ZYDIS_ATTRIB_HAS_NOTRACK
                    | ZYDIS_ATTRIB_HAS_BRANCH_NOT_TAKEN | ZYDIS_ATTRIB_HAS_BRANCH_TAKEN);
                ins.line.length = instruction.length;
                {
                    std::size_t form_end = instruction.length;
                    if (instruction.raw.disp.size) form_end = std::min<std::size_t>(form_end, instruction.raw.disp.offset);
                    for (const auto& immediate : instruction.raw.imm)
                        if (immediate.size) form_end = std::min<std::size_t>(form_end, immediate.offset);
                    ins.form.assign(reinterpret_cast<const char*>(input.bytes.data() + offset), form_end);
                }
                if (ins.prefixes & ZYDIS_ATTRIB_HAS_LOCK) token(ins.line, "lock ");
                if (ins.prefixes & ZYDIS_ATTRIB_HAS_REP) token(ins.line, "rep ");
                if (ins.prefixes & ZYDIS_ATTRIB_HAS_REPE) token(ins.line, "repe ");
                if (ins.prefixes & ZYDIS_ATTRIB_HAS_REPNE) token(ins.line, "repne ");
                if (instruction.mnemonic == ZYDIS_MNEMONIC_RET && instruction.operand_width == 16) token(ins.line, "o16 ");
                token(ins.line, far_branch && instruction.mnemonic == ZYDIS_MNEMONIC_RET ? "retf"
                    : ZydisMnemonicGetString(instruction.mnemonic), TokenKind::Mnemonic);
                unsigned immediate = 0;
                for (unsigned i = 0; i < instruction.operand_count_visible; ++i) {
                    token(ins.line, i ? ", " : " ");
                    const auto& operand = operands[i];
                    Argument arg;
                    auto operand_field = Token::no_field;
                    arg.token_begin = ins.line.tokens.size();
                    arg.shape = std::to_string(operand.type) + ":" + std::to_string(operand.size);
                    arg.encoding_known=instruction.encoding==ZYDIS_INSTRUCTION_ENCODING_LEGACY;
                    arg.shape_bits=byte_bits(0,instruction.raw.prefix_count);
                    unsigned opcode_offset=instruction.raw.prefix_count;
                    if(instruction.opcode_map==ZYDIS_OPCODE_MAP_0F)++opcode_offset;
                    else if(instruction.opcode_map!=ZYDIS_OPCODE_MAP_DEFAULT)arg.encoding_known=false;
                    arg.shape_bits|=byte_bits(opcode_offset,1);
                    if(instruction.attributes&ZYDIS_ATTRIB_HAS_MODRM)arg.shape_bits|=byte_bits(instruction.raw.modrm.offset,1);
                    if(instruction.attributes&ZYDIS_ATTRIB_HAS_SIB)arg.shape_bits|=byte_bits(instruction.raw.sib.offset,1);

                    if (operand.type == ZYDIS_OPERAND_TYPE_REGISTER) {
                        arg.register_value=true;
                        if(operand.encoding==ZYDIS_OPERAND_ENCODING_MODRM_REG || operand.encoding==ZYDIS_OPERAND_ENCODING_MODRM_RM)
                            arg.value_bits=byte_bits(instruction.raw.modrm.offset,1)|byte_bits(0,instruction.raw.prefix_count);
                        else if(operand.encoding==ZYDIS_OPERAND_ENCODING_OPCODE)
                            arg.value_bits=byte_bits(opcode_offset,1)|byte_bits(0,instruction.raw.prefix_count);
                        else arg.encoding_known=false;
                        arg.value = ZydisRegisterGetString(operand.reg.value);
                        token(ins.line, arg.value, TokenKind::Register);
                    } else if (operand.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                        if (immediate < 2) {
                            if (instruction.raw.imm[immediate].size) operand_field = instruction.raw.imm[immediate].offset;
                            arg.value_bits=byte_bits(instruction.raw.imm[immediate].offset,instruction.raw.imm[immediate].size/8);
                            const auto field = static_cast<std::uint32_t>(offset + instruction.raw.imm[immediate++].offset);
                            arg.reference = reference_at(fields, field); arg.numeric_decision = rejected.contains(field);
                            if (arg.reference && instruction.raw.imm[immediate - 1].size != arg.reference->width * 8) {
                                arg.reference = nullptr; unproved("A field's width differs from its operand");
                            }
                        }
                        if (arg.reference) {
                            if (instruction.meta.category != ZYDIS_CATEGORY_CALL && arg.reference->type == 20)
                                arg.branch = arg.reference->local_target_offset;
                            else if (instruction.meta.category == ZYDIS_CATEGORY_CALL) arg.own_call = own_call(input, *arg.reference);
                            symbol_token(ins.line, *arg.reference);
                        } else if (operand.imm.is_relative) {
                            ZyanU64 destination = 0;
                            if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&instruction, &operand, input.address + offset, &destination))) {
                                if (instruction.meta.category != ZYDIS_CATEGORY_CALL
                                    && destination >= input.address && destination - input.address < input.size)
                                    arg.branch = static_cast<std::uint32_t>(destination - input.address);
                                else { arg.integer = static_cast<std::int64_t>(destination); arg.observed_destination = true; if (!arg.numeric_decision) arg.place = place_at(input, static_cast<std::uint32_t>(offset + operand_field)); }
                                arg.value = hex(arg.branch ? *arg.branch : destination);
                                if (!arg.branch && !arg.place && destination >= input.address && destination - input.address < input.size)
                                    arg.own_call = static_cast<std::uint32_t>(destination - input.address);
                                if (arg.own_call && !input.name.empty())
                                    token(ins.line, place_text(input.name.substr(0, 256), std::int64_t(*arg.own_call) - input.lead), TokenKind::Symbol);
                                else token(ins.line, arg.own_call ? hex(*arg.own_call) : arg.value, TokenKind::Address);
                            }
                        } else {
                            arg.integer = operand.imm.is_signed ? operand.imm.value.s : static_cast<std::int64_t>(operand.imm.value.u);
                            arg.value = signed_hex(*arg.integer); token(ins.line, arg.value, TokenKind::Number);
                        }
                    } else if (operand.type == ZYDIS_OPERAND_TYPE_MEMORY) {
                        arg.memory_bytes = operand.size / 8;
                        if (operand.mem.type != ZYDIS_MEMOP_TYPE_AGEN) arg.read_bytes = arg.memory_bytes;
                        if (operand.mem.base == ZYDIS_REGISTER_NONE && operand.mem.index == ZYDIS_REGISTER_NONE)
                            arg.place_bytes = arg.read_bytes;
                        arg.shape += ":" + std::to_string(operand.mem.segment) + ":" + std::to_string(operand.mem.base)
                            + ":" + std::to_string(operand.mem.index) + ":" + std::to_string(operand.mem.scale);
                        arg.thread_relative = operand.mem.segment == ZYDIS_REGISTER_FS || operand.mem.segment == ZYDIS_REGISTER_GS;
                        arg.seh_slot = detail::seh_fs_zero(instruction, operand) && arg.encoding_known;
                        token(ins.line, memory_size_text(operand.size));
                        if (operand.mem.segment != ZYDIS_REGISTER_DS && operand.mem.segment != ZYDIS_REGISTER_SS) {
                            token(ins.line, ZydisRegisterGetString(operand.mem.segment), TokenKind::Register); token(ins.line, ":");
                        }
                        token(ins.line, "["); bool has_base = false;
                        if (operand.mem.base != ZYDIS_REGISTER_NONE) {
                            token(ins.line, ZydisRegisterGetString(operand.mem.base), TokenKind::Register); has_base = true;
                        }
                        if (operand.mem.index != ZYDIS_REGISTER_NONE) {
                            if (has_base) token(ins.line, "+");
                            token(ins.line, ZydisRegisterGetString(operand.mem.index), TokenKind::Register);
                            token(ins.line, "*" + std::to_string(operand.mem.scale)); has_base = true;
                        }
                        if (instruction.raw.disp.size) {
                            operand_field = instruction.raw.disp.offset;
                            arg.value_bits=byte_bits(instruction.raw.disp.offset,instruction.raw.disp.size/8);
                            const auto field = static_cast<std::uint32_t>(offset + instruction.raw.disp.offset);
                            arg.reference = reference_at(fields, field); arg.numeric_decision = rejected.contains(field);
                            if (arg.reference && instruction.raw.disp.size != arg.reference->width * 8) {
                                arg.reference = nullptr; unproved("A field's width differs from its operand");
                            }
                        }
                        if (arg.reference) {
                            if (has_base) token(ins.line, "+");
                            symbol_token(ins.line, *arg.reference);
                        } else {
                            arg.integer = operand.mem.disp.value; arg.value = signed_hex(*arg.integer);
                            if (*arg.integer || !has_base) {
                                if (has_base && *arg.integer > 0) token(ins.line, "+");
                                token(ins.line, arg.value, TokenKind::Number);
                            }
                        }
                        token(ins.line, "]");
                    } else {
                        arg.value = "<unsupported operand>";
                        token(ins.line, arg.value); unproved("An operand kind the comparison does not read");
                    }
                    arg.token_end = ins.line.tokens.size();
                    for (auto j = arg.token_begin; j < arg.token_end; ++j)
                        ins.line.tokens[j].operand_field = operand_field;
                    ins.arguments.push_back(std::move(arg));
                }
            }
        }
        if (range) {
            // Position within the ordered range is an alignment identity. Data
            // bytes must not become LCS anchors at a different byte position.
            ins.opcode = (std::uint64_t{1} << 63) | (std::uint64_t(range->kind == StorageRangeKind::Padding) << 62)
                | (std::uint64_t(ins.line.length == 4) << 61) | (std::uint64_t(ordinals[range_index]) << 32) | (offset - range->offset);
        }
        for (auto& arg : ins.arguments) if (arg.branch && storage_at(ranges, *arg.branch)) {
            complete = false; arg.numeric_decision = true;
            const std::string message = "Branch destination overlaps declared non-executable storage";
            if (std::ranges::find(diagnostics, message) == diagnostics.end()) diagnostics.push_back(message);
        }
        std::size_t cost = sizeof(Instruction) + ins.line.tokens.capacity() * sizeof(Token)
            + ins.arguments.capacity() * sizeof(Argument);
        for (const auto& t : ins.line.tokens) cost += t.text.capacity();
        for (const auto& a : ins.arguments) cost += a.shape.capacity() + a.value.capacity();
        budget.charge(cost * 3); // vector growth, alignment records and displayed line copies
        offset += ins.line.length;
        result.push_back(std::move(ins));
    }
    return result;
}
// A name a compiler gives to data: a string ($SG12, ??_C@...), a value-named constant, a numbered temporary ($T12), a
// static guard or function-local static, an EH or RTTI record, a vtable, an export anchor, or a static numbered by its
// object ($S7, _x$S56). A name that only starts with `$` or `_$`, such as the assembler label `$Worker`, is none of these.
bool compiler_data_name(std::string_view name) noexcept
{
    if (name.starts_with("??_C@") || name.starts_with(stored_format::anchor_prefix)) return true;
    if (const auto hint = inspect_generated_symbol(name, "msvc5")) switch (hint->kind) {
        case GeneratedKind::Initializer: case GeneratedKind::Terminator: case GeneratedKind::LifetimeHelper:
        case GeneratedKind::EhHandler: case GeneratedKind::UnwindFunclet: case GeneratedKind::CatchFunclet: return false;
        default: return true;
    }
    const auto split = name.rfind("$S");
    return split != name.npos && split + 2 < name.size()
        && std::ranges::all_of(name.substr(split + 2), [](char c) { return c >= '0' && c <= '9'; });
}
// Calls visit(offset, instruction, operand) for each near call or jump with a relative operand. The walk is decode()'s,
// so that a field found here never starts an instruction there.
template<class Visit>
void visit_relative_branches(const SymbolInput& input, const ReferenceIndex& fields, const std::vector<StorageRange>& ranges,
                             const NativeTaskControl* control, Visit&& visit)
{
    auto decoder = detail::code_decoder();
    std::size_t range_index = 0;
    for (std::size_t offset = 0; offset < input.bytes.size();) {
        detail::task_checkpoint(control);
        while (range_index < ranges.size() && offset >= std::uint64_t(ranges[range_index].offset) + ranges[range_index].size) ++range_index;
        const auto* range = range_index < ranges.size() && offset >= ranges[range_index].offset ? &ranges[range_index] : nullptr;
        const auto available = std::min(input.bytes.size() - offset, range ? std::size_t(range->offset) + range->size - offset
            : range_index < ranges.size() ? std::size_t(ranges[range_index].offset) - offset : input.bytes.size() - offset);
        if (const auto* reference = reference_at(fields, static_cast<std::uint32_t>(offset)); reference && reference->width == 4
            && available >= 4) {
            offset += 4;
            continue;
        }
        ZydisDecodedInstruction instruction{};
        std::array<ZydisDecodedOperand, ZYDIS_MAX_OPERAND_COUNT> operands{};
        if (range || !ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, input.bytes.data() + offset, available, &instruction,
                                                          operands.data()))) {
            ++offset;
            continue;
        }
        const auto at = offset;
        offset += instruction.length;
        const auto category = instruction.meta.category;
        if ((category == ZYDIS_CATEGORY_CALL || category == ZYDIS_CATEGORY_UNCOND_BR || category == ZYDIS_CATEGORY_COND_BR)
            && instruction.meta.branch_type != ZYDIS_BRANCH_TYPE_FAR && instruction.operand_count_visible
            && operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && operands[0].imm.is_relative
            && (instruction.raw.imm[0].size == 32 || instruction.raw.imm[0].size == 8))
            visit(at, instruction, operands[0]);
    }
}
} // namespace

void name_branch_places(SymbolInput& input, const BranchPlaceNames& names, const NativeTaskControl* control)
{
    if (input.storage != Storage::Code) return;
    ReferenceIndex fields;
    std::vector<StorageRange> ranges;
    try {
        fields = reference_index(input);
        ranges = validated_storage_ranges(input, control);
    } catch (const ValidationError&) {
        return; // decode() reports these inputs.
    }
    input.branch_places.clear();
    visit_relative_branches(input, fields, ranges, control, [&](std::size_t at, const auto& instruction, const auto& operand) {
        const auto field = static_cast<std::uint32_t>(at + instruction.raw.imm[0].offset);
        const auto destination = std::int64_t(input.address) + std::int64_t(at) + instruction.length + operand.imm.value.s;
        if (destination < 0 || reference_at(fields, field)
            || (std::uint64_t(destination) >= input.address && std::uint64_t(destination) - input.address < input.size)) return;
        if (auto place = names(static_cast<std::uint64_t>(destination))) {
            place->offset = field;
            input.branch_places.push_back(std::move(*place));
        }
    });
}

// ML and TASM write a call or jump to a label in the same section as a displacement, with no relocation. Read one
// that lands outside this symbol as the object symbol it lands on, so that it compares like a relocated operand.
// One that has no such symbol, or an 8-bit distance, which no relocation can describe, gets a BranchPlace instead.
void name_section_branches(const Object& object, std::size_t index, SymbolInput& input, const NativeTaskControl* control)
{
    if (input.storage != Storage::Code || index >= object.symbols().size()) return;
    const auto& symbols = object.symbols();
    const auto& symbol = symbols[index];
    if (!symbol.section || symbol.section_symbol || symbol.location != Location::Defined) return;
    // Data in a code section has no calls, even where its bytes look like one. Only a type, a value name or a name a
    // compiler gives to data says that a symbol is data. Any other symbol without a function type, such as an assembler
    // label, is read as code: untyped COFF cannot tell a label of code from one of data.
    const auto known_data = [&](std::size_t i) {
        const auto& s = symbols[i];
        return !s.function() && (object.debug_types().data.contains(i)
            || parse_real_literal_name(s.name).status != RealNameStatus::Ordinary || compiler_data_name(s.name));
    };
    if (!symbol.function() && (input.extent_source == ExtentSource::DebugType || input.extent_source == ExtentSource::ValueName
            || input.extent_source == ExtentSource::CoffDataAllocation || known_data(index)))
        return;
    // How far a symbol that does not start at the destination reaches: its stated function size, or for data its
    // CodeView type size or the width its value name gives. None when nothing states it.
    const auto known_size = [&](std::size_t i) -> std::optional<std::uint64_t> {
        const auto& s = symbols[i];
        if (s.size) return *s.size;
        if (s.function()) return std::nullopt;
        if (const auto found = object.debug_types().data.find(i); found != object.debug_types().data.end())
            return found->second.size && *found->second.size ? found->second.size : std::nullopt;
        if (const auto literal = parse_real_literal_name(s.name); literal.status == RealNameStatus::Value) return literal.width;
        return std::nullopt;
    };
    const auto& section = object.sections()[*symbol.section];
    ReferenceIndex fields;
    std::vector<StorageRange> ranges;
    try {
        fields = reference_index(input);
        ranges = validated_storage_ranges(input, control);
    } catch (const ValidationError&) {
        return; // decode() reports these inputs.
    }
    // Every field with a relocation, by section offset, including the ones read_symbol() left out as unsupported or
    // crossing the symbol's ends: an operand with any relocation is never read again here.
    constexpr std::uint64_t widest_relocation = 8; // No COFF relocation writes more; an unknown width counts as this.
    const std::uint64_t begin = input.address, end = begin + input.size;
    std::vector<std::pair<std::uint64_t, std::uint64_t>> taken;
    // Only a relocation that starts less than widest_relocation bytes before the symbol can reach into it.
    const auto by_offset = object.relocations_by_offset(*symbol.section);
    const auto offset_of = [&](std::uint32_t n) { return std::uint64_t(section.relocations[n].offset); };
    add_symbol_extent_work(1);
    for (auto at = std::ranges::lower_bound(by_offset, begin < widest_relocation ? 0 : begin - widest_relocation + 1, {}, offset_of);
         at != by_offset.end() && offset_of(*at) < end; ++at) {
        detail::task_checkpoint(control);
        add_symbol_extent_work(1);
        const auto& relocation = section.relocations[*at];
        const auto first = std::uint64_t(relocation.offset);
        const auto last = first + (relocation.width ? std::min<std::uint64_t>(relocation.width, widest_relocation) : widest_relocation);
        if (last > begin) taken.emplace_back(first, last);
    }
    for (const auto& reference : input.references)
        taken.emplace_back(begin + reference.offset, begin + reference.offset + std::clamp<std::uint64_t>(reference.width, 1, widest_relocation));
    std::ranges::sort(taken);
    // Fields are asked for in increasing order, and no field is wider than widest_relocation, so a cursor finds the
    // few that can overlap.
    std::size_t taken_cursor = 0;
    const auto overlaps = [&](std::uint64_t start, unsigned width) {
        while (taken_cursor < taken.size() && taken[taken_cursor].first + widest_relocation <= start) {
            ++taken_cursor;
            add_symbol_extent_work(1);
        }
        for (auto i = taken_cursor; i < taken.size() && taken[i].first < start + width; ++i) {
            add_symbol_extent_work(1);
            if (taken[i].second > start) return true;
        }
        return false;
    };
    // The references added here share read_symbol()'s limit, from what it charged.
    std::size_t retained = std::max(input.charged_bytes, input.bytes.size());
    const auto in_section = object.section_symbols(*symbol.section, false);
    const auto value_of = [&](std::uint32_t i) { return symbols[i].value; };
    // The one name among these, preferring externals; none for a tie of different names.
    const auto one_name = [&](auto&& candidates, auto&& eligible) -> std::optional<std::uint32_t> {
        std::optional<std::uint32_t> found;
        for (const int storage_class : {2, 3}) {
            for (const auto i : candidates) {
                if (symbols[i].storage_class != storage_class || !eligible(symbols[i])) continue;
                if (found && symbols[*found].name != symbols[i].name) return std::nullopt;
                if (!found) found = i;
            }
            if (found) return found;
        }
        return found;
    };
    std::vector<Reference> added;
    const auto charge = [&](std::size_t cost) {
        if (cost > 64 * 1024 * 1024 - std::min(retained, std::size_t{64 * 1024 * 1024}))
            throw ValidationError("Diff symbol-input memory limit exceeded");
        retained += cost;
    };
    const auto add_place = [&](std::size_t field, std::uint32_t landing) {
        const auto after = std::ranges::upper_bound(in_section, landing, {}, value_of);
        add_symbol_extent_work(1);
        if (after == in_section.begin()) return;
        const auto start = value_of(*std::prev(after));
        const auto group = std::ranges::equal_range(in_section.begin(), after, start, {}, value_of);
        add_symbol_extent_work(group.size());
        BranchPlace place{static_cast<std::uint32_t>(field), {}, std::int64_t(landing) - start};
        for (const auto i : group) {
            if (i == index) { place.names.assign(1, {}); break; }
            if (!numbered_compiler_name(symbols[i].name)) place.names.push_back(symbols[i].name);
        }
        if (place.names.empty()) return;
        std::size_t cost = sizeof(BranchPlace);
        for (const auto& name : place.names) cost += sizeof(name) + name.size();
        charge(cost);
        input.branch_places.push_back(std::move(place));
    };
    input.branch_places.clear();
    visit_relative_branches(input, fields, ranges, control, [&](std::size_t at, const auto& instruction, const auto& operand) {
        const auto field = at + instruction.raw.imm[0].offset;
        if (overlaps(begin + field, instruction.raw.imm[0].size / 8)) return;
        const auto destination = std::int64_t(input.address) + std::int64_t(at) + instruction.length + operand.imm.value.s;
        if (destination < 0 || destination >= std::int64_t(section.size)) return;
        if (std::uint64_t(destination) >= input.address && std::uint64_t(destination) - input.address < input.size) return;
        const auto landing = static_cast<std::uint32_t>(destination);
        const auto place = [&] { add_place(field, landing); };
        if (instruction.raw.imm[0].size != 32) return place();
        std::optional<std::uint32_t> target;
        std::int64_t addend = 0;
        const auto same = std::ranges::equal_range(in_section, landing, {}, value_of);
        if (!same.empty()) {
            target = one_name(same, [](const Symbol&) { return true; });
            if (!target) return place();
        } else {
            // Inside a symbol only when the last symbol before the destination is an external or a function, and the
            // destination is inside its known size. read_symbol() ends a symbol without a size no earlier than the
            // next symbol, so nothing between them can end it. Data or a label there leaves the destination a number,
            // and so does data whose size is unknown.
            const auto before = std::ranges::lower_bound(in_section, landing, {}, value_of);
            add_symbol_extent_work(1);
            if (before == in_section.begin()) return;
            const auto group = std::ranges::equal_range(in_section.begin(), before, value_of(*std::prev(before)), {}, value_of);
            add_symbol_extent_work(group.size());
            target = one_name(group, [](const Symbol& s) { return s.storage_class == 2 || s.function(); });
            if (!target) return place();
            const auto& owner = symbols[*target];
            if (*target == index || owner.name == symbol.name) return place();
            const auto size = known_size(*target);
            if ((!size && known_data(*target)) || (size && std::uint64_t(landing) >= std::uint64_t(owner.value) + *size)) return place();
            addend = landing - owner.value;
        }
        const auto& named = symbols[*target];
        if (named.location != Location::Defined || named.section_symbol) return;
        charge(sizeof(Reference) * 2 + named.name.size() + 128);
        Reference reference;
        reference.offset = static_cast<std::uint32_t>(field);
        reference.type = 20;
        reference.width = 4;
        reference.target_name = named.name;
        reference.addend = addend;
        reference.target_storage = section.storage;
        reference.coff_target_location = Location::Defined;
        reference.coff_target_own_static = named.storage_class == 3;
        reference.state = ReferenceState::Accepted;
        reference.assembled_branch = true;
        added.push_back(std::move(reference));
    });
    if (added.empty()) return;
    const auto count = added.size();
    input.references.insert(input.references.end(), std::make_move_iterator(added.begin()), std::make_move_iterator(added.end()));
    input.annotations.push_back(assembled_branch_note(count));
}
std::string assembled_branch_note(std::size_t count)
{
    return count == 1
        ? std::string("1 call or jump in your object has no relocation; it is read as the symbol it lands on in the same section")
        : std::to_string(count) + " calls and jumps in your object have no relocation; they are read as the symbols they land on in the same section";
}
namespace {

using Pair = std::pair<std::optional<std::size_t>, std::optional<std::size_t>>;
// Pairs rows through the Patience, Myers and Compact steps of the similar crate (third_party/similar),
// as objdiff does. That is the floor for how well rows pair: change it for a pairing that scores no worse.
class Aligner {
public:
    using Opcodes = std::span<const std::uint64_t>;
    enum class Kind { Equal, Delete, Insert };
    struct Hunk {
        Kind kind;
        std::size_t a, b, length;
        std::size_t a_end() const { return kind == Kind::Insert ? a : a + length; }
        std::size_t b_end() const { return kind == Kind::Delete ? b : b + length; }
    };
    struct Script { Opcodes a, b; std::vector<Hunk>& hunks; };

    const std::vector<Instruction>& target;
    const std::vector<Instruction>& base;
    const NativeTaskControl* control;
    std::size_t cells;
    // For the rare stretch that outruns Myers: two large functions with little in common.
    std::uint64_t edit_work = std::uint64_t{cells} * 1024;
    bool limited = false;
    std::vector<Pair> pairs;
    std::vector<std::ptrdiff_t> forward, backward;

    static std::size_t common_prefix(Opcodes x, std::size_t at, std::size_t end, Opcodes y, std::size_t other, std::size_t other_end)
    {
        std::size_t n = 0;
        while (at + n < end && other + n < other_end && x[at + n] == y[other + n]) ++n;
        return n;
    }
    static std::size_t common_suffix(Opcodes x, std::size_t at, std::size_t end, Opcodes y, std::size_t other, std::size_t other_end)
    {
        std::size_t n = 0;
        while (end - n > at && other_end - n > other && x[end - n - 1] == y[other_end - n - 1]) ++n;
        return n;
    }

    // Peels a long run off the front of a stretch where one side is at least twice the other.
    bool front_anchor(const Script& s, std::size_t& a, std::size_t ae, std::size_t& b, std::size_t be)
    {
        static constexpr std::size_t max_skip = 4, min_common = 96;
        const auto n = ae - a, m = be - b;
        if (n <= min_common || m <= min_common || std::max(n, m) < std::min(n, m) * 2) return false;
        std::optional<std::tuple<std::size_t, std::ptrdiff_t, std::size_t, std::size_t>> best;
        for (std::size_t x = 0; x <= std::min(n - 1, max_skip); ++x) {
            for (std::size_t y = 0; y <= std::min(m - 1, max_skip); ++y) {
                if ((x == 0) == (y == 0) || (m > n && x) || (n > m && y) || s.b[b + y] != s.a[a + x]) continue;
                const auto common = common_prefix(s.a, a + x, ae, s.b, b + y, be);
                if (common < min_common) continue;
                const std::tuple candidate{common, -static_cast<std::ptrdiff_t>(std::max(x, y)), x, y};
                if (!best || candidate > *best || common >= min_common * 8) best = candidate;
                if (common >= min_common * 8) goto found;
            }
        }
    found:
        if (!best) return false;
        const auto [common, span, x, y] = *best;
        if (y) s.hunks.push_back({Kind::Insert, a, b, y});
        if (x) s.hunks.push_back({Kind::Delete, a, b, x});
        s.hunks.push_back({Kind::Equal, a + x, b + y, common});
        a += x + common; b += y + common;
        return true;
    }

    // An exact table when one side is short and the other long, where Myers would be slow.
    bool small_side(const Script& s, std::size_t a, std::size_t ae, std::size_t b, std::size_t be)
    {
        const auto n = ae - a, m = be - b;
        if (std::min(n, m) > 64 || std::max(n, m) < 512 || n * m > 64000000) return false;
        // Rows run over the shorter side, and a tie removes from the side the rows run over.
        const bool by_target = n <= m;
        const auto p = by_target ? n : m, q = by_target ? m : n, width = q + 1;
        const auto same = [&](std::size_t i, std::size_t j) {
            return by_target ? s.a[a + i] == s.b[b + j] : s.b[b + i] == s.a[a + j];
        };
        std::vector<std::uint8_t> table((p + 1) * width);
        for (std::size_t i = p; i-- > 0;) {
            detail::task_checkpoint(control);
            for (std::size_t j = q; j-- > 0;) table[i * width + j] = same(i, j) ? table[(i + 1) * width + j + 1] + 1
                : std::max(table[(i + 1) * width + j], table[i * width + j + 1]);
        }
        // A run stays one hunk: how far compaction can slide a hunk depends on the runs around it.
        const auto first = s.hunks.size();
        const auto add = [&](Kind kind, std::size_t i, std::size_t j, std::size_t length) {
            if (s.hunks.size() > first && s.hunks.back().kind == kind) s.hunks.back().length += length;
            else s.hunks.push_back({kind, a + (by_target ? i : j), b + (by_target ? j : i), length});
        };
        const auto own = by_target ? Kind::Delete : Kind::Insert, other = by_target ? Kind::Insert : Kind::Delete;
        std::size_t i = 0, j = 0;
        while (i < p && j < q) {
            if (same(i, j) && table[i * width + j] == table[(i + 1) * width + j + 1] + 1) add(Kind::Equal, i++, j++, 1);
            else if (table[(i + 1) * width + j] >= table[i * width + j + 1]) add(own, i++, j, 1);
            else add(other, i, j++, 1);
        }
        if (i < p) add(own, i, j, p - i);
        if (j < q) add(other, i, j, q - j);
        return true;
    }

    // The furthest-reaching paths from both ends meet here, at the middle of a shortest edit script.
    std::optional<std::pair<std::size_t, std::size_t>> middle_snake(const Script& s, std::size_t a, std::size_t ae, std::size_t b, std::size_t be)
    {
        using Index = std::ptrdiff_t;
        const auto n = static_cast<Index>(ae - a), m = static_cast<Index>(be - b);
        const Index delta = n - m, reach = (n + m + 1) / 2 + 1;
        const bool odd = (delta & 1) != 0;
        const auto needed = static_cast<std::size_t>(2 * reach + 2);
        if (forward.size() < needed) { forward.resize(needed); backward.resize(needed); }
        const auto slot = [reach](Index k) { return static_cast<std::size_t>(k + reach); };
        forward[slot(1)] = backward[slot(1)] = 0;
        const auto spend = [this](Index advance) {
            const auto work = static_cast<std::uint64_t>(advance) + 1;
            if (work > edit_work) return false;
            edit_work -= work;
            return true;
        };
        const auto split = [&](Index x, Index y) -> std::optional<std::pair<std::size_t, std::size_t>> {
            if (x < 0 || y < 0 || x > n || y > m) return std::nullopt;
            return std::pair{a + static_cast<std::size_t>(x), b + static_cast<std::size_t>(y)};
        };
        for (Index d = 0; d < reach; ++d) {
            detail::task_checkpoint(control);
            for (Index k = d; k >= -d; k -= 2) {
                auto x = k == -d || (k != d && forward[slot(k - 1)] < forward[slot(k + 1)]) ? forward[slot(k + 1)] : forward[slot(k - 1)] + 1;
                const auto x0 = x, y0 = x - k;
                if (x < n && y0 >= 0 && y0 < m) x += static_cast<Index>(common_prefix(s.a, a + static_cast<std::size_t>(x), ae, s.b, b + static_cast<std::size_t>(y0), be));
                if (!spend(x - x0)) return std::nullopt;
                forward[slot(k)] = x;
                if (odd && std::abs(k - delta) <= d - 1 && x + backward[slot(delta - k)] >= n) return split(x0, y0);
            }
            for (Index k = d; k >= -d; k -= 2) {
                const auto x0 = k == -d || (k != d && backward[slot(k - 1)] < backward[slot(k + 1)]) ? backward[slot(k + 1)] : backward[slot(k - 1)] + 1;
                auto x = x0, y = x - k;
                if (x < n && y >= 0 && y < m) {
                    const auto advance = static_cast<Index>(common_suffix(s.a, a, a + static_cast<std::size_t>(n - x), s.b, b, b + static_cast<std::size_t>(m - y)));
                    x += advance; y += advance;
                }
                if (!spend(x - x0)) return std::nullopt;
                backward[slot(k)] = x;
                if (!odd && std::abs(k - delta) <= d && x + forward[slot(delta - k)] >= n) return split(n - x, m - y);
            }
        }
        return std::nullopt;
    }

    // Myers' linear-space shortest edit script: its work grows with the differences rather than the size.
    void edits(const Script& s, std::size_t a, std::size_t ae, std::size_t b, std::size_t be)
    {
        detail::task_checkpoint(control);
        const auto prefix = common_prefix(s.a, a, ae, s.b, b, be);
        if (prefix) s.hunks.push_back({Kind::Equal, a, b, prefix});
        a += prefix; b += prefix;
        const auto suffix = common_suffix(s.a, a, ae, s.b, b, be);
        ae -= suffix; be -= suffix;
        while (a < ae && b < be && front_anchor(s, a, ae, b, be)) {}
        if (a == ae || b == be) {
            if (a < ae) s.hunks.push_back({Kind::Delete, a, b, ae - a});
            if (b < be) s.hunks.push_back({Kind::Insert, a, b, be - b});
        } else if (!small_side(s, a, ae, b, be)) {
            const auto snake = middle_snake(s, a, ae, b, be);
            if (snake && (snake->first != a || snake->second != b) && (snake->first != ae || snake->second != be)) {
                edits(s, a, snake->first, b, snake->second);
                edits(s, snake->first, ae, snake->second, be);
            } else {
                limited = true;
                s.hunks.push_back({Kind::Delete, a, b, ae - a});
                s.hunks.push_back({Kind::Insert, a, b, be - b});
            }
        }
        if (suffix) s.hunks.push_back({Kind::Equal, ae, be, suffix});
    }

    // Stretches with nothing in common skip Myers, whose work would be the worst it can be.
    void stretch(const Script& s, std::size_t a, std::size_t ae, std::size_t b, std::size_t be)
    {
        const auto n = ae - a, m = be - b;
        if (n >= 512 && m >= 512 && n * m >= 128 * 1024 && s.a[a] != s.b[b] && s.a[ae - 1] != s.b[be - 1]) {
            std::unordered_set<std::uint64_t> seen(s.a.begin() + static_cast<std::ptrdiff_t>(a), s.a.begin() + static_cast<std::ptrdiff_t>(ae));
            if (std::none_of(s.b.begin() + static_cast<std::ptrdiff_t>(b), s.b.begin() + static_cast<std::ptrdiff_t>(be), [&](std::uint64_t op) { return seen.contains(op); })) {
                s.hunks.push_back({Kind::Delete, a, b, n});
                s.hunks.push_back({Kind::Insert, a, b, m});
                return;
            }
        }
        edits(s, a, ae, b, be);
    }

    static std::vector<std::size_t> unique_positions(Opcodes opcodes)
    {
        std::unordered_map<std::uint64_t, std::size_t> counts;
        for (const auto opcode : opcodes) ++counts[opcode];
        std::vector<std::size_t> positions;
        for (std::size_t i = 0; i < opcodes.size(); ++i) if (counts[opcodes[i]] == 1) positions.push_back(i);
        return positions;
    }

    void swap_with_next(std::vector<Hunk>& hunks, std::size_t at)
    {
        const auto a = hunks[at].a, b = hunks[at].b, a_end = hunks[at + 1].a_end(), b_end = hunks[at + 1].b_end();
        std::swap(hunks[at], hunks[at + 1]);
        if (hunks[at].kind == Kind::Insert) hunks[at].a = a; else hunks[at].b = b;
        if (hunks[at + 1].kind == Kind::Insert) hunks[at + 1].a = a_end; else hunks[at + 1].b = b_end;
    }

    std::size_t shift_up(std::vector<Hunk>& hunks, Opcodes x, Opcodes y, std::size_t at)
    {
        const auto erase = [&](std::size_t n) { hunks.erase(hunks.begin() + static_cast<std::ptrdiff_t>(n)); };
        while (at > 0) {
            const auto self = hunks[at], previous = hunks[at - 1];
            if (previous.kind != Kind::Equal) {
                if (previous.kind != self.kind) { swap_with_next(hunks, at - 1); --at; }
                else { hunks[at - 1].length += self.length; erase(at); --at; }
                continue;
            }
            // A deletion only moves to meet another; an insertion moves as far as it can.
            if (self.kind == Kind::Delete && (at < 2 || hunks[at - 2].kind != Kind::Delete)) break;
            const auto length = self.kind == Kind::Insert
                ? common_suffix(x, previous.a, previous.a_end(), y, self.b, self.b_end())
                : common_suffix(x, self.a, self.a_end(), y, previous.b, previous.b_end());
            if (!length && previous.length) break;
            if (length) {
                const auto a_end = self.kind == Kind::Insert ? previous.a_end() : self.a_end();
                const auto b_end = self.kind == Kind::Insert ? self.b_end() : previous.b_end();
                if (at + 1 < hunks.size() && hunks[at + 1].kind == Kind::Equal) {
                    hunks[at + 1].a -= length; hunks[at + 1].b -= length; hunks[at + 1].length += length;
                } else hunks.insert(hunks.begin() + static_cast<std::ptrdiff_t>(at + 1), Hunk{Kind::Equal, a_end - length, b_end - length, length});
                hunks[at].a -= length; hunks[at].b -= length;
                hunks[at - 1].length -= length;
            }
            if (!hunks[at - 1].length) { erase(at - 1); --at; }
        }
        return at;
    }

    std::size_t shift_down(std::vector<Hunk>& hunks, Opcodes x, Opcodes y, std::size_t at)
    {
        const auto erase = [&](std::size_t n) { hunks.erase(hunks.begin() + static_cast<std::ptrdiff_t>(n)); };
        while (at + 1 < hunks.size()) {
            const auto self = hunks[at], next = hunks[at + 1];
            if (next.kind != Kind::Equal) {
                if (next.kind != self.kind) { swap_with_next(hunks, at); ++at; }
                else { hunks[at].length += next.length; erase(at + 1); }
                continue;
            }
            if (self.kind == Kind::Delete && (at + 2 >= hunks.size() || hunks[at + 2].kind != Kind::Delete)) break;
            const auto length = self.kind == Kind::Insert
                ? common_prefix(x, next.a, next.a_end(), y, self.b, self.b_end())
                : common_prefix(x, self.a, self.a_end(), y, next.b, next.b_end());
            if (!length && next.length) break;
            if (length) {
                if (at > 0 && hunks[at - 1].kind == Kind::Equal) hunks[at - 1].length += length;
                else {
                    hunks.insert(hunks.begin() + static_cast<std::ptrdiff_t>(at), Hunk{Kind::Equal, self.kind == Kind::Insert ? next.a : self.a, self.b, length});
                    ++at;
                }
                hunks[at].a += length; hunks[at].b += length;
                hunks[at + 1].a += length; hunks[at + 1].b += length; hunks[at + 1].length -= length;
            }
            if (!hunks[at + 1].length) erase(at + 1);
        }
        return at;
    }

    void run()
    {
        std::vector<std::uint64_t> x, y;
        x.reserve(target.size()); y.reserve(base.size());
        for (const auto& instruction : target) x.push_back(instruction.opcode);
        for (const auto& instruction : base) y.push_back(instruction.opcode);
        std::vector<Hunk> hunks;
        const Script script{x, y, hunks};
        // Anchors: the longest common run of opcodes that occur once on each side.
        const auto xs = unique_positions(x), ys = unique_positions(y);
        std::vector<std::uint64_t> x_unique, y_unique;
        for (const auto at : xs) x_unique.push_back(x[at]);
        for (const auto at : ys) y_unique.push_back(y[at]);
        std::vector<Hunk> anchors;
        stretch({x_unique, y_unique, anchors}, 0, x_unique.size(), 0, y_unique.size());
        std::size_t a = 0, b = 0;
        for (const auto& hunk : anchors) if (hunk.kind == Kind::Equal) for (std::size_t n = 0; n < hunk.length; ++n) {
            const auto ae = xs[hunk.a + n], be = ys[hunk.b + n];
            const auto prefix = common_prefix(x, a, ae, y, b, be);
            if (prefix) hunks.push_back({Kind::Equal, a, b, prefix});
            stretch(script, a + prefix, ae, b + prefix, be);
            a = ae; b = be;
        }
        stretch(script, a, x.size(), b, y.size());
        // Hunks slide along equal rows to meet their neighbours, so a replacement reads as one.
        for (const auto kind : {Kind::Delete, Kind::Insert}) for (std::size_t at = 0; at < hunks.size(); ++at) if (hunks[at].kind == kind) {
            detail::task_checkpoint(control);
            at = shift_up(hunks, x, y, at);
            at = shift_down(hunks, x, y, at);
        }
        for (const auto& hunk : hunks) for (std::size_t n = 0; n < hunk.length; ++n) {
            if (hunk.kind == Kind::Equal) pairs.emplace_back(hunk.a + n, hunk.b + n);
            else if (hunk.kind == Kind::Delete) pairs.emplace_back(hunk.a + n, std::nullopt);
            else pairs.emplace_back(std::nullopt, hunk.b + n);
        }
        prefer_identical_rows();
    }

private:
    bool identical(const Pair& pair) const
    {
        if (!pair.first || !pair.second) return false;
        const auto& l = target[*pair.first]; const auto& r = base[*pair.second];
        return l.opcode == r.opcode && l.line.length == r.line.length
            && std::ranges::equal(l.line.tokens, r.line.tokens, [](const Token& a, const Token& b) { return a.kind == b.kind && a.text == b.text; });
    }
    // What these rows would cost in the score, closely enough to compare two ways of pairing them.
    // A removed row beside an added one becomes one replaced row, which is why moving them apart can lose.
    std::uint64_t estimated_penalty(std::span<const Pair> window) const
    {
        const auto row = [&](std::size_t a, std::size_t b) -> std::uint64_t {
            const auto& l = target[a]; const auto& r = base[b];
            if (l.opcode != r.opcode || l.arguments.size() != r.arguments.size()) return 60;
            std::uint64_t cost = 0;
            for (std::size_t n = 0; n < l.arguments.size(); ++n) {
                const auto& x = l.arguments[n]; const auto& y = r.arguments[n];
                if (!std::equal(l.line.tokens.begin() + static_cast<std::ptrdiff_t>(x.token_begin), l.line.tokens.begin() + static_cast<std::ptrdiff_t>(x.token_end),
                                r.line.tokens.begin() + static_cast<std::ptrdiff_t>(y.token_begin), r.line.tokens.begin() + static_cast<std::ptrdiff_t>(y.token_end),
                                [](const Token& p, const Token& q) { return p.kind == q.kind && p.text == q.text; }))
                    cost += x.integer ? 1 : 5;
            }
            return cost;
        };
        std::uint64_t total = 0;
        for (std::size_t at = 0; at < window.size();) {
            if (window[at].first && window[at].second) { total += row(*window[at].first, *window[at].second); ++at; continue; }
            std::vector<std::size_t> a, b;
            for (; at < window.size() && !(window[at].first && window[at].second); ++at) {
                if (window[at].first) a.push_back(*window[at].first);
                if (window[at].second) b.push_back(*window[at].second);
            }
            for (std::size_t n = 0; n < std::min(a.size(), b.size()); ++n) total += row(a[n], b[n]);
            total += (std::max(a.size(), b.size()) - std::min(a.size(), b.size())) * 100;
        }
        return total;
    }
    // Every row with the same opcode costs the same to pair, so a row added or removed in a run of them
    // can sit anywhere. Where it sits decides whether the rows after it line up with their twins or one
    // off, so among the alignments that pair as many rows, this takes the one with the most identical rows.
    void prefer_identical_rows()
    {
        std::vector<Pair> settled;
        settled.reserve(pairs.size());
        std::size_t budget = cells;
        const auto solid = [&](std::size_t at) {
            return identical(pairs[at]) && ((at > 0 && identical(pairs[at - 1])) || (at + 1 < pairs.size() && identical(pairs[at + 1])));
        };
        for (std::size_t at = 0; at < pairs.size();) {
            if (solid(at)) { settled.push_back(pairs[at++]); continue; }
            auto end = at + 1;
            while (end < pairs.size() && !solid(end)) ++end;
            realign(std::span(pairs).subspan(at, end - at), settled, budget);
            at = end;
        }
        pairs = std::move(settled);
    }
    void realign(std::span<const Pair> window, std::vector<Pair>& out, std::size_t& budget)
    {
        const auto keep = [&] { out.insert(out.end(), window.begin(), window.end()); };
        std::vector<std::size_t> a, b;
        std::size_t paired = 0, same = 0;
        for (const auto& pair : window) {
            if (pair.first) a.push_back(*pair.first);
            if (pair.second) b.push_back(*pair.second);
            if (pair.first && pair.second) { ++paired; if (identical(pair)) ++same; }
        }
        // Nothing can move without a row on one side only, and data keeps its position.
        const auto data = [&](std::size_t at, const std::vector<Instruction>& side) { return (side[at].opcode >> 63) != 0; };
        if (paired == window.size() || a.empty() || b.empty() || same == paired
            || std::ranges::any_of(a, [&](auto at) { return data(at, target); }) || std::ranges::any_of(b, [&](auto at) { return data(at, base); })
            || a.size() > budget / b.size()) return keep();
        budget -= a.size() * b.size();
        // Pairing a row outranks everything, then an identical row breaks the tie.
        const std::uint64_t pair_value = std::min(a.size(), b.size()) + 1;
        enum : std::uint8_t { Both, Left, Right };
        std::vector<std::uint8_t> step(a.size() * b.size());
        std::vector<std::uint64_t> previous(b.size() + 1), current(b.size() + 1);
        for (std::size_t i = 0; i < a.size(); ++i) {
            detail::task_checkpoint(control);
            current[0] = 0;
            for (std::size_t j = 0; j < b.size(); ++j) {
                auto best = previous[j + 1]; auto chosen = Left;
                if (current[j] > best) { best = current[j]; chosen = Right; }
                if (target[a[i]].opcode == base[b[j]].opcode) {
                    const auto value = previous[j] + pair_value + (identical(Pair{a[i], b[j]}) ? 1 : 0);
                    if (value >= best) { best = value; chosen = Both; }
                }
                current[j + 1] = best;
                step[i * b.size() + j] = chosen;
            }
            std::swap(previous, current);
        }
        std::vector<Pair> found;
        std::size_t paired_now = 0, same_now = 0;
        for (auto i = a.size(), j = b.size(); i || j;) {
            const auto chosen = !i ? Right : !j ? Left : step[(i - 1) * b.size() + j - 1];
            if (chosen == Both) {
                found.emplace_back(a[--i], b[--j]);
                ++paired_now; if (identical(found.back())) ++same_now;
            } else if (chosen == Left) found.emplace_back(a[--i], std::nullopt);
            else found.emplace_back(std::nullopt, b[--j]);
        }
        std::ranges::reverse(found);
        // A pairing that keeps more rows is a different alignment, not a tie, and one that scores worse isn't wanted.
        if (paired_now != paired || same_now <= same || estimated_penalty(found) >= estimated_penalty(window)) return keep();
        out.insert(out.end(), found.begin(), found.end());
    }
};

// Each build renumbers a compiler's numbered names, so what they hold decides whether they are the same.
// An instruction reads as much as its operand says; an address only has the bytes both sides could read.
// Every static guard starts as zero, so only references decide which guard is which.
bool same_numbered_data(const Argument& l, const Argument& r, const Criteria& criteria)
{
    const auto& a = *l.reference; const auto& b = *r.reference;
    if (!criteria.name || static_scope_conflicts(a, b, criteria) || !generated_data_name(a.target_name) || !generated_data_name(b.target_name)
        || static_guard_scope(a.target_name) || static_guard_scope(b.target_name)
        || (!numbered_compiler_name(a.target_name) && !numbered_compiler_name(b.target_name))
        || !a.target_data || !b.target_data || a.target_data->empty() || b.target_data->empty()
        || a.state != ReferenceState::Accepted || b.state != ReferenceState::Accepted
        || (criteria.type && a.type != b.type) || (criteria.addend && a.addend != b.addend) || !storage_equal(a, b, criteria))
        return false;
    const std::size_t width = l.memory_bytes && l.memory_bytes == r.memory_bytes ? l.memory_bytes
        : std::min(a.target_data->size(), b.target_data->size());
    if (width > a.target_data->size() || width > b.target_data->size()) return false;
    std::array<bool, 16> open{};
    std::fill_n(open.begin(), std::min(width, open.size()), true);
    for (const auto* reference : {&a, &b}) for (const auto& [at, length] : reference->target_data_relocated)
        for (unsigned n = at; n < unsigned{at} + length && n < open.size(); ++n) open[n] = false;
    std::size_t compared = 0;
    for (std::size_t n = 0; n < std::min(width, open.size()); ++n) if (open[n]) {
        if ((*a.target_data)[n] != (*b.target_data)[n]) return false;
        ++compared;
    }
    return compared != 0;
}
// The constant with no name that your field leads to, when the original has the same contents at the address it uses, or at
// least the same text.
const UnnamedMatch* equal_contents(const Reference* l, const Reference* r, unsigned operand_bytes, const SymbolInput& target)
{
    if (target.unnamed_matches.empty() || !l || !r || !r->coff_section_target || l->type != 6 || r->type != 6
        || l->state != ReferenceState::Accepted || r->state != ReferenceState::Accepted || l->offset + 4ull > target.bytes.size()) return nullptr;
    std::uint32_t address = 0;
    for (unsigned n = 0; n < 4; ++n) address |= std::to_integer<std::uint32_t>(target.bytes[l->offset + n]) << (8 * n);
    for (auto at = std::ranges::lower_bound(target.unnamed_matches, r->offset, {}, &UnnamedMatch::base_field);
         at != target.unnamed_matches.end() && at->base_field == r->offset; ++at)
        if (at->address == address && (at->text_only || at->size >= operand_bytes)) return &*at;
    return nullptr;
}
// The original's field leads to the start of something that the mapping names, such as a global. Your object would refer to
// that by name, so equal contents don't make a constant of its own the same.
std::string_view name_at(const Reference& original)
{
    // The start of an allocation is no name.
    if (!original.named_start.empty() || original.no_name || original.addend || original.target_name.starts_with(stored_format::anchor_prefix))
        return original.named_start;
    return original.target_name;
}
const UnnamedMatch* same_unnamed_data(const Reference* l, const Reference* r, unsigned operand_bytes, const SymbolInput& target)
{
    const auto* match = equal_contents(l, r, operand_bytes, target);
    return match && !match->text_only && name_at(*l).empty() ? match : nullptr;
}
// Why equal contents are no match.
std::string contents_cause(const Reference& original, const UnnamedMatch& match)
{
    if (match.text_only) return "The text is the same, but the bytes after it differ";
    return "The original has " + std::string(name_at(original).substr(0, 256)) + " here. Your object has a constant without a name, with the same contents";
}
constexpr char disordered_cause[] = "The contents are the same, but the constants are in another order than in your object";
// A build can reuse a number for something else, so the same spelling doesn't make two numbered symbols the same.
bool numbered_contents_differ(const Reference& a, const Reference& b, std::size_t operand_bytes)
{
    // A code label's first bytes run on into whatever follows it, which says nothing about the label.
    if (a.target_name != b.target_name || !numbered_compiler_name(a.target_name) || !a.target_data || !b.target_data
        || a.addend != b.addend || a.target_storage == Storage::Code || b.target_storage == Storage::Code) return false;
    const std::size_t width = operand_bytes ? operand_bytes : std::min(a.target_data->size(), b.target_data->size());
    if (width > a.target_data->size() || width > b.target_data->size()) return false;
    std::array<bool, 16> open{};
    std::fill_n(open.begin(), std::min(width, open.size()), true);
    for (const auto* reference : {&a, &b}) for (const auto& [at, length] : reference->target_data_relocated)
        for (unsigned n = at; n < unsigned{at} + length && n < open.size(); ++n) open[n] = false;
    for (std::size_t n = 0; n < std::min(width, open.size()); ++n)
        if (open[n] && (*a.target_data)[n] != (*b.target_data)[n]) return true;
    return false;
}
void mark_difference(Line& left, const Argument& a, Line& right, const Argument& b)
{
    bool marked = false;
    const auto n = std::max(a.token_end - a.token_begin, b.token_end - b.token_begin);
    for (std::size_t i = 0; i < n; ++i) {
        auto* x = a.token_begin + i < a.token_end ? &left.tokens[a.token_begin + i] : nullptr;
        auto* y = b.token_begin + i < b.token_end ? &right.tokens[b.token_begin + i] : nullptr;
        if (x && y && x->kind == y->kind && x->text == y->text) continue;
        if (x) x->differs = true;
        if (y) y->differs = true;
        marked = true;
    }
    if (!marked) { // Same spelling, different relocation metadata.
        for (auto i = a.token_begin; i < a.token_end; ++i) if (left.tokens[i].kind == TokenKind::Symbol) left.tokens[i].differs = true;
        for (auto i = b.token_begin; i < b.token_end; ++i) if (right.tokens[i].kind == TokenKind::Symbol) right.tokens[i].differs = true;
    }
}
// Two numbers that are the same place read as its name, since they never look the same.
void show_branch_place(Line& left, const Argument& a, Line& right, const Argument& b)
{
    if (a.reference || b.reference) {
        const auto& reference = a.reference ? *a.reference : *b.reference;
        auto& line = a.reference ? right : left;
        const auto& argument = a.reference ? b : a;
        line.tokens[argument.token_begin].text = place_text(reference.target_name, reference.addend);
        line.tokens[argument.token_begin].kind = TokenKind::Symbol;
        return;
    }
    const auto name = std::ranges::find_if(a.place->names, [&](const auto& n) { return std::ranges::find(b.place->names, n) != b.place->names.end(); });
    if (name->empty()) return; // Past the end of the function itself.
    for (auto* token : {&left.tokens[a.token_begin], &right.tokens[b.token_begin]}) {
        token->text = place_text(*name, a.place->addend);
        token->kind = TokenKind::Symbol;
    }
}
std::optional<std::uint64_t> destination(const Reference& reference)
{
    if (!reference.target_address && !reference.target_absolute_value) return {};
    const auto address = reference.target_absolute_value ? std::uint64_t(*reference.target_absolute_value) : *reference.target_address;
    if (reference.addend < 0) {
        const auto delta = std::uint64_t{0} - static_cast<std::uint64_t>(reference.addend);
        if (delta > address) return {};
        return address - delta;
    }
    if (static_cast<std::uint64_t>(reference.addend) > UINT64_MAX - address) return {};
    return address + reference.addend;
}
bool seh_mapping_cause(const Argument& a, const Argument& b, std::string_view toolchain)
{
    if (!a.seh_slot || !b.seh_slot || a.numeric_decision || b.numeric_decision || !a.integer || *a.integer != 0
        || !b.reference) return false;
    const auto& field = *b.reference;
    if (field.target_name != "__except_list" || field.type != 6 || field.width != 4 || field.addend != 0
        || field.target_address || field.target_storage || field.local_target_offset || !field.native_target.empty()
        || field.state != ReferenceState::Accepted) return false;
    if (field.target_absolute_value) return *field.target_absolute_value == 0;
    return field.coff_undefined_external && field.coff_target_location == Location::Undefined
        && toolchain_profile(toolchain).except_list;
}
// Watcom also reads a variable from an address in front of it, such as `mov eax, [value-3]` and a shift for one byte, and
// starts an array at another index. The original has only the address, so the mapping reads it from the symbol before.
enum class MappedPlace { None, Same, Named };
// Whether your symbol, at its place in the mapping, and its distance give the address in the original. Named: they do, but
// another symbol starts there or in between, so the original may mean that one.
// `operand_bytes` is what the operand reads at the address, and `indexed_bytes` what it reads at the address plus a register.
MappedPlace mapped_place(const Reference* l, const Reference* r, unsigned operand_bytes, unsigned indexed_bytes, const SymbolInput& target, const CompareOptions& options)
{
    if (!l || !r || !options.criteria.name || l->state != ReferenceState::Accepted || r->state != ReferenceState::Accepted
        || l->type != r->type || (l->type != 6 && l->type != 20)
        || (l->native_id.empty() && !l->address_in_image) || !r->mapped_address || l->weak_target || r->weak_target
        || l->target_absolute_value || r->target_absolute_value || r->coff_section_target || l->local_target_offset || r->local_target_offset
        || numbered_compiler_name(r->target_name)) return MappedPlace::None;
    auto address = l->no_name ? l->observed_address : destination(*l);
    if (l->type == 6) {
        if (l->offset + 4ull > target.bytes.size()) return MappedPlace::None;
        std::uint32_t value = 0;
        for (unsigned n = 0; n < 4; ++n) value |= std::to_integer<std::uint32_t>(target.bytes[l->offset + n]) << (8 * n);
        if (address && *address != value) return MappedPlace::None;
        address = value;
    }
    if (!address || *r->mapped_address + static_cast<std::uint64_t>(r->addend) != *address) return MappedPlace::None;
    if (!r->addend) return MappedPlace::Same; // Your symbol starts there too, so the mapping has two names for one place.
    if (name_at(*l).empty()) {
        if (r->addend < 0) return MappedPlace::Same;
        // A distance past the start of another symbol is in that symbol, whatever the stored target is.
        if (l->no_name || !l->nearest_start) return MappedPlace::None;
        return *l->nearest_start > *r->mapped_address ? MappedPlace::Named : MappedPlace::Same;
    }
    // The operand reaches your symbol, so it reads that and not only what is in front of it.
    if (r->addend < 0 && -r->addend < std::int64_t{operand_bytes}) return MappedPlace::Same;
    // A register can't select a part of a symbol that the operand reads whole. So this is an array that starts at another index.
    if (r->addend < 0 && indexed_bytes && (l->nearest_start ? l->nearest_start == address : !l->addend && l->target_address == address) && l->nearest_size && *l->nearest_size && *l->nearest_size <= indexed_bytes)
        return MappedPlace::Same;
    return MappedPlace::Named;
}
MappedPlace operand_place(const Argument& l, const Argument& r, const SymbolInput& target, const CompareOptions& options)
{
    const unsigned bytes = l.read_bytes == r.read_bytes && l.place_bytes == r.place_bytes ? l.read_bytes : 0;
    return mapped_place(l.reference, r.reference, l.place_bytes ? bytes : 0, l.place_bytes ? 0 : bytes, target, options);
}
// The rows show both readings.
void note_mapped_places(Result& result, std::size_t count)
{
    if (count && result.annotations.size() < 256)
        result.annotations.push_back({std::to_string(count) + (count == 1
            ? " operand matches by its address: your symbol and distance lead to the place that the original has under another name"
            : " operands match by their address: your symbols and distances lead to the places that the original has under other names")});
}
std::string mapped_place_cause(const Reference& original, const Reference& yours)
{
    const auto name = name_at(original);
    const auto address = *yours.mapped_address + static_cast<std::uint64_t>(yours.addend);
    return "Your " + place_text(yours.target_name.substr(0, 256), yours.addend) + " leads to the same address, but the original has "
        + (name.empty() ? place_text(original.nearest_name.substr(0, 256), static_cast<std::int64_t>(address - *original.nearest_start))
                        : std::string(name.substr(0, 256))) + " there";
}
// The same place for a call or jump that lands outside the function, when at least one side has no reference there. The
// sides must share a name at the same distance; the numbers themselves say nothing, since each side counts from its own start.
bool other_symbol(const Argument& original, const Argument& yours, const Criteria& criteria)
{
    if (!yours.reference) return false;
    if (original.reference) return other_symbol(*original.reference, *yours.reference, criteria);
    return original.place && (criteria.name || criteria.mapped_address) && std::ranges::any_of(original.place->owned, [&](const auto& id) {
        return yours.reference->other_static(id);
    });
}
bool same_branch_place(const Argument& a, const Argument& b, const Criteria& criteria)
{
    if (!a.place && !b.place) return false;
    const auto named = [](const Argument& x) {
        return x.place || (x.reference && x.reference->type == 20 && x.reference->state == ReferenceState::Accepted
                           && !x.reference->no_name && !x.reference->target_name.empty() && !x.reference->weak_target);
    };
    if (!named(a) || !named(b)) return false;
    // Two modules can each have a static of the same name. Without a relocation, your side is always its own object's.
    const auto own = [](const Argument& x) { return x.place || x.reference->coff_target_own_static; };
    const auto elsewhere = [](const Argument& x) { return x.place ? x.place->other_module : x.reference->mapped_in_another_module; };
    if ((elsewhere(a) && own(b)) || (elsewhere(b) && own(a))) return false;
    const auto addend = [](const Argument& x) { return x.place ? x.place->addend : x.reference->addend; };
    const auto names = [](const Argument& x) {
        return x.place ? std::span<const std::string>(x.place->names) : std::span<const std::string>(&x.reference->target_name, 1);
    };
    // An external that your object doesn't define is not a static of the original's module.
    const auto hidden = [](const Argument& x, const Argument& y, const std::string& name) {
        return x.place && y.reference && y.reference->coff_undefined_external && std::ranges::find(x.place->static_names, name) != x.place->static_names.end();
    };
    if (other_symbol(a, b, criteria) || other_symbol(b, a, criteria)) return false;
    return addend(a) == addend(b) && std::ranges::any_of(names(a), [&](const auto& name) {
        return std::ranges::find(names(b), name) != names(b).end() && !hidden(a, b, name) && !hidden(b, a, name);
    });
}
bool mapping_cause(const Argument& a, const Argument& b, const Criteria& criteria, std::string_view toolchain,
                   bool equivalent_shape = false)
{
    if ((a.shape != b.shape && !equivalent_shape) || a.numeric_decision || b.numeric_decision) return false;
    if (!weak_contract_equal(a.reference, b.reference, criteria)) return false;
    if (a.reference && b.reference) {
        if (conflicting_absolute(*a.reference, *b.reference)) return false;
        // A static of your object is not the mapping's symbol of that name in another module, so the name is no cause.
        if ((a.reference->mapped_in_another_module && b.reference->coff_target_own_static)
            || (b.reference->mapped_in_another_module && a.reference->coff_target_own_static)
            || (b.reference->coff_target_own_static && other_symbol(*a.reference, *b.reference, criteria))) return false;
        if (criteria.type && a.reference->type != b.reference->type) return false;
        const bool same_identity = (!a.reference->target_name.empty() && a.reference->target_name == b.reference->target_name)
            || (!a.reference->native_target.empty() && a.reference->native_target == b.reference->native_target);
        if (!storage_equal(*a.reference, *b.reference, criteria)) return false;
        if (reference_equal(*a.reference, *b.reference, criteria, false)) return true; // Decision only.
        if (!criteria.name && !criteria.mapped_address) return false; // Missing value evidence is not a mapping cause.
        if (criteria.name && same_identity && (!criteria.addend || a.reference->addend == b.reference->addend)) return true;
        const auto x = destination(*a.reference), y = destination(*b.reference);
        return x && y && x == y;
    }
    if (!criteria.name && !criteria.mapped_address && criteria.data_value) return false;
    if (a.integer && b.reference && (b.reference->type == 6 || (b.reference->type == 20 && a.observed_destination))) {
        if (a.thread_relative || b.thread_relative || b.reference->target_absolute_value)
            return seh_mapping_cause(a, b, toolchain);
        const auto d = destination(*b.reference);
        return d && *d == static_cast<std::uint32_t>(*a.integer);
    }
    return false;
}
void finish_data_statistics(Result& result, const SymbolInput& target, const SymbolInput& base)
{
    auto& data = *result.data_statistics;
    if (!result.complete) data.state = DataState::Incomplete;
    else if (!result.extent_confirmed) data.state = DataState::ExtentUnconfirmed;
    else if (target.size != base.size) data.state = DataState::SizeDiff;
    else if (data.fields != data.equal_fields) data.state = DataState::RelocationDiff;
    else if (data.equal_value_bytes != data.value_bytes || data.equal_reserved_bytes != data.reserved_bytes)
        data.state = DataState::ValueDiff;
    else if (!result.placement_matches) data.state = DataState::PlacementOnly;
    else data.state = DataState::Exact;
}
} // namespace

std::string_view data_state_name(DataState state)
{
    switch (state) {
    case DataState::Exact: return "exact";
    case DataState::BytesMatch: return "bytes-match";
    case DataState::ValueDiff: return "value-diff";
    case DataState::RelocationDiff: return "reloc-diff";
    case DataState::SizeDiff: return "size-diff";
    case DataState::ExtentUnconfirmed: return "extent-unconfirmed";
    case DataState::PlacementOnly: return "placement-only";
    case DataState::Incomplete: return "incomplete";
    }
    throw ValidationError("Invalid data comparison state");
}
std::string format_data_statistics(const DataStatistics& data)
{
    const auto ratio = [](std::uint64_t equal, std::uint64_t total) { return std::to_string(equal) + "/" + std::to_string(total); };
    std::string text = "Data: " + std::string(data.state == DataState::BytesMatch ? "bytes match (size unknown)" : data_state_name(data.state)) + " · Original " + std::to_string(data.target_bytes)
        + " bytes, your object " + std::to_string(data.base_bytes) + " bytes · ";
    if (data.bss_geometry) text += "BSS geometry " + ratio(data.equal_reserved_bytes, data.reserved_bytes) + " bytes";
    else text += "values " + ratio(data.equal_value_bytes, data.value_bytes) + " bytes · relocation fields "
        + ratio(data.equal_fields, data.fields) + " (mapping causes " + std::to_string(data.mapping_only_fields)
        + ", only in your object " + std::to_string(data.missing_target_fields) + ", only in the original " + std::to_string(data.missing_base_fields)
        + ", different " + std::to_string(data.different_fields) + ")";
    if (data.target_only_bytes) text += " · only in the original: " + std::to_string(data.target_only_bytes) + " bytes";
    if (data.base_only_bytes) text += " · only in your object: " + std::to_string(data.base_only_bytes) + " bytes";
    return text;
}

bool numbered_compiler_name(std::string_view name) noexcept
{
    if (name.starts_with('$') || name.starts_with("_$") || static_guard_scope(name)) return true;
    const auto split = name.rfind("$S");
    return split != name.npos && split + 2 < name.size() &&
           std::ranges::all_of(name.substr(split + 2), [](char c) { return c >= '0' && c <= '9'; });
}
namespace {
using detail::fill_byte;
// An end nothing records: read to the next name or symbol, taken from your object, or found by control flow.
bool guessed_extent(const SymbolInput& input)
{
    const auto kind = extent_class(input.extent_source, ExtentSide::Original);
    return kind == ExtentClass::Derived || kind == ExtentClass::Borrowed || input.extent_source == ExtentSource::CoffControlFlow;
}
// Where a function stops being code. Fill is only the bytes after the last instruction, and `ret 0x10`
// ends in a byte that looks like fill, so the walk starts at the top. A guessed end may hold any padding
// byte; within a stated end only int3 counts as fill, so nop or zero bytes a size claims still score.
std::uint64_t code_end(const SymbolInput& input, const NativeTaskControl* control)
{
    if (input.storage != Storage::Code || input.bytes.size() != input.size) return input.size;
    const bool guessed = guessed_extent(input);
    auto end = input.size;
    while (end && (guessed ? fill_byte(input.bytes[static_cast<std::size_t>(end - 1)])
                           : input.bytes[static_cast<std::size_t>(end - 1)] == std::byte{0xcc})) --end;
    if (end == input.size) return end;
    // A stated function that is nothing but int3 is that code, not fill after it.
    if (!end && !guessed) return input.size;
    // What a reference touches or points into is never fill.
    for (const auto& reference : input.references) {
        end = std::max<std::uint64_t>(end, std::uint64_t(reference.offset) + std::max<unsigned>(reference.width, 1));
        if (reference.local_target_offset) end = std::max<std::uint64_t>(end, std::uint64_t(*reference.local_target_offset) + 1);
        if (reference.target_address && *reference.target_address >= input.address && *reference.target_address - input.address < input.size)
            end = std::max<std::uint64_t>(end, *reference.target_address - input.address + 1);
    }
    end = std::min(end, input.size);
    auto decoder = detail::code_decoder();
    std::unordered_map<std::uint64_t, std::uint64_t> skips;
    for (const auto& range : input.storage_ranges) skips.emplace(range.offset, range.size);
    for (const auto& reference : input.references) skips.emplace(reference.offset, std::max<unsigned>(reference.width, 1));
    std::unordered_set<std::uint64_t> relocated;
    for (const auto& reference : input.references) relocated.insert(reference.offset);
    // A byte a branch in the function lands on is reached, so it is code however it reads.
    std::uint64_t at = 0;
    bool falls_through = true;
    while (at < end) {
        if ((at & 1023) == 0) detail::task_checkpoint(control);
        if (const auto skip = skips.find(at); skip != skips.end() && skip->second) { at += skip->second; falls_through = true; continue; }
        ZydisDecodedInstruction instruction;
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&decoder, nullptr, input.bytes.data() + at,
                static_cast<ZyanUSize>(input.size - at), &instruction))) { ++at; falls_through = true; continue; }
        const auto next = at + instruction.length;
        for (const auto& imm : instruction.raw.imm)
            // A relocated displacement holds no destination until link (`E9 00 00 00 00` to another function).
            if (imm.is_relative && imm.size && !relocated.contains(at + imm.offset)) {
                const auto target = std::int64_t(next) + imm.value.s;
                if (target >= 0 && std::uint64_t(target) < input.size) end = std::max(end, std::uint64_t(target) + 1);
            }
        falls_through = instruction.meta.category != ZYDIS_CATEGORY_RET && instruction.meta.category != ZYDIS_CATEGORY_UNCOND_BR
            && instruction.mnemonic != ZYDIS_MNEMONIC_HLT && instruction.mnemonic != ZYDIS_MNEMONIC_UD2;
        at = next;
    }
    // Within a stated end, int3 that the last instruction runs into is executed, not fill.
    if (!guessed && falls_through) return input.size;
    return std::min(at, input.size);
}
// The same for a compiler whose profile gives its fill: whole instructions of known forms, up to an alignment. A size that
// a mapping or an object states usually counts them, so where the end comes from makes no difference.
std::uint64_t profile_code_end(const SymbolInput& input, const ToolchainProfile& profile, bool image, const NativeTaskControl* control)
{
    if (input.storage != Storage::Code || input.bytes.size() != input.size) return input.size;
    // Up to here something refers to the bytes or jumps to them.
    std::uint64_t used = 0;
    std::unordered_map<std::uint64_t, std::uint64_t> data;
    for (const auto& range : input.storage_ranges) data.emplace(range.offset, range.size);
    std::unordered_set<std::uint64_t> relocated;
    for (const auto& reference : input.references) {
        const auto width = std::max<unsigned>(reference.width, 1);
        used = std::max<std::uint64_t>(used, std::uint64_t(reference.offset) + width);
        if (reference.local_target_offset) used = std::max<std::uint64_t>(used, std::uint64_t(*reference.local_target_offset) + 1);
        data.emplace(reference.offset, width);
        relocated.insert(reference.offset);
    }
    auto decoder = detail::code_decoder();
    const std::span<const std::byte> bytes(input.bytes);
    std::uint64_t last = 0;
    bool runs_on = true;
    for (std::uint64_t at = 0; at < input.size;) {
        if ((at & 1023) == 0) detail::task_checkpoint(control);
        if (const auto found = data.find(at); found != data.end() && found->second) { last = at += found->second; runs_on = false; continue; }
        if (image && !runs_on && input.size - at < profile.module_alignment
            && std::ranges::all_of(bytes.subspan(static_cast<std::size_t>(at)), [](std::byte b) { return b == std::byte{}; })) break;
        ZydisDecodedInstruction instruction;
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&decoder, nullptr, input.bytes.data() + at,
                static_cast<ZyanUSize>(input.size - at), &instruction))) { last = ++at; runs_on = true; continue; }
        const auto next = at + instruction.length;
        for (const auto& imm : instruction.raw.imm)
            if (imm.is_relative && imm.size && !relocated.contains(at + imm.offset)) {
                const auto target = std::int64_t(next) + imm.value.s;
                if (target >= 0 && std::uint64_t(target) < input.size) used = std::max(used, std::uint64_t(target) + 1);
            }
        if (!detail::compiler_fill_form(bytes.subspan(static_cast<std::size_t>(at), instruction.length), profile)) {
            last = next;
            runs_on = instruction.meta.category != ZYDIS_CATEGORY_RET && instruction.meta.category != ZYDIS_CATEGORY_UNCOND_BR
                && instruction.mnemonic != ZYDIS_MNEMONIC_HLT && instruction.mnemonic != ZYDIS_MNEMONIC_UD2;
        }
        at = next;
    }
    if (runs_on || last >= input.size || used > last
        || !detail::compiler_fill(bytes.subspan(static_cast<std::size_t>(last)), input.address + last, profile, image)) return input.size;
    return last;
}
void keep_bytes(SymbolInput& input, std::uint64_t size)
{
    if (size >= input.size) return;
    input.size = size;
    if (input.bytes.size() > size) input.bytes.resize(static_cast<std::size_t>(size));
    const auto clip = [size](auto& ranges) {
        std::erase_if(ranges, [size](const auto& range) { return range.offset >= size; });
        for (auto& range : ranges) range.size = static_cast<std::uint32_t>(std::min<std::uint64_t>(range.size, size - range.offset));
    };
    clip(input.storage_ranges);
    clip(input.unreachable_filler);
    std::erase_if(input.source_lines, [size](const SourceLine& line) { return line.offset >= size; });
}
}
std::uint64_t trim_data_fill(const SymbolInput& target, SymbolInput& base)
{
    // Nothing in data's bytes says where it ends, so what the target states is all there is to go by.
    const auto stated = target.size;
    if (target.storage == Storage::Code || base.storage == Storage::Code
        || !stated_extent(target.extent_source)
        || base.extent_source != ExtentSource::Inferred || !stated || base.size <= stated
        || base.size - stated >= base.end_alignment) return 0;
    for (auto at = stated; at < base.bytes.size(); ++at)
        if (base.bytes[static_cast<std::size_t>(at)] != std::byte{}) return 0;
    for (const auto& reference : base.references)
        if (std::uint64_t(reference.offset) + std::max<unsigned>(reference.width, 1) > stated) return 0;
    const auto left_out = base.size - stated;
    keep_bytes(base, stated);
    base.cut_to_other_size = true;
    base.annotations.push_back(std::to_string(left_out) + " zero bytes of padding past the mapped size are left out of the score");
    return left_out;
}
std::uint64_t trim_target_data_fill(SymbolInput& target, const SymbolInput& base)
{
    // A stated size can run past what the data holds into the padding before the next aligned symbol:
    // `01 02 03 04 05 06 00 00` stated 8 against 6 rebuilt bytes. The zeros are fill when the end the size
    // states is aligned more coarsely than the gap is long; a longer run of zeros could be real data.
    if (target.storage == Storage::Code || base.storage == Storage::Code || guessed_extent(target)
        || extent_class(target.extent_source, ExtentSide::Original) == ExtentClass::Guessed || !base.size || base.size >= target.size
        || target.bytes.size() != target.size) return 0;
    const auto end = target.address + target.size;
    const auto alignment = end ? std::min<std::uint64_t>(16, end & (~end + 1)) : 16;
    if (target.size - base.size >= alignment) return 0;
    for (auto at = base.size; at < target.size; ++at)
        if (target.bytes[static_cast<std::size_t>(at)] != std::byte{}) return 0;
    for (const auto& reference : target.references)
        if (std::uint64_t(reference.offset) + std::max<unsigned>(reference.width, 1) > base.size) return 0;
    const auto left_out = target.size - base.size;
    keep_bytes(target, base.size);
    target.cut_to_other_size = true;
    target.annotations.push_back(std::to_string(left_out) + " zero bytes of padding inside the mapped size are left out of the score");
    return left_out;
}
bool trim_fill(SymbolInput& target, SymbolInput& base, bool function, std::string_view toolchain, const NativeTaskControl* control)
{
    // Data with a lead has its exact size. A function's lead is its jump tables, and only its code can end in fill.
    if ((target.lead && target.storage != Storage::Code) || (base.lead && base.storage != Storage::Code)) return false;
    (void)trim_data_fill(target, base);
    (void)trim_target_data_fill(target, base);
    if (!function || target.storage != Storage::Code || base.storage != Storage::Code) return false;
    // Each side's own code decides: the other side being longer doesn't turn this side's fill into code.
    const auto target_size = target.size;
    const auto profile = toolchain_profile(toolchain);
    const bool filled = profile.function_fill.alignment != 0;
    auto target_end = filled ? profile_code_end(target, profile, true, control) : code_end(target, control);
    // A zero selector at the end of a switch's byte table reads as fill. Where the original's own bounds check
    // proves how long the table is, the table stays. Only an end read to the next name is widened, never past it.
    storage_detail::SelectorEnd selectors;
    if (!filled && target_end < target.size && !target.lead && target.extent_source == ExtentSource::Inferred) {
        selectors = storage_detail::proven_selector_end(target, target_end, control);
        target_end = std::max(target_end, std::min(selectors.end, target.size));
    }
    keep_bytes(target, target_end);
    keep_bytes(base, filled ? profile_code_end(base, profile, false, control) : code_end(base, control));
    const auto note = [&] { for (auto& text : selectors.notes) target.annotations.push_back(std::move(text)); };
    if (target.size == target_size) { note(); return false; }
    const auto left_out = std::to_string(target_size - target.size);
    if (!guessed_extent(target)) {
        target.annotations.push_back(left_out + (filled ? " bytes of fill after" : " bytes of int3 fill after") + " the last instruction are left out of the score");
        return false;
    }
    target.annotations.push_back("Provisional extent: " + left_out + " bytes of fill after the last instruction are left out");
    note();
    return true;
}
bool generated_data_name(std::string_view name) noexcept
{
    return numbered_compiler_name(name) || name.starts_with("??_C@") || name.starts_with(stored_format::anchor_prefix);
}
std::string format_percent(double value)
{
    if (!std::isfinite(value) || value < 0 || value > 100) throw ValidationError("Invalid diff percentage");
    const auto displayed = value < 100 ? std::min(value, 99.99) : value;
    std::array<char, 32> buffer{};
    const auto converted = std::to_chars(buffer.data(), buffer.data() + buffer.size(), displayed, std::chars_format::fixed, 2);
    if (converted.ec != std::errc{}) throw ValidationError("Cannot format diff percentage");
    return {buffer.data(), converted.ptr};
}
// Initialized storage against uninitialized says which side keeps the bytes in the file, since zeros in one and a
// reserve in the other read the same at run time but are not the same build.
static std::string storage_difference(const SymbolInput& target, const SymbolInput& base)
{
    const auto bss = [](const SymbolInput& input) { return input.storage == Storage::Bss; };
    if (bss(target) == bss(base) || target.storage == Storage::Code || base.storage == Storage::Code) return "Storage kind differs";
    const auto& initialized = bss(target) ? base : target;
    const auto section = initialized.storage == Storage::ReadOnlyData ? std::string(".rdata") : std::string(".data");
    const bool zeros = initialized.bytes.size() == initialized.size
        && std::ranges::all_of(initialized.bytes, [](std::byte b) { return b == std::byte{}; });
    const auto bytes = std::to_string(initialized.size) + (zeros ? " zero bytes in " : " bytes in ") + section + " against .bss: ";
    return bss(base) ? bytes + "the original stores this variable initialized; the rebuilt one leaves it uninitialized."
                     : bytes + "the rebuilt one stores this variable initialized; the original leaves it uninitialized.";
}
void coalesce_alignment(Aligner& aligner)
{
    std::vector<Pair> coalesced;
    for (std::size_t i = 0; i < aligner.pairs.size();) {
        if (aligner.pairs[i].first && aligner.pairs[i].second) { coalesced.push_back(aligner.pairs[i++]); continue; }
        std::vector<std::size_t> a, b;
        while (i < aligner.pairs.size() && (!aligner.pairs[i].first || !aligner.pairs[i].second)) {
            const auto& pair = aligner.pairs[i++];
            if (pair.first) a.push_back(*pair.first);
            if (pair.second) b.push_back(*pair.second);
        }
        for (std::size_t n = 0; n < std::max(a.size(), b.size()); ++n)
            coalesced.emplace_back(n < a.size() ? std::optional(a[n]) : std::nullopt,
                                   n < b.size() ? std::optional(b[n]) : std::nullopt);
    }
    aligner.pairs = std::move(coalesced);
}
void append_operand_links(const Instruction& x, const Instruction& y, const SymbolInput& target, std::vector<OperandLink>& out)
{
            // A link reads an operand through the paired arguments, because A1 and 8B 05 hold the same load at different offsets.
            if (x.prefixes == y.prefixes && std::ranges::equal(x.arguments, y.arguments, [](const Argument& l, const Argument& r) {
                    return l.shape == r.shape && (r.reference || (!l.reference && l.value == r.value));
                }))
                for (std::size_t i = 0; i < x.arguments.size(); ++i) {
                    const auto& l = x.arguments[i]; const auto& r = y.arguments[i];
                    if (!r.reference || r.branch || r.reference->local_target_offset || r.reference->width != 4
                        || (r.reference->type != 6 && r.reference->type != 20)
                        || (!numbered_compiler_name(r.reference->target_name) && !r.reference->target_name.starts_with("??_C@"))) continue;
                    std::optional<std::uint64_t> address;
                    if (l.reference && l.reference->width == 4 && l.reference->offset + 4ull <= target.bytes.size()) {
                        std::uint32_t value = 0;
                        for (unsigned n = 0; n < 4; ++n) value |= std::to_integer<std::uint32_t>(target.bytes[l.reference->offset + n]) << (8 * n);
                        if (l.reference->type == 6) address = value;
                        else if (l.reference->type == 20) address = target.address + l.reference->offset + 4 + std::int64_t(std::int32_t(value));
                    } else if (!l.reference && !l.branch && l.integer) address = static_cast<std::uint32_t>(*l.integer);
                    if (address) out.push_back({r.reference->offset, *address});
                }
}
static Result compare_core(const SymbolInput& target, const SymbolInput& base, CompareOptions options,
                           const NativeTaskControl* control, bool omit_padding)
{
    detail::task_checkpoint(control);
    if (options.toolchain.size() > 64 || target.bytes.size() > 64 * 1024 * 1024 || base.bytes.size() > 64 * 1024 * 1024
        || options.instruction_limit > 100000 || options.alignment_cells > 4000000 || options.row_limit > 100000)
        throw ValidationError("Diff comparison budget exceeded");
    for (const auto* input : {&target, &base}) {
        if (input->references.size() > 100000 || input->diagnostics.size() > 1024 || input->annotations.size() > 1024 || input->name.size() > 1024 * 1024
            || input->storage_ranges.size() > 65536 || input->unreachable_filler.size() > 65536)
            throw ValidationError("Diff metadata count limit exceeded");
        if (!input->storage_ranges.empty() && input->storage != Storage::Code)
            throw ValidationError("Declared inline storage requires a code owner");
        if (!input->storage_ranges.empty() && (target.storage != Storage::Code || base.storage != Storage::Code))
            (void)validated_storage_ranges(*input, control);
        if (!input->unreachable_filler.empty() && input->storage != Storage::Code)
            throw ValidationError("Unreachable filler requires code storage");
        std::uint64_t filler_end = 0;
        for (const auto& range : input->unreachable_filler) {
            detail::task_checkpoint(control);
            const auto end = std::uint64_t(range.offset) + range.size;
            if (!range.size || range.offset < filler_end || end > input->size || end > input->bytes.size())
                throw ValidationError("Invalid code range for unreachable filler");
            filler_end = end;
        }
        std::size_t names = 0;
        for (const auto& reference : input->references) {
            const bool mapped_absolute_external = reference.target_absolute_value && !reference.native_target.empty()
                && reference.coff_undefined_external && reference.coff_target_location == Location::Undefined;
            if (reference.target_absolute_value && (reference.target_address || reference.target_storage
                || reference.local_target_offset || (reference.coff_target_location && reference.coff_target_location != Location::Absolute && !mapped_absolute_external)))
                throw ValidationError("Conflicting details for the absolute relocation");
            if (reference.coff_undefined_external && reference.coff_target_location != Location::Undefined)
                throw ValidationError("Conflicting details for the external COFF relocation");
            if (reference.coff_target_location == Location::Absolute && !reference.target_absolute_value)
                throw ValidationError("Missing COFF absolute-reference value");
            if (reference.target_name.size() > 1024 * 1024 || names > 16 * 1024 * 1024 - reference.target_name.size())
                throw ValidationError("Diff reference-name limit exceeded");
            names += reference.target_name.size();
            if (reference.recorded_alias.size() > 1024 * 1024 || names > 16 * 1024 * 1024 - reference.recorded_alias.size())
                throw ValidationError("Diff reference-name limit exceeded");
            names += reference.recorded_alias.size();
            if (reference.weak_target) {
                const auto& weak = *reference.weak_target;
                if (weak.search < 1 || weak.search > 3 || weak.fallback_name.empty()
                    || reference.coff_target_location != Location::Undefined || reference.coff_undefined_external
                    || reference.target_absolute_value || reference.local_target_offset || reference.target_value_hash
                    || weak.fallback_weak != (weak.fallback_storage_class == 105)
                    || weak.fallback_storage.has_value() != (weak.fallback_location == Location::Defined)
                    || weak.fallback_value.has_value() != (weak.fallback_location == Location::Absolute || weak.fallback_location == Location::Common))
                    throw ValidationError("Conflicting details for the weak-external relocation");
                if (weak.fallback_name.size() > 1024 * 1024 || names > 16 * 1024 * 1024 - weak.fallback_name.size())
                    throw ValidationError("Diff weak fallback-name limit exceeded");
                names += weak.fallback_name.size();
            }
        }
        for (const auto& diagnostic : input->diagnostics) if (diagnostic.size() > 4096)
            throw ValidationError("Diff diagnostic length limit exceeded");
        for (const auto& annotation : input->annotations) if (annotation.size() > 4096)
            throw ValidationError("Diff annotation length limit exceeded");
    }
    const bool positional_data = target.storage != Storage::Code || base.storage != Storage::Code
        || (whole_data_scope(target, control) && whole_data_scope(base, control));
    mask_detail::UsageTracker target_usage(options.target_masks,target,control),base_usage(options.base_masks,base,control);
    MaskIndex target_masks(options.target_masks,target),base_masks(options.base_masks,base);
    Result result;
    result.padding_policy=options.padding;
    result.padding_applied=omit_padding;
    if(target_masks.bytes() || base_masks.bytes()) {
        auto& masked=result.masked.emplace();masked.target_masked_bytes=target_masks.bytes();masked.base_masked_bytes=base_masks.bytes();
        masked.target_masks=options.target_masks;masked.base_masks=options.base_masks;
    }
    const auto finish_assessments=[&] {
        if(result.masked) {
            result.masked->target_assessments=target_usage.finish(result.complete,control);
            result.masked->base_assessments=base_usage.finish(result.complete,control);
        }
    };
    result.extent_confirmed = stated_extent(target.extent_source) && stated_extent(base.extent_source);
    result.placement_matches = target.storage == base.storage;
    if (!result.placement_matches) result.diagnostics.push_back(storage_difference(target, base));
    // A '$' group orders contributions inside the linked base section (for
    // .CRT$XC* it decides whether initializers run). Without reviewed grouped
    // names in the mapping, a difference is advisory and leaves scores alone.
    if (!target.section_name.empty() && !base.section_name.empty() && target.section_name != base.section_name
        && (target.section_name.find('$') != std::string::npos || base.section_name.find('$') != std::string::npos)) {
        const auto finding = "Grouped section differs: mapping emits " + target.section_name + ", rebuilt uses "
            + base.section_name;
        if (target.grouped_sections_reviewed) {
            result.placement_matches = false;
            result.diagnostics.push_back(finding);
        } else
            result.annotations.push_back({finding + "; set the grouped section name to place it"});
    }
    result.diagnostics.insert(result.diagnostics.end(), target.diagnostics.begin(), target.diagnostics.end());
    result.diagnostics.insert(result.diagnostics.end(), base.diagnostics.begin(), base.diagnostics.end());
    for (const auto& annotation : target.annotations) result.annotations.push_back({annotation, ComparisonAnnotation::Side::Original});
    for (const auto& annotation : base.annotations) result.annotations.push_back({annotation, ComparisonAnnotation::Side::Object});
    for (const auto* input : {&target, &base})
        for (const auto& field : input->references)
            if (!field.link_alias_default.empty()) {
                ComparisonAnnotation note{field.target_name + " is a weak alias of " + field.link_alias_default
                    + " in this project (" + field.link_alias_module + "); the link resolves it there",
                    input == &base ? ComparisonAnnotation::Side::Object : ComparisonAnnotation::Side::Original};
                if (std::ranges::find(result.annotations, note) == result.annotations.end())
                    result.annotations.push_back(std::move(note));
            }
    result.complete = target.diagnostics.empty() && base.diagnostics.empty();
    for (const auto* input : {&target, &base}) for (const auto& field : input->references) if (field.weak_target) {
        const auto& weak = *field.weak_target;
        if(parse_real_literal_name(field.target_name).status!=RealNameStatus::Ordinary) {
            result.complete=false;
            const std::string message="Value-named weak primary requires value information from the link context";
            if(std::ranges::find(result.diagnostics,message)==result.diagnostics.end())
                result.diagnostics.push_back(message);
        }
        if (weak.fallback_weak || weak.fallback_storage_class != 2 || weak.fallback_storage == Storage::Metadata
            || (weak.fallback_location != Location::Defined && weak.fallback_location != Location::Undefined)) {
            result.complete = false;
            const std::string message = "Weak fallback chain or nonordinary dependency requires unsupported link-context handling";
            if (std::ranges::find(result.diagnostics, message) == result.diagnostics.end()) result.diagnostics.push_back(message);
        }
    }
    if((target.pending_masks || base.pending_masks) && !options.mask_settings_resolved) {
        result.complete=false;
        result.diagnostics.push_back("Listed masks are retained but comparison application is not available yet");
    }
    const auto validate_literals=[&](const SymbolInput& input,std::string_view side) {
        const auto problem=[&](std::string_view text) {
            result.complete=false;if(result.diagnostics.size()<256)result.diagnostics.push_back(std::string(side)+": "+std::string(text));
        };
        const auto self=parse_real_literal_name(input.name);
        if(self.status==RealNameStatus::Unsupported)problem(self.problem);
        else if(self.status==RealNameStatus::Value) {
            if(input.storage==Storage::Bss || input.size<self.width || input.bytes.size()<self.width)
                problem("Real literal has no complete initialized payload");
            else if(!std::equal(self.bytes().begin(),self.bytes().end(),input.bytes.begin()))problem("Real literal name does not match its stored bytes");
            else if(self.rounded) {
                // VC6 spells the name from the unrounded working value; the bytes match, so this is information only.
                ComparisonAnnotation note{"Legacy __real@ name gives a wider value; the stored "+std::to_string(self.width)
                    +" bytes are that value rounded"};
                if(std::ranges::find(result.annotations,note)==result.annotations.end())result.annotations.push_back(std::move(note));
            }
            for(const auto& field:input.references)if(field.state!=ReferenceState::Rejected && field.offset<self.width)
                {problem("Real literal contains a symbolic field instead of a stored scalar value");break;}
        }
        std::unordered_map<std::string_view,std::string> hashes;
        for(const auto& field:input.references) {
            detail::task_checkpoint(control);if(field.state==ReferenceState::Rejected || field.weak_target)continue;
            const auto literal=parse_real_literal_name(field.target_name);
            if(literal.status==RealNameStatus::Unsupported) { problem(literal.problem);continue; }
            if(literal.status!=RealNameStatus::Value)continue;
            if(!field.target_value_hash) {
                if(!input.native_symbol.empty())problem("Value information for the original real literal is unavailable");
                continue;
            }
            auto found=hashes.find(field.target_name);
            if(found==hashes.end())found=hashes.emplace(field.target_name,sha256(literal.bytes())).first;
            if(found->second!=*field.target_value_hash)problem("Referenced real literal name does not match its stored bytes");
        }
    };
    validate_literals(target,"Target");validate_literals(base,"Base");
    const auto has_inline_data = [](const SymbolInput& input) {
        return std::ranges::any_of(input.storage_ranges, [](const auto& range) {
            return range.kind == StorageRangeKind::Data;
        });
    };
    // Inline data requires independent evidence on both sides. Padding is
    // omitted only on its declared side; the other side's instructions stay code.
    if (target.storage == Storage::Code && base.storage == Storage::Code
        && target.storage_ranges.empty() != base.storage_ranges.empty()
        && (has_inline_data(target) || has_inline_data(base))) {
        result.complete = false;
        result.diagnostics.emplace_back(incomplete_text::storage_range_evidence);
    }
    NativeTaskControl padding_control;
    if(control)padding_control.stop_token=control->stop_token;
    // The outer comparison still borrows its immutable inputs. The padding
    // observer consumes them with cancellation but without a nested callback.
    if(options.analyze_data_padding || !positional_data) {
        auto padding=analyze_padding(target,base,&padding_control);
        if(!padding.empty()) {
            result.annotations.push_back(padding_annotation(padding));
            result.padding=std::move(padding);
        }
    }
    if (positional_data) {
        auto& data = result.data_statistics.emplace();
        data.target_bytes = target.size; data.base_bytes = base.size;
        data.target_only_bytes = target.size > base.size ? target.size - base.size : 0;
        data.base_only_bytes = base.size > target.size ? base.size - target.size : 0;
    }
    if (target.storage == Storage::Bss || base.storage == Storage::Bss) {
        const bool both_bss = target.storage == Storage::Bss && base.storage == Storage::Bss;
        // The mapped size only reaches the next symbol, and that symbol's alignment (at most 8 for ordinary data) can leave
        // a gap, as it does in initialized data. There's no byte to check here, so the row stays unconfirmed.
        const bool padded_target = both_bss && base.size && target.size > base.size && target.size - base.size < 8
            && !stated_extent(target.extent_source);
        result.compared_bytes = padded_target ? base.size : std::max(target.size, base.size);
        result.equal_bytes = both_bss ? std::min(target.size, base.size) : 0;
        result.strict_percent = result.compared_bytes ? 100.0 * result.equal_bytes / result.compared_bytes : (both_bss ? 100 : 0);
        result.code_only_percent = result.strict_percent;
        auto& data = *result.data_statistics; data.bss_geometry = true;
        data.reserved_bytes = result.compared_bytes; data.equal_reserved_bytes = result.equal_bytes;
        if (padded_target) result.annotations.push_back({std::to_string(target.size - base.size) + " bytes up to the next symbol are left out as padding",
                                                         ComparisonAnnotation::Side::Original});
        else if (target.size != base.size) result.diagnostics.push_back("BSS size differs");
        for (const auto* input : {&target, &base})
            if (input->storage == Storage::Bss && std::ranges::any_of(input->references,
                [](const auto& field) { return field.state != ReferenceState::Rejected; })) {
                result.complete = false;
                result.diagnostics.push_back("Reference fields in uninitialized storage have no comparable backing");
            }
        result.row_count = 1;
        if (options.row_limit) {
            const auto geometry = [&](const SymbolInput& input) {
                Line line;
                line.kind = Line::Kind::Data;
                line.tokens.push_back({input.storage == Storage::Bss ? "BSS reserve " : "Initialized storage size ",
                    TokenKind::Text, !both_bss});
                line.tokens.push_back({hex(input.size), TokenKind::Number, target.size != base.size});
                return line;
            };
            Row row; row.target = geometry(target); row.base = geometry(base);
            row.change = both_bss && (target.size == base.size || padded_target) ? Change::Equal : Change::Arguments;
            result.rows.push_back(std::move(row));
        }
        finish_data_statistics(result, target, base);
        finish_assessments();
        return result;
    }
    const bool names_decide = options.criteria.name || options.criteria.mapped_address;
    std::vector<std::string> unproved;
    const auto add_unproved = [&](const Reference& yours) {
        if (unproved.size() < 256 && std::ranges::find(unproved, yours.unproved_static) == unproved.end()) unproved.push_back(yours.unproved_static);
    };
    // A symbol that differs anyway stays different.
    const auto settle_unproved = [&] {
        if (unproved.empty() || !result.complete || (result.strict_percent < 100 && !(result.masked && result.masked->strict_percent == 100))) return;
        result.complete = false;
        result.unproved_static = true;
        for (auto& cause : unproved) if (result.diagnostics.size() < 256) result.diagnostics.push_back(std::move(cause));
    };
    if (positional_data) {
        if (target.bytes.size() != target.size || base.bytes.size() != base.size) {
            result.complete = false; result.diagnostics.push_back("Incomplete initialized backing");
        }
        struct Field { std::uint32_t offset; bool equal, code_equal, cause, weak_difference, observed; };
        const auto left_fields = reference_index(target), right_fields = reference_index(base);
        note_overlapping_fields(left_fields, result.complete, result.diagnostics);
        note_overlapping_fields(right_fields, result.complete, result.diagnostics);
        auto& data = *result.data_statistics;
        data.target_fields = left_fields.size(); data.base_fields = right_fields.size();
        std::unordered_set<std::uint32_t> left_rejected, right_rejected;
        for (const auto& field : target.references) if (field.state == ReferenceState::Rejected) left_rejected.insert(field.offset);
        for (const auto& field : base.references) if (field.state == ReferenceState::Rejected) right_rejected.insert(field.offset);
        std::map<std::uint32_t, Field> fields;
        // Fields that overlap share bytes, so neither can be read as a whole four bytes: they differ.
        std::unordered_set<std::uint32_t> overlapping;
        {
            std::set<std::uint32_t> offsets;
            for (const auto& [offset, field] : left_fields) { (void)field; offsets.insert(offset); }
            for (const auto& [offset, field] : right_fields) { (void)field; offsets.insert(offset); }
            std::optional<std::uint32_t> before;
            for (const auto offset : offsets) {
                if (before && offset - *before < 4) { overlapping.insert(*before); overlapping.insert(offset); }
                before = offset;
            }
        }
        std::vector<UnnamedMatch> unnamed;
        if (!target.unnamed_matches.empty())
            for (const auto& [offset, field] : left_fields)
                if (const auto* match = same_unnamed_data(reference_at(left_fields, offset), reference_at(right_fields, offset), 0, target)) unnamed.push_back(*match);
        const auto disordered = disordered_items(unnamed);
        if (!disordered.empty()) result.annotations.push_back({disordered_cause});
        std::size_t mapped_places = 0;
        auto add = [&](std::uint32_t offset) {
            if (fields.contains(offset)) return;
            const auto* l = reference_at(left_fields, offset);
            const auto* r = reference_at(right_fields, offset);
            const bool overlaps = overlapping.contains(offset);
            const auto* constant = options.criteria.name && !overlaps ? same_unnamed_data(l, r, 0, target) : nullptr;
            const auto* contents = options.criteria.name && !overlaps && !constant ? equal_contents(l, r, 0, target) : nullptr;
            if (constant && disordered.contains({constant->section, constant->offset})) constant = nullptr;
            if (constant) result.unnamed_links.push_back(*constant);
            else if (contents && result.annotations.size() < 256)
                result.annotations.push_back({"Field at +" + hex(offset) + ": " + contents_cause(*l, *contents)});
            const auto place = overlaps ? MappedPlace::None : mapped_place(l, r, 0, 0, target, options);
            const bool by_name = l && r && !overlaps && reference_equal(*l, *r, options.criteria)
                && !(options.criteria.name && numbered_contents_differ(*l, *r, 0));
            const bool same = constant || by_name || place == MappedPlace::Same;
            mapped_places += same && !constant && !by_name;
            if (by_name && names_decide && unproved_static(l, r)) add_unproved(*r);
            const bool foreign = l && r && !same && (other_symbol(*l, *r, options.criteria) || other_module_static(l, nullptr, r, options.criteria));
            if (foreign && result.annotations.size() < 256)
                result.annotations.push_back({"Field at +" + hex(offset) + ": " + other_symbol_cause(*r)});
            else if (!same && needs_own_static(l, r) && result.annotations.size() < 256)
                result.annotations.push_back({"Field at +" + hex(offset) + ": " + own_static_cause(*r)});
            else if (!same && place == MappedPlace::Named && result.annotations.size() < 256)
                result.annotations.push_back({"Field at +" + hex(offset) + ": " + mapped_place_cause(*l, *r)});
            if (l && r && (l->type == 7) != (r->type == 7) && result.diagnostics.size() < 256)
                result.diagnostics.push_back("Field at +" + hex(offset) + ": " + (l->type == 7 ? "the original" : "the rebuilt")
                    + " contains an offset from the image start (DIR32NB), " + (l->type == 7 ? "the rebuilt" : "the original")
                    + " a whole address");
            if (l && r && target_evidence_missing(*l, *r, options.criteria)) {
                result.complete = false;
                if (result.diagnostics.empty() || result.diagnostics.back() != "The selected original comparison details are unavailable")
                    result.diagnostics.push_back("The selected original comparison details are unavailable");
            }
            Argument a, b; a.shape = b.shape = "data:32"; a.reference = l; b.reference = r;
            a.numeric_decision = left_rejected.contains(offset); b.numeric_decision = right_rejected.contains(offset);
            auto raw = [offset](const SymbolInput& input)->std::optional<std::int64_t> {
                if (offset > input.bytes.size() || 4 > input.bytes.size() - offset) return {};
                std::uint32_t value = 0;
                for (unsigned n = 0; n < 4; ++n) value |= std::to_integer<std::uint32_t>(input.bytes[offset + n]) << (n * 8);
                return value;
            };
            if (!l) a.integer = raw(target);
            if (!r) b.integer = raw(base);
            const bool cause = !same && !overlaps && mapping_cause(a, b, options.criteria, options.toolchain);
            if (cause) ++result.established_causes;
            ++data.fields;
            if (!l) ++data.missing_target_fields;
            else if (!r) ++data.missing_base_fields;
            else if (same) ++data.equal_fields;
            else if (cause) ++data.mapping_only_fields;
            else ++data.different_fields;
            fields.emplace(offset, Field{offset, same, same || cause, cause, !weak_contract_equal(l, r, options.criteria),
                                         l && l->state == ReferenceState::Observed});
            if(result.masked) {
                const auto ignored=target_masks.bits(offset,4)|base_masks.bits(offset,4);
                if(ignored==15)++result.masked->excluded_fields;
                else if(cause)++result.masked->established_causes;
            }
        };
        for (const auto& [offset, field] : left_fields) { (void)field; add(offset); }
        for (const auto& [offset, field] : right_fields) { (void)field; add(offset); }
        note_mapped_places(result, mapped_places);
        result.data_fields.reserve(fields.size());
        for(const auto& [offset,field]:fields)result.data_fields.push_back({offset,left_fields.contains(offset),right_fields.contains(offset),field.equal,field.code_equal});
        result.compared_bytes = std::max(target.size, base.size);
        if (result.compared_bytes > 64 * 1024 * 1024) throw ValidationError("Data comparison-byte limit exceeded");
        const auto visible_target=omit_padding && result.padding && result.padding->target.probable_zero_tail
            ? result.padding->target.probable_zero_tail->offset : target.size;
        const auto visible_base=base.size; // rebuilt-only tails are never inferred away
        if(visible_target<target.size) {
            result.padding_target_excluded.push_back({visible_target,target.size-visible_target});
            result.scored_data.emplace();
        }
        result.row_count = static_cast<std::size_t>((std::max(visible_target,visible_base) + 15) / 16);
        auto field = fields.begin();
        if (target.repeated_base_flag && only_repeated_base_flag_differs(target, base)) {
            result.repeated_base_flag_ignored = target.repeated_base_flag->both_sides;
            result.repeated_base_flag_note = repeated_base_flag_note(target, base);
            result.annotations.push_back({result.repeated_base_flag_note});
        }
        std::uint64_t code_equal_bytes = 0,masked_code_equal_bytes=0;
        std::size_t target_mask_cursor=0,base_mask_cursor=0;
        const auto ignored_at=[](const auto& spans,std::size_t& cursor,std::uint64_t at) {
            while(cursor<spans.size() && spans[cursor].offset+spans[cursor].size<=at)++cursor;
            return cursor<spans.size() && spans[cursor].offset<=at;
        };
        for (std::size_t at = 0; at < result.compared_bytes; ++at) {
            if ((at & 4095) == 0) detail::task_checkpoint(control);
            while (field != fields.end() && std::uint64_t(field->first) + 4 <= at) ++field;
            const bool relocated = field != fields.end() && field->first <= at;
            const bool backed = at < target.bytes.size() && at < base.bytes.size();
            const bool equal = backed && (relocated ? field->second.equal : target.bytes[at] == base.bytes[at]
                || (at == repeated_base_flag_offset && result.repeated_base_flag_ignored));
            const bool padding_ignored=at>=visible_target && at>=visible_base;
            if(result.scored_data && !padding_ignored) {
                auto& scored=*result.scored_data;++scored.compared_bytes;
                scored.equal_bytes+=equal;
                scored.code_equal_bytes+=backed && (relocated?field->second.code_equal:equal);
            }
            if(result.masked) {
                const bool unknown=(at<target.size && at>=target.bytes.size()) || (at<base.size && at>=base.bytes.size());
                if(at<target.size)target_usage.observe(at,1,(equal||padding_ignored)?0:1,unknown?1:0);
                if(at<base.size)base_usage.observe(at,1,(equal||padding_ignored)?0:1,unknown?1:0);
            }
            if (equal) ++result.equal_bytes;
            if (relocated) { ++data.relocation_bytes; if (equal) ++data.equal_relocation_bytes; }
            else { ++data.value_bytes; if (equal) ++data.equal_value_bytes; }
            if (backed && (relocated ? field->second.code_equal : equal)) ++code_equal_bytes;
            const bool target_ignored=result.masked && ignored_at(options.target_masks,target_mask_cursor,at);
            const bool base_ignored=result.masked && ignored_at(options.base_masks,base_mask_cursor,at);
            const bool ignored=target_ignored || base_ignored;
            if(result.masked) {
                auto& masked=*result.masked;
                if(ignored) {
                    if(at<target.size)append_exclusion(masked.target_excluded,at);
                    if(at<base.size)append_exclusion(masked.base_excluded,at);
                } else if(!padding_ignored) {
                    ++masked.compared_bytes;if(equal)++masked.equal_bytes;
                    if(backed && (relocated?field->second.code_equal:equal))++masked_code_equal_bytes;
                }
            }
            if(padding_ignored)continue;
            const auto row_index = at / 16;
            if (row_index >= options.row_limit) continue;
            if (at % 16 == 0) result.rows.emplace_back();
            auto& row = result.rows.back();
            for (unsigned side = 0; side < 2; ++side) {
                const auto& input = side ? base : target;
                if (at >= input.bytes.size()) continue;
                auto& line = side ? row.base : row.target;
                if (!line) line = Line{static_cast<std::uint32_t>(row_index * 16)};
                line->kind = Line::Kind::Data;
                ++line->length;
                auto value = hex(std::to_integer<unsigned>(input.bytes[at])).substr(2);
                if (value.size() == 1) value = "0" + value;
                line->tokens.push_back({value + " ", TokenKind::Number, !equal, ignored});
            }
            if(result.masked) {
                if(!row.masked_change)row.masked_change=Change::Equal;
                row.target_masked_bytes+=target_ignored;row.base_masked_bytes+=base_ignored;
                if(!equal && !ignored)*row.masked_change=!row.target?Change::BaseOnly:!row.base?Change::TargetOnly:Change::Arguments;
            }
            if (!equal) row.change = !row.target ? Change::BaseOnly : !row.base ? Change::TargetOnly : Change::Arguments;
            if (at == repeated_base_flag_offset && !result.repeated_base_flag_note.empty()) row.note = result.repeated_base_flag_note;
            if (relocated && field->first == at && field->second.weak_difference) {
                row.causes.push_back("Weak external contract differs");
                if (result.masked && (target_masks.bits(field->first,4)|base_masks.bits(field->first,4))!=15)
                    row.masked_causes.push_back("Weak external contract differs");
            }
            if (relocated && field->first == at && field->second.code_equal && !field->second.equal) {
                const auto cause = field->second.observed ? std::string(observed_cause) : "Mapping reference differs; review required";
                row.causes.push_back(cause);
                if(result.masked && (target_masks.bits(field->first,4)|base_masks.bits(field->first,4))!=15)
                    row.masked_causes.push_back(cause);
            }
        }
        result.strict_percent = result.compared_bytes ? 100.0 * result.equal_bytes / result.compared_bytes : 100;
        result.code_only_percent = result.compared_bytes ? 100.0 * code_equal_bytes / result.compared_bytes : 100;
        if(result.masked && result.masked->compared_bytes) {
            auto& masked=*result.masked;
            masked.strict_percent=100.0*masked.equal_bytes/masked.compared_bytes;
            masked.code_only_percent=100.0*masked_code_equal_bytes/masked.compared_bytes;
        }
        if(result.scored_data) {
            const auto& scored=*result.scored_data;
            result.strict_percent=scored.compared_bytes?100.0*scored.equal_bytes/scored.compared_bytes:100;
            result.code_only_percent=scored.compared_bytes?100.0*scored.code_equal_bytes/scored.compared_bytes:100;
        }
        settle_unproved();
        finish_data_statistics(result, target, base);
        finish_assessments();
        return result;
    }
    if (target.bytes.size() != target.size || base.bytes.size() != base.size) {
        result.complete = false; result.diagnostics.push_back("Incomplete initialized backing");
    }
    DecodeBudget budget;
    budget.target_size = target.size;
    budget.base_size = base.size;
    auto left = decode(target, options, result.complete, budget, result.diagnostics, control),
        right = decode(base, options, result.complete, budget, result.diagnostics, control);
    if(omit_padding) {
        const auto remove=[&](auto& instructions,auto& excluded) {
            for(const auto& ins:instructions)if(ins.line.kind==Line::Kind::Padding) {
                const auto offset=std::uint64_t(ins.line.offset),size=std::uint64_t(ins.line.length);
                if(!excluded.empty() && excluded.back().offset+excluded.back().size==offset)excluded.back().size+=size;
                else excluded.push_back({offset,size});
            }
            std::erase_if(instructions,[](const auto& ins){return ins.line.kind==Line::Kind::Padding;});
        };
        remove(left,result.padding_target_excluded);remove(right,result.padding_base_excluded);
    }
    Aligner aligner{left, right, control, options.alignment_cells};
    aligner.run();
    if (aligner.limited) { result.complete = false; result.diagnostics.emplace_back(incomplete_text::alignment_limit); }
    coalesce_alignment(aligner);
    std::unordered_map<std::uint32_t, std::uint32_t> left_rows, right_rows, left_lines, right_lines;
    for (std::size_t row = 0; row < aligner.pairs.size(); ++row) {
        const auto [a, b] = aligner.pairs[row];
        if (a && left[*a].line.kind == Line::Kind::Code) left_rows.emplace(left[*a].line.offset, static_cast<std::uint32_t>(row));
        if (b && right[*b].line.kind == Line::Kind::Code) right_rows.emplace(right[*b].line.offset, static_cast<std::uint32_t>(row));
        if (a) left_lines.emplace(left[*a].line.offset, static_cast<std::uint32_t>(row));
        if (b) right_lines.emplace(right[*b].line.offset, static_cast<std::uint32_t>(row));
    }
    std::set<std::pair<std::uint32_t, std::uint32_t>> disordered;
    std::size_t mapped_places = 0;
    if (!target.unnamed_matches.empty() && options.criteria.name) {
        std::vector<UnnamedMatch> unnamed;
        for (const auto& [a, b] : aligner.pairs) {
            detail::task_checkpoint(control);
            if (!a || !b || left[*a].opcode != right[*b].opcode || left[*a].arguments.size() != right[*b].arguments.size()) continue;
            for (std::size_t n = 0; n < left[*a].arguments.size(); ++n) {
                const auto &l = left[*a].arguments[n], &r = right[*b].arguments[n];
                if (const auto* match = same_unnamed_data(l.reference, r.reference, r.read_bytes, target)) unnamed.push_back(*match);
            }
        }
        disordered = disordered_items(std::move(unnamed));
    }
    result.row_count = aligner.pairs.size();
    // A static guard's number is the object's count, so its name does not say which of a function's guards it is.
    // The references here do: an original guard and a rebuilt one are the same guard when the aligned instructions
    // always pair them with each other, never with another name, and both belong to the same function.
    std::set<std::pair<std::string_view, std::string_view>> same_guards;
    {
        std::map<std::string_view, std::set<std::string_view>> original_to_rebuilt, rebuilt_to_original;
        for (const auto& [a, b] : aligner.pairs) {
            if (!a || !b) continue;
            const auto& x = left[*a]; const auto& y = right[*b];
            if (x.opcode != y.opcode || x.prefixes != y.prefixes || x.arguments.size() != y.arguments.size()) continue;
            for (std::size_t i = 0; i < x.arguments.size(); ++i) {
                const auto& l = x.arguments[i]; const auto& r = y.arguments[i];
                if (!l.reference || !r.reference || l.branch || r.branch || l.shape != r.shape) continue;
                const std::string_view original = l.reference->target_name, rebuilt = r.reference->target_name;
                if (!static_guard_scope(original) && !static_guard_scope(rebuilt)) continue;
                original_to_rebuilt[original].insert(rebuilt);
                rebuilt_to_original[rebuilt].insert(original);
            }
        }
        for (const auto& [original, rebuilt] : original_to_rebuilt) {
            if (rebuilt.size() != 1 || rebuilt_to_original[*rebuilt.begin()].size() != 1) continue;
            const auto scope = static_guard_scope(original);
            if (scope && scope == static_guard_scope(*rebuilt.begin())) same_guards.emplace(original, *rebuilt.begin());
        }
    }
    const auto guard_reference = [](const Reference& a, const Reference& b) {
        return static_guard_scope(a.target_name) || static_guard_scope(b.target_name);
    };
    auto& code_statistics=result.code_statistics.emplace();
    for(const auto& instruction:left)if(instruction.line.kind==Line::Kind::Code){++code_statistics.target_instructions;code_statistics.target_bytes+=instruction.line.length;}
    for(const auto& instruction:right)if(instruction.line.kind==Line::Kind::Code){++code_statistics.base_instructions;code_statistics.base_bytes+=instruction.line.length;}
    std::uint64_t code_penalty = 0,code_instruction_penalty = 0;
    std::size_t other_encodings = 0;
    const auto bytes_text = [](std::string_view bytes) {
        std::string text;
        for (const unsigned char byte : bytes) {
            if (!text.empty()) text += ' ';
            text += "0123456789ABCDEF"[byte >> 4];
            text += "0123456789ABCDEF"[byte & 15];
        }
        return text;
    };
    std::uint64_t masked_code_penalty=0,masked_instruction_penalty=0;
    std::size_t masked_target_records=0,masked_base_records=0;
    if(result.masked)result.masked->code_statistics.emplace();
    std::size_t target_padding_cursor=0,base_padding_cursor=0;
    const auto padding_usage=[&](auto& usage,const auto& spans,std::size_t& cursor,std::uint64_t until) {
        if(!result.masked)return;
        while(cursor<spans.size() && spans[cursor].offset<until) {
            const auto& span=spans[cursor];
            for(std::uint64_t at=span.offset;at<span.offset+span.size;) {
                detail::task_checkpoint(control);
                const auto length=static_cast<std::uint32_t>(std::min<std::uint64_t>(16,span.offset+span.size-at));
                usage.observe(at,length,0,0);at+=length;
            }
            ++cursor;
        }
    };
    for (const auto& [a, b] : aligner.pairs) {
        detail::task_checkpoint(control);
        const auto before_penalty=result.penalty,before_code_penalty=code_penalty;
        Row row;
        if (a) row.target = left[*a].line;
        if (b) row.base = right[*b].line;
        const auto left_length=row.target?row.target->length:0u,right_length=row.base?row.base->length:0u;
        const auto left_mask=result.masked && row.target?target_masks.bits(row.target->offset,left_length):0;
        const auto right_mask=result.masked && row.base?base_masks.bits(row.base->offset,right_length):0;
        const auto ignored=static_cast<std::uint16_t>(left_mask|right_mask);
        const bool fully_masked=result.masked && ignored==byte_bits(0,std::max(left_length,right_length));
        const auto differences=result.masked && a && b?raw_differences(target,*row.target,base,*row.base):byte_bits(0,std::max(left_length,right_length));
        Change effective=Change::Equal;
        std::uint64_t effective_penalty=0,effective_code_penalty=0;
        if(result.masked) {
            row.target_masked_bytes=static_cast<std::uint16_t>(std::popcount(static_cast<unsigned>(left_mask)));
            row.base_masked_bytes=static_cast<std::uint16_t>(std::popcount(static_cast<unsigned>(right_mask)));
            auto& masked=*result.masked;
            const auto project=[&](const std::optional<Line>& line,std::vector<MaskSpan>& ranges,bool is_target) {
                if(!line)return;
                unsigned excluded=0;
                for(unsigned n=0;n<line->length;++n)if(ignored&byte_bits(n,1)) {append_exclusion(ranges,std::uint64_t(line->offset)+n);++excluded;}
                if(excluded<line->length) {
                    if(is_target)++masked_target_records;else ++masked_base_records;
                    if(line->kind==Line::Kind::Code) {
                        auto& code=*masked.code_statistics;
                        if(is_target){++code.target_instructions;code.target_bytes+=line->length-excluded;}
                        else{++code.base_instructions;code.base_bytes+=line->length-excluded;}
                    }
                }
            };
            project(row.target,masked.target_excluded,true);project(row.base,masked.base_excluded,false);
        }
        // Assembler code can jump into the middle of an instruction, where no row starts. It is the same place when
        // both sides land equally far into one row whose bytes are the same.
        // The text says why the place is not the same. Both rows can read alike.
        const auto inner_byte_difference=[&](std::uint32_t l,std::uint32_t r) -> std::string_view {
            const auto inside=[](const auto& instructions,std::uint32_t offset) -> std::optional<std::size_t> {
                const auto after=std::ranges::upper_bound(instructions,offset,{},[](const auto& i){return i.line.offset;});
                if(after==instructions.begin())return {};
                const auto& line=std::prev(after)->line;
                if(line.kind!=Line::Kind::Code || offset-line.offset>=line.length)return {};
                return static_cast<std::size_t>(std::prev(after)-instructions.begin());
            };
            const auto x=inside(left,l),y=inside(right,r);
            if(!x || !y)return "The jump leads to bytes that are not code, so nothing shows that both sides go to the same place";
            const auto& p=left[*x];const auto& q=right[*y];
            const auto symbolic=[](const Argument& i){return i.reference!=nullptr;};
            if(std::ranges::any_of(p.arguments,symbolic) || std::ranges::any_of(q.arguments,symbolic))
                return "The jump leads into an instruction with an address that the link fills in, so nothing shows that both sides run the same bytes";
            const bool same=l-p.line.offset==r-q.line.offset && left_rows.at(p.line.offset)==right_rows.at(q.line.offset)
                && !raw_differences(target,p.line,base,q.line);
            return same ? "" : "The jump leads into an instruction, at another byte or with other bytes than on the other side";
        };
        const auto payload_equal=[&](const Argument& l,const Argument& r,bool arrows=false) {
            if(l.branch || r.branch) {
                const auto li=l.branch?left_rows.find(*l.branch):left_rows.end();
                const auto ri=r.branch?right_rows.find(*r.branch):right_rows.end();
                if(arrows) {
                    if(li!=left_rows.end())row.target->branch_row=li->second;
                    if(ri!=right_rows.end())row.base->branch_row=ri->second;
                }
                const bool accepted=(!l.reference || l.reference->state==ReferenceState::Accepted)
                    && (!r.reference || r.reference->state==ReferenceState::Accepted);
                if(li==left_rows.end() && ri==right_rows.end())
                    return l.branch && r.branch && accepted && inner_byte_difference(*l.branch,*r.branch).empty();
                return li!=left_rows.end() && ri!=right_rows.end() && li->second==ri->second && accepted;
            }
            // A call into its own function needs no relocation. When a side has none, both have to lead to the same row, as jumps do.
            const auto stored=[](const Argument& x){return x.reference && x.reference->state==ReferenceState::Accepted;};
            if((l.own_call || r.own_call) && !(stored(l) && stored(r))) {
                const auto li=l.own_call?left_rows.find(*l.own_call):left_rows.end();
                const auto ri=r.own_call?right_rows.find(*r.own_call):right_rows.end();
                if(arrows) {
                    if(li!=left_rows.end() && *l.own_call!=target.lead)row.target->branch_row=li->second;
                    if(ri!=right_rows.end() && *r.own_call!=base.lead)row.base->branch_row=ri->second;
                }
                // The mapping says that the field is no reference, so a relocation on the other side is a difference.
                if((l.numeric_decision && r.reference) || (r.numeric_decision && l.reference))return false;
                if(li==left_rows.end() && ri==right_rows.end())
                    return l.own_call && r.own_call && inner_byte_difference(*l.own_call,*r.own_call).empty();
                return li!=left_rows.end() && ri!=right_rows.end() && li->second==ri->second;
            }
            if(same_branch_place(l,r,options.criteria))return true;
            if(operand_place(l,r,target,options)==MappedPlace::Same)return true;
            if(options.criteria.name)
                if(const auto* match=same_unnamed_data(l.reference,r.reference,r.read_bytes,target))
                    return !disordered.contains({match->section,match->offset});
            // An address inside this function compares by the row it lands on: code that shifted moves the offset, not the row.
            if(l.reference && r.reference && l.reference->type==6 && r.reference->type==6
                && l.reference->local_target_offset && r.reference->local_target_offset) {
                const auto li=left_lines.find(*l.reference->local_target_offset);
                const auto ri=right_lines.find(*r.reference->local_target_offset);
                if(li!=left_lines.end() && ri!=right_lines.end())return li->second==ri->second
                    && l.reference->state==ReferenceState::Accepted && r.reference->state==ReferenceState::Accepted;
            }
            if(l.reference && r.reference && options.criteria.name
                && numbered_contents_differ(*l.reference,*r.reference,l.memory_bytes==r.memory_bytes ? l.memory_bytes : 0))return false;
            if(l.reference && r.reference && options.criteria.name && guard_reference(*l.reference,*r.reference)) {
                if(!same_guards.contains({l.reference->target_name,r.reference->target_name}))return false;
                auto proved=*l.reference;proved.target_name=r.reference->target_name;
                return reference_equal(proved,*r.reference,options.criteria);
            }
            if(l.reference || r.reference)return l.reference && r.reference && (reference_equal(*l.reference,*r.reference,options.criteria) || same_numbered_data(l,r,options.criteria));
            return l.value==r.value;
        };
        const auto required_bits=[&]() -> std::optional<std::uint16_t> {
            if(!result.masked || !a || !b || left_length!=right_length)return {};
            std::uint16_t normalized=0,semantic=0;
            const auto expressions=[&](const auto& own,const auto& other,bool reverse) {
                for(const auto& x:own)if(x.reference || x.branch || x.observed_destination) {
                    bool matched=false;
                    for(const auto& y:other)if(x.value_bits && x.value_bits==y.value_bits
                        && (reverse?payload_equal(y,x):payload_equal(x,y))) {matched=true;break;}
                    if(matched)normalized|=x.value_bits;
                    else {
                        if(!x.value_bits)return false;
                        semantic|=x.value_bits;
                    }
                }
                return true;
            };
            if(!expressions(left[*a].arguments,right[*b].arguments,false)
                || !expressions(right[*b].arguments,left[*a].arguments,true))return {};
            const auto required=static_cast<std::uint16_t>((differences&~normalized)|semantic);
            return required;
        }();
        const auto all_differences_masked=[&] {
            return result.masked && (fully_masked || (required_bits && (*required_bits&ignored)==*required_bits));
        };
        std::size_t row_names = 0;
        bool row_instruction = false;
        if (!a || !b) {
            row.change = a ? Change::TargetOnly : Change::BaseOnly;
            result.penalty += 100; code_penalty += 100;
            if(!fully_masked){effective=row.change;effective_penalty=effective_code_penalty=100;}
        } else if (left[*a].opcode != right[*b].opcode || left[*a].arguments.size() != right[*b].arguments.size()) {
            row.change = Change::Replace; result.penalty += 60; code_penalty += 60;
            if(!all_differences_masked()){effective=Change::Replace;effective_penalty=effective_code_penalty=60;}
        } else {
            const auto& x = left[*a]; const auto& y = right[*b];
            for (std::size_t i = 0; i < x.arguments.size(); ++i) {
                const auto& l = x.arguments[i]; const auto& r = y.arguments[i];
                if (l.reference && r.reference && !(l.branch && r.branch)
                    && target_evidence_missing(*l.reference, *r.reference, options.criteria)) {
                    result.complete = false;
                    if (result.diagnostics.empty() || result.diagnostics.back() != "The selected original comparison details are unavailable")
                        result.diagnostics.push_back("The selected original comparison details are unavailable");
                }
                const bool same_payload=payload_equal(l,r,true);
                const bool equal=l.shape==r.shape && same_payload;
                if(equal && names_decide && unproved_static(l.reference,r.reference)) {
                    add_unproved(*r.reference);
                    row.causes.push_back(r.reference->unproved_static);
                }
                if(equal && same_branch_place(l,r,options.criteria))show_branch_place(*row.target,l,*row.base,r);
                if(options.criteria.name)
                    if(const auto* match=same_unnamed_data(l.reference,r.reference,r.read_bytes,target)) {
                        if(!disordered.contains({match->section,match->offset}))result.unnamed_links.push_back(*match);
                        else row.causes.push_back(disordered_cause);
                    } else if(const auto* contents=equal_contents(l.reference,r.reference,r.read_bytes,target)) {
                        row.causes.push_back(contents_cause(*l.reference,*contents));
                        if(result.annotations.size()<256)result.annotations.push_back({"+"+hex(x.line.offset)+": "+row.causes.back()});
                    }
                if(l.reference && r.reference && !(l.branch && r.branch)) {
                    const auto place=operand_place(l,r,target,options);
                    if(equal && place==MappedPlace::Same)mapped_places+=!reference_equal(*l.reference,*r.reference,options.criteria);
                    else if(!same_payload && place==MappedPlace::Named) {
                        row.causes.push_back(mapped_place_cause(*l.reference,*r.reference));
                        if(result.annotations.size()<256)result.annotations.push_back({"+"+hex(x.line.offset)+": "+row.causes.back()});
                    }
                }
                if (!equal && options.criteria.name && static_cast<std::uint32_t>(x.opcode) == ZYDIS_MNEMONIC_CALL && l.reference && r.reference && l.reference->addend
                    && !l.reference->no_name && !l.reference->local_target_offset && !l.reference->target_name.empty() && name_at(*l.reference).empty()
                    && toolchain_profile(options.toolchain).names == NameScheme::Watcom) {
                    row.causes.push_back("The original calls code that has no name in the mapping. "
                                         + place_text(l.reference->target_name.substr(0, 256), l.reference->addend)
                                         + " is only its distance from the nearest name before it");
                    if(result.annotations.size()<256)result.annotations.push_back({"+"+hex(x.line.offset)+": "+row.causes.back()});
                }
                if (!equal) {
                    if(l.branch && r.branch && !left_rows.contains(*l.branch) && !right_rows.contains(*r.branch))
                        if(const auto why=inner_byte_difference(*l.branch,*r.branch);!why.empty())row.causes.emplace_back(why);
                    if(l.own_call && r.own_call && !(l.reference && r.reference) && !left_rows.contains(*l.own_call) && !right_rows.contains(*r.own_call))
                        if(std::string why(inner_byte_difference(*l.own_call,*r.own_call));!why.empty()) {
                            why.replace(why.find("jump"),4,"call");
                            row.causes.push_back(std::move(why));
                        }
                    row.change = Change::Arguments;
                    const auto penalty = l.integer && !l.observed_destination && l.shape.starts_with(std::to_string(ZYDIS_OPERAND_TYPE_IMMEDIATE)) ? 1u : 5u;
                    result.penalty += penalty;
                    const bool name_diff = l.reference && r.reference && options.criteria.name
                        && (l.reference->target_name != r.reference->target_name || guard_reference(*l.reference, *r.reference));
                    row_names += name_diff;
                    auto unnamed = options.criteria; unnamed.name = false;
                    if (!name_diff || l.shape != r.shape || !reference_equal(*l.reference, *r.reference, unnamed))
                        row_instruction = true;
                    const bool cause=mapping_cause(l,r,options.criteria,options.toolchain);
                    const bool foreign=other_symbol(l,r,options.criteria) || other_module_static(l.reference,l.place,r.reference,options.criteria);
                    const bool observed_field=l.reference && l.reference->state==ReferenceState::Observed;
                    if(cause){++result.established_causes;row.causes.push_back(seh_mapping_cause(l,r,options.toolchain)
                        ? "Missing absolute reference to __except_list at fs:[0]; add and accept it in the native mapping"
                        : foreign ? other_symbol_cause(*r.reference)
                        : observed_field ? std::string(diff::observed_cause)
                        : needs_own_static(l.reference,r.reference) ? own_static_cause(*r.reference)
                        : "Arithmetic-compatible mapping reference differs; review required");}
                    else {
                        code_penalty+=penalty;
                        if (foreign) row.causes.push_back(other_symbol_cause(*r.reference));
                        else if (needs_own_static(l.reference, r.reference)) row.causes.push_back(own_static_cause(*r.reference));
                        if (!weak_contract_equal(l.reference, r.reference, options.criteria))
                            row.causes.push_back("Weak external contract differs");
                    }
                    mark_difference(*row.target,l,*row.base,r);
                    const auto masked=!result.masked?MaskedArgument{}:fully_masked?MaskedArgument{true,true}
                        :masked_argument(l,r,same_payload,differences,ignored,left_length==right_length);
                    if(!masked.all()) {
                        effective=Change::Arguments;effective_penalty+=penalty;
                        const bool effective_cause=cause || (result.masked && masked.shape && mapping_cause(l,r,options.criteria,options.toolchain,true));
                        if(!effective_cause)effective_code_penalty+=penalty;
                        else if(result.masked) {
                            ++result.masked->established_causes;
                            row.masked_causes.push_back(cause?(observed_field?std::string(diff::observed_cause)
                                    :needs_own_static(l.reference,r.reference)?own_static_cause(*r.reference)
                                    :"Arithmetic-compatible mapping reference differs; review required")
                                :"Mapping reference differs after excluding masked instruction-shape bytes; review required");
                        }
                    }
                    if(result.masked){masked_tokens(*row.target,l,masked);masked_tokens(*row.base,r,masked);}
                }
            }
            // Retain only decoded original-image destinations opposite an ordinary relocated operand.
            if (x.prefixes == y.prefixes && x.form == y.form && x.line.length == y.line.length)
                for (std::size_t i = 0; i < x.arguments.size(); ++i) {
                    const auto& l = x.arguments[i]; const auto& r = y.arguments[i];
                    if (l.shape != r.shape || !r.reference || r.reference->width != 4 || r.reference->assembled_branch
                        || (r.reference->type != 6 && r.reference->type != 20)
                        || r.reference->local_target_offset || r.reference->target_absolute_value
                        || r.reference->weak_target || l.numeric_decision || l.thread_relative || r.thread_relative
                        || (l.reference && (l.reference->state == ReferenceState::Rejected || l.reference->weak_target))) continue;
                    const auto offset = l.reference ? l.reference->offset
                        : x.line.offset + (r.reference->offset - y.line.offset);
                    if (offset + 4ull > target.bytes.size()) continue;
                    std::uint32_t value = 0;
                    for (unsigned n = 0; n < 4; ++n)
                        value |= std::to_integer<std::uint32_t>(target.bytes[offset + n]) << (8 * n);
                    std::optional<std::uint64_t> address;
                    if (l.reference && l.reference->type == 6) address = value;
                    else if ((l.reference && l.reference->type == 20) || l.observed_destination)
                        address = static_cast<std::uint32_t>(target.address + offset + 4 + std::int32_t(value));
                    else if (!l.reference && l.integer && !l.branch) address = static_cast<std::uint32_t>(*l.integer);
                    if (address) result.name_operands.push_back({offset, r.reference->offset, *address, result.row_count});
                }
            append_operand_links(x,y,target,result.operand_links);
            if (row.change == Change::Equal && row.target->length != row.base->length) {
                row.change = Change::Opcode; result.penalty += 5; code_penalty += 5;
            }
            if (row.change == Change::Equal && x.prefixes != y.prefixes) {
                row.change = Change::Opcode; result.penalty += 5; code_penalty += 5;
            }
            // Two encodings of one instruction are different output, however they read.
            if (row.change == Change::Equal && x.form != y.form) {
                row.change = Change::Opcode; result.penalty += 5; code_penalty += 5;
                row.encoding = bytes_text(x.form) + " against " + bytes_text(y.form);
                if (++other_encodings <= 16)
                    result.diagnostics.push_back("Same instruction, different encoding at +" + hex(row.target->offset)
                        + ": " + row.encoding);
            }
            if(effective==Change::Equal && (x.line.length!=y.line.length || x.prefixes!=y.prefixes || row.change!=Change::Equal)
                && !all_differences_masked()) {
                effective=Change::Opcode;effective_penalty+=5;effective_code_penalty+=5;
            }
        }
        const bool executable=(a&&left[*a].line.kind==Line::Kind::Code)||(b&&right[*b].line.kind==Line::Kind::Code);
        if(executable) {
            result.name_differences += row_names;
            if (row_instruction || row.change == Change::Replace || row.change == Change::Opcode
                || row.change == Change::TargetOnly || row.change == Change::BaseOnly)
                ++result.instruction_differences;
            code_statistics.penalty+=result.penalty-before_penalty;
            code_instruction_penalty+=code_penalty-before_code_penalty;
        }
        if(result.masked) {
            row.masked_change=effective;
            if(effective==Change::Equal && row.change!=Change::Equal) {
                for(auto* line:{&row.target,&row.base})if(*line)for(auto& token:(*line)->tokens)if(token.differs)token.masked=true;
            }
            auto& masked=*result.masked;
            masked.penalty+=effective_penalty;masked_code_penalty+=effective_code_penalty;
            if(executable){masked.code_statistics->penalty+=effective_penalty;masked_instruction_penalty+=effective_code_penalty;}
        }
        if(result.masked) {
            std::uint16_t differing=0,unknown=0;
            const auto full=byte_bits(0,std::max(left_length,right_length));
            if(row.change!=Change::Equal) {
                if(!a || !b)differing=full;
                else if(required_bits && *required_bits)differing=*required_bits;
                else unknown=full;
            }
            if(row.target) {
                padding_usage(target_usage,result.padding_target_excluded,target_padding_cursor,row.target->offset);
                target_usage.observe(row.target->offset,row.target->length,differing,unknown);
            }
            if(row.base) {
                padding_usage(base_usage,result.padding_base_excluded,base_padding_cursor,row.base->offset);
                base_usage.observe(row.base->offset,row.base->length,differing,unknown);
            }
        }
        if (result.rows.size() < options.row_limit) result.rows.push_back(std::move(row));
    }
    padding_usage(target_usage,result.padding_target_excluded,target_padding_cursor,UINT64_MAX);
    padding_usage(base_usage,result.padding_base_excluded,base_padding_cursor,UINT64_MAX);
    if(result.masked) {
        auto& masked=*result.masked;auto& code=*masked.code_statistics;
        code.maximum_penalty=code.target_instructions*100;code.penalty=std::min(code.penalty,code.maximum_penalty);
        code.strict_percent=code.maximum_penalty?100.0*(1.0-double(code.penalty)/code.maximum_penalty):0;
        code.code_only_percent=code.maximum_penalty?100.0*(1.0-double(std::min(masked_instruction_penalty,code.maximum_penalty))/code.maximum_penalty):0;
        masked.maximum_penalty=masked_target_records*100;masked.penalty=std::min(masked.penalty,masked.maximum_penalty);
        if(masked.maximum_penalty) {
            masked.strict_percent=100.0*(1.0-double(masked.penalty)/masked.maximum_penalty);
            masked.code_only_percent=100.0*(1.0-double(std::min(masked_code_penalty,masked.maximum_penalty))/masked.maximum_penalty);
        } else if(masked_base_records)masked.strict_percent=masked.code_only_percent=0;
    }
    code_statistics.maximum_penalty=code_statistics.target_instructions*100;
    code_statistics.penalty=std::min(code_statistics.penalty,code_statistics.maximum_penalty);
    code_statistics.strict_percent=code_statistics.maximum_penalty?100.0*(1.0-double(code_statistics.penalty)/code_statistics.maximum_penalty)
        :(code_statistics.base_instructions?0:100);
    code_statistics.code_only_percent=code_statistics.maximum_penalty?100.0*(1.0-double(std::min(code_instruction_penalty,code_statistics.maximum_penalty))/code_statistics.maximum_penalty)
        :(code_statistics.base_instructions?0:100);
    result.maximum_penalty = left.size() * 100;
    result.penalty = std::min(result.penalty, result.maximum_penalty);
    result.strict_percent = result.maximum_penalty ? 100.0 * (1.0 - double(result.penalty) / result.maximum_penalty)
        : (right.empty() ? 100 : 0);
    result.code_only_percent = result.maximum_penalty ? 100.0 * (1.0 - double(std::min(code_penalty, result.maximum_penalty)) / result.maximum_penalty)
        : (right.empty() ? 100 : 0);
    show_recorded_aliases(result, target);
    note_mapped_places(result, mapped_places);
    settle_unproved();
    finish_assessments();
    return result;
}
const Result& scored_result(const Result& result) noexcept { return result.policy?*result.policy:result; }
namespace {
bool padding_empty_score(const Result& result) noexcept {
    return result.padding_applied &&
        ((result.scored_data && !result.scored_data->compared_bytes) ||
         (!result.data_statistics && !result.maximum_penalty && !result.penalty && !result.row_count &&
          (!result.padding_target_excluded.empty() || !result.padding_base_excluded.empty())));
}
}
std::optional<double> strict_score(const Result& public_result,bool with_masks) noexcept {
    const auto& result=scored_result(public_result);
    if(with_masks && result.masked)return result.masked->strict_percent;
    if(padding_empty_score(result))return {};
    return result.strict_percent;
}
std::optional<double> code_only_score(const Result& public_result,bool with_masks) noexcept {
    const auto& result=scored_result(public_result);
    if(with_masks && result.masked)return result.masked->code_only_percent;
    if(padding_empty_score(result))return {};
    return result.code_only_percent;
}
namespace {
// Display only: each line takes the last source line starting at or before it.
void attach_source_lines(Result& result,const SymbolInput& target,const SymbolInput& base) {
    const auto attach=[](std::optional<Line>& line,const std::vector<SourceLine>& lines) {
        if(!line || lines.empty())return;
        const auto after=std::ranges::upper_bound(lines,line->offset,{},&SourceLine::offset);
        if(after!=lines.begin())line->source_line=std::prev(after)->line;
    };
    for(auto& row:result.rows){attach(row.target,target.source_lines);attach(row.base,base.source_lines);}
}
} // namespace
// The rebuilt object's tables aren't evidence about the original, whose own bytes have to show its tables.
static std::optional<SymbolInput> with_own_tables(const SymbolInput& target,const SymbolInput& base,const NativeTaskControl* control) {
    if(target.storage!=Storage::Code || base.storage!=Storage::Code || !target.storage_ranges.empty()
        || std::ranges::none_of(base.storage_ranges,[](const auto& range) { return range.kind==StorageRangeKind::Data; }))return {};
    auto ranges=storage_detail::inline_storage_from_bytes(target,control);
    if(!ranges)return {};
    auto copy=target;
    copy.storage_ranges=std::move(*ranges);
    // A table entry names an instruction here, as it does in the rebuilt object.
    for(auto& reference:copy.references) {
        const auto* range=storage_detail::storage_at(copy.storage_ranges,reference.offset);
        if(!range || range->kind!=StorageRangeKind::Data || reference.width!=4 || reference.offset+std::uint64_t(4)>copy.bytes.size())continue;
        std::uint64_t value=0;
        for(unsigned n=0;n<4;++n)value|=std::uint64_t(std::to_integer<unsigned>(copy.bytes[reference.offset+n]))<<(8*n);
        if(value>=copy.address && value-copy.address<copy.size)
            reference.local_target_offset=static_cast<std::uint32_t>(value-copy.address);
    }
    copy.annotations.push_back("Inline tables read from the original's own bytes");
    return copy;
}
namespace {
// A size neither side confirms on its own counts as confirmed when the sizes agree, every byte matches with masks
// off, and one side records its size: the original's recorded size against your object's guess, or the
// original's own end against your object's recorded size. A size taken from your object never confirms anything.
bool sizes_and_bytes_agree(const Result& result, const SymbolInput& target, const SymbolInput& base) noexcept
{
    if (result.extent_confirmed || !result.compared_to_end() || !target.size || target.size != base.size
        || target.cut_to_other_size || base.cut_to_other_size
        || !size_rule_applies(target.extent_source, base.extent_source))
        return false;
    if (result.data_statistics && result.data_statistics->bss_geometry)
        return target.storage == Storage::Bss && base.storage == Storage::Bss;
    if (result.data_statistics)
        return result.equal_bytes == result.compared_bytes && result.data_statistics->fields == result.data_statistics->equal_fields;
    return result.code_statistics && result.maximum_penalty && !result.penalty;
}
// This classification uses the physical comparison, before masks or padding can hide a difference.
void classify_unknown_size(Result& result, const SymbolInput& target, const SymbolInput& base)
{
    const auto original = extent_class(target.extent_source, ExtentSide::Original);
    // The object's own next symbol or section end bounds its bytes without confirming the original's size.
    // A supplied mapping, package envelope or record profile is not evidence from the object itself.
    const bool own_extent = base.extent_source == ExtentSource::Inferred ||
        (stated_extent(base.extent_source) && base.extent_source != ExtentSource::Mapping &&
         base.extent_source != ExtentSource::PackageMetadata && base.extent_source != ExtentSource::ProfileRecord);
    result.bytes_match_size_unknown = !result.extent_confirmed && result.extent_settled_by.empty() && result.complete &&
        original != ExtentClass::Stated && own_extent && result.placement_matches &&
        target.size && target.size == base.size &&
        !target.cut_to_other_size && !base.cut_to_other_size &&
        target.bytes.size() >= target.size && base.bytes.size() >= base.size && result.strict_percent == 100 &&
        (result.data_statistics ? !result.data_statistics->bss_geometry && result.compared_bytes == base.size &&
                                   result.equal_bytes == result.compared_bytes &&
                                  result.data_statistics->fields == result.data_statistics->equal_fields
                                : result.code_statistics && result.maximum_penalty && !result.penalty);
    if (result.bytes_match_size_unknown && result.data_statistics) result.data_statistics->state = DataState::BytesMatch;
}
void settle_extent(Result& result, const SymbolInput& target, const SymbolInput& base)
{
    result.extent_confirmed = true;
    result.extent_settled_by = "sizes-and-bytes";
    if (result.data_statistics) finish_data_statistics(result, target, base);
}
} // namespace
std::vector<OperandLink> aligned_operand_links(const SymbolInput& input, const SymbolInput& base,
    const CompareOptions& options, const NativeTaskControl* control)
{
    const auto own_tables=with_own_tables(input,base,control);
    const auto& target=own_tables?*own_tables:input;
    bool complete=true;std::vector<std::string> diagnostics;DecodeBudget budget;
    budget.target_size=target.size;budget.base_size=base.size;
    auto left=decode(target,options,complete,budget,diagnostics,control),right=decode(base,options,complete,budget,diagnostics,control);
    Aligner aligner{left,right,control,options.alignment_cells};aligner.run();coalesce_alignment(aligner);
    std::vector<OperandLink> links;
    for(const auto& [a,b]:aligner.pairs) {
        detail::task_checkpoint(control);
        if(a&&b&&left[*a].opcode==right[*b].opcode&&left[*a].arguments.size()==right[*b].arguments.size())
            append_operand_links(left[*a],right[*b],target,links);
    }
    return links;
}
std::string annotation_text(const ComparisonAnnotation& annotation)
{
    switch (annotation.side) {
    case ComparisonAnnotation::Side::Original: return "Target: " + annotation.message;
    case ComparisonAnnotation::Side::Object: return "Base: " + annotation.message;
    case ComparisonAnnotation::Side::Neither: return annotation.message;
    }
    return annotation.message;
}

static Result compare_prepared(const SymbolInput& target,const SymbolInput& base,CompareOptions options,const NativeTaskControl* control) {
    (void)padding_policy_name(options.padding);
    auto physical=compare_core(target,base,options,control,false);
    if(!physical.unnamed_links.empty()) {
        std::set<std::pair<std::uint32_t,std::uint32_t>> items;
        for(const auto& link:physical.unnamed_links)items.emplace(link.section,link.offset);
        physical.annotations.push_back({std::to_string(items.size())+(items.size()==1?" constant without a name matches":" constants without names match")
            +" by contents"});
        physical.annotations.push_back({std::string(unchecked_order_note)});
    }
    attach_source_lines(physical,target,base);
    // Every byte, padding included, has to match, so a result that leaves padding out follows this one.
    const bool settled=sizes_and_bytes_agree(physical,target,base);
    if(settled)settle_extent(physical,target,base);
    classify_unknown_size(physical,target,base);
    const auto data_lead=[](const SymbolInput& input) { return input.lead && input.storage!=Storage::Code; };
    if(!data_lead(target) && !data_lead(base) && options.padding!=PaddingPolicy::Objdiff && physical.padding &&
       (physical.padding->target.probable_zero_tail || !physical.padding->target.established.empty() ||
        !physical.padding->base.established.empty())) {
        auto logical=compare_core(target,base,std::move(options),control,true);
        attach_source_lines(logical,target,base);
        if(settled && logical.compared_to_end() && !logical.extent_confirmed)settle_extent(logical,target,base);
        if(!physical.complete && logical.complete) {
            logical.complete=false;
            logical.diagnostics.insert(logical.diagnostics.end(),physical.diagnostics.begin(),physical.diagnostics.end());
        }
        logical.bytes_match_size_unknown = physical.bytes_match_size_unknown && logical.complete && !logical.extent_confirmed;
        if (logical.bytes_match_size_unknown && logical.data_statistics) logical.data_statistics->state = DataState::BytesMatch;
        physical.policy=std::make_shared<const Result>(std::move(logical));
    }
    return physical;
}
Result compare(const SymbolInput& input,const SymbolInput& base,CompareOptions options,const NativeTaskControl* control) {
    const auto own_tables=with_own_tables(input,base,control);
    return compare_prepared(own_tables?*own_tables:input,base,std::move(options),control);
}
Result storage_detail::compare_with_target_layout(SymbolInput& target, const SymbolInput& base, CompareOptions options,
                                                  const NativeTaskControl* control)
{
    if (auto recovered = with_own_tables(target, base, control))
        target = std::move(*recovered);
    return compare_prepared(target, base, std::move(options), control);
}
} // namespace diffzilla::diff
