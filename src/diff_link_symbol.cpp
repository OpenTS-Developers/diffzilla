#include "diff_shared_input_limit.hpp"
#include "diffzilla/diff_link_symbol.hpp"
#include "diff_link_symbol_retained.hpp"
#include "diff_object_data.hpp"
#include "diffzilla/diff_literals.hpp"
#include <algorithm>
#include <map>
#include <set>
namespace diffzilla::diff
{
namespace
{
void need(bool v, const char* message)
{
    if (!v)
        throw ValidationError(std::string("Linked symbol: ") + message);
}
void limit(bool v, const char* message)
{
    if (!v)
        throw ExportLimitError(std::string("Linked symbol: ") + message);
}
std::uint32_t word(std::span<const std::byte> bytes)
{
    std::uint32_t out = 0;
    for (unsigned n = 0; n != 4; ++n)
        out |= std::to_integer<std::uint32_t>(bytes[n]) << (n * 8);
    return out;
}
} // namespace
static LinkedSymbolCapture read_linked_symbol_impl(const LinkObjectEvidence& public_evidence,
                                                   const PeImage& public_image, std::size_t index,
                                                   std::size_t symbol_index, LinkSymbolLimits bounds,
                                                   const NativeTaskControl* control, const Object* type_prototype,
                                                   bool already_sealed, std::optional<std::size_t> origin_count, std::uint32_t lead)
{
    detail::task_checkpoint(control);
    need(bounds.retained_bytes && bounds.initialized_bytes &&
             bounds.initialized_bytes <= 64 * 1024 * 1024 && bounds.fields && bounds.fields <= 100000,
         "invalid limits");
    need(public_evidence.image_sha256 == public_image.sha256(), "link records belong to another image");
    need(index < public_evidence.objects.size(), "input index is out of range");
    const auto& selected = public_evidence.objects[index];
    const Object prototype = type_prototype ? *type_prototype : selected.input.object;
    need(prototype.sha256() == selected.input.object.sha256(), "type prototype belongs to another raw object");
    need(symbol_index < selected.input.object.symbols().size(), "symbol index is out of range");
    const auto& initial_symbol = selected.input.object.symbols()[symbol_index];
    // A label can stand for what links found: an exception cleanup has no other name.
    need(!initial_symbol.section_symbol && (!initial_symbol.marker() || initial_symbol.storage_class == 6) &&
             (initial_symbol.location == Location::Defined || initial_symbol.location == Location::Common),
         "requires a defined or common symbol");
    if (initial_symbol.section) {
        need(*initial_symbol.section < selected.sections.size(), "section placement is missing");
        const auto& section = selected.input.object.sections()[*initial_symbol.section];
        need(section.storage != Storage::Metadata, "metadata is not a linked symbol");
        need(initial_symbol.value <= section.size, "symbol starts outside its section");
        limit(section.relocations.size() <= bounds.fields, "section field limit exceeded");
        if (section.storage != Storage::Bss)
            limit(initial_symbol.size.value_or(section.size - initial_symbol.value) + lead <= bounds.initialized_bytes,
                  "initialized symbol admission limit exceeded");
    }
    // Charge image ownership, selected placement copies and the reader's bounded
    // byte/reference/type/control-flow work before making any owning copy.
    auto memory = 2ull * public_image.bytes().size() + public_evidence.map.retained_bytes() +
                  selected.input.object.retained_bytes() + prototype.retained_bytes() +
                  selected.sections.size() * 512ull + selected.fields.size() * 512ull +
                  selected.input.map_lines.size() * 64ull + selected.input.id.size() * 4ull +
                  selected.input.map_object.size() * 4ull + 4ull * 64 * 1024 * 1024;
    limit(memory <= bounds.retained_bytes, "The input exceeded its read limit");
    if (!already_sealed) {
        // Count shared proof owners once; pointer identity is allocation identity only.
        std::set<const std::string*> proof_owners;
        for (const auto& f : selected.fields) {
            detail::task_checkpoint(control);
            if (f.thunk && proof_owners.insert(&f.thunk->image_sha256()).second) {
                limit(f.thunk->retained_bytes() <= bounds.retained_bytes - memory, "Reading link thunks exceeded the memory limit" DIFFZILLA_SHARED_INPUT_LIMIT);
                memory += f.thunk->retained_bytes();
            }
        }
    }
    std::size_t unscoped_origins = origin_count.value_or(0);
    if (!origin_count)
        for (const auto& input : public_evidence.objects) {
            detail::task_checkpoint(control);
            if (input.input.map_object == selected.input.map_object && input.input.map_lines.empty())
                ++unscoped_origins;
        }
    const LinkMap map = public_evidence.map;
    std::optional<LinkObjectPlacement> owned_placement;
    std::optional<PeImage> owned_image;
    if (!already_sealed) {
        owned_placement.emplace(selected);
        owned_image.emplace(public_image);
    }
    const auto& placed = already_sealed ? selected : *owned_placement;
    const auto& image = already_sealed ? public_image : *owned_image;
    detail::task_progress(control, "linked-symbol-sealed", 0, 1);
    const auto& object = prototype;
    const auto& symbol = object.symbols()[symbol_index];
    LinkedSymbolCapture out;
    out.input_id = placed.input.id;
    out.object_sha256 = object.sha256();
    out.map_sha256 = map.sha256();
    out.image_sha256 = image.sha256();
    out.object_index = index;
    out.symbol_index = symbol_index;
    SymbolInput target_geometry;
    target_geometry.lead = lead;
    out.input = read_paired_rebuilt_symbol(object, symbol_index, target_geometry, control);
    auto& input = out.input;
    limit(input.storage == Storage::Bss || input.size <= bounds.initialized_bytes, "initialized symbol limit exceeded");
    const auto problem = [&](std::string text) {
        if (input.diagnostics.size() < 256)
            input.diagnostics.push_back(std::move(text));
    };
    if (symbol.section) {
        const auto& p = placed.sections[*symbol.section];
        if (p.rva && p.state != LinkSectionState::Ambiguous &&
            std::uint64_t{*p.rva} + symbol.value < image.image_size())
            out.rva = *p.rva + symbol.value;
    } else {
        // A common record supplies a declaration size, not the size finally
        // allocated by the linker. It must never establish a final BSS extent.
        input.extent_source = ExtentSource::Inferred;
        problem("Common declaration size does not confirm the final linked allocation extent");
        std::size_t matches = 0;
        for (const auto& s : map.symbols()) {
            detail::task_checkpoint(control);
            if (s.local || !s.address.segment || s.name != symbol.name || s.object != placed.input.map_object)
                continue;
            if (!placed.input.map_lines.empty() &&
                std::ranges::find(placed.input.map_lines, s.line) == placed.input.map_lines.end())
                continue;
            if (placed.input.map_lines.empty() && unscoped_origins != 1)
                continue;
            ++matches;
            if (s.value >= image.image_base() && s.value - image.image_base() < image.image_size())
                out.rva = s.value - image.image_base();
        }
        if (matches != 1)
            out.rva.reset();
    }
    if (!out.rva) {
        input.bytes.clear();
        input.references.clear();
        input.storage_ranges.clear();
        input.unreachable_filler.clear();
        problem("Linked symbol placement is unavailable or ambiguous");
        return out;
    }
    need(*out.rva >= lead, "symbol prefix precedes the linked image");
    const auto byte_rva = *out.rva - lead;
    input.address = std::uint64_t{image.image_base()} + byte_rva;
    need(input.address <= UINT32_MAX, "symbol VA exceeds PE32");
    if (input.storage == Storage::Bss) {
        bool geometry = false, zero = true;
        for (const auto& s : image.sections()) {
            detail::task_checkpoint(control);
            if (*out.rva < s.rva ||
                std::uint64_t{*out.rva} + input.size > std::uint64_t{s.rva} + std::max(s.raw_size, s.virtual_size))
                continue;
            geometry = true;
            const auto end = std::min(std::uint64_t{*out.rva} + input.size, std::uint64_t{s.rva} + s.raw_size);
            for (std::uint64_t at = *out.rva; at < end; ++at) {
                if (!(at & 65535))
                    detail::task_checkpoint(control);
                if (image.bytes()[s.raw_offset + static_cast<std::size_t>(at - s.rva)] != std::byte{})
                    zero = false;
            }
            break;
        }
        out.payload_available = geometry && zero;
        if (!out.payload_available)
            problem("Linked BSS declaration has missing geometry or nonzero initialized backing");
        if (symbol.section && placed.sections[*symbol.section].field_count) {
            out.unavailable_fields = placed.sections[*symbol.section].field_count;
            problem("Linked BSS has unsupported relocation fields");
        }
        input.references.clear();
        return out;
    }
    out.file_offset = image.file_offset(Rva{byte_rva}, input.size);
    if (!out.file_offset) {
        input.bytes.clear();
        input.references.clear();
        input.storage_ranges.clear();
        input.unreachable_filler.clear();
        problem("Linked symbol lacks complete initialized backing");
        return out;
    }
    out.payload_available = true;
    const auto actual = image.bytes().subspan(*out.file_offset, static_cast<std::size_t>(input.size));
    const auto& section = object.sections()[*symbol.section];
    const auto& placement = placed.sections[*symbol.section];
    need(placement.field_begin <= placed.fields.size() &&
             placement.field_count <= placed.fields.size() - placement.field_begin,
         "invalid placement field range");
    std::map<std::uint32_t, const LinkFieldProjection*> verified;
    std::vector<std::pair<std::uint64_t, std::uint64_t>> spans;
    for (std::size_t n = placement.field_begin; n < placement.field_begin + placement.field_count; ++n) {
        detail::task_checkpoint(control);
        const auto& f = placed.fields[n];
        need(f.section == *symbol.section && f.relocation < section.relocations.size(), "invalid field placement");
        const auto& raw = section.relocations[f.relocation];
        const auto first = std::uint64_t{raw.offset}, last = first + std::max<unsigned>(raw.width, 1);
        const auto begin = std::uint64_t{symbol.value - lead}, end = begin + input.size;
        if (!raw.raw_type || first >= end || last <= begin)
            continue;
        if (raw.width)
            spans.emplace_back(first > begin ? first - begin : 0, std::min(last, end) - begin);
        const bool fits = first >= begin && raw.width == 4 && last <= end;
        const auto offset = first >= begin ? first - begin : 0;
        std::optional<std::uint32_t> expression;
        if (f.target_value && f.source_rva) {
            const auto sum = std::uint64_t(*f.target_value) + static_cast<std::uint32_t>(raw.addend);
            expression =
                static_cast<std::uint32_t>(raw.raw_type == 20 ? sum - image.image_base() - *f.source_rva - 4 : sum);
        }
        const bool direct = f.state == LinkFieldState::Matched && f.expected && f.actual && expression == f.expected &&
                            *f.expected == *f.actual;
        bool redirected = false;
        if (f.state == LinkFieldState::ThunkEquivalent && f.thunk && f.thunk->equivalent() && !f.thunk_named_conflict &&
            !raw.addend && f.target_value && f.actual && f.source_rva && expression == f.expected &&
            f.thunk->image_sha256() == image.sha256()) {
            const auto actual_va =
                raw.raw_type == 20
                    ? static_cast<std::uint32_t>(std::uint64_t{image.image_base()} + *f.source_rva + 4 + *f.actual)
                    : *f.actual;
            redirected = actual_va >= image.image_base() && *f.target_value >= image.image_base() &&
                         f.thunk->actual().start_rva == actual_va - image.image_base() &&
                         f.thunk->expected().start_rva == *f.target_value - image.image_base();
        }
        if (fits && (direct || redirected) && raw.executable() && f.target_value && f.actual && f.expected &&
            f.source_rva == std::uint64_t{*out.rva} + offset &&
            f.file_offset == std::uint64_t{*out.file_offset} + offset &&
            *f.actual == word(actual.subspan(static_cast<std::size_t>(offset), 4))) {
            need(verified.emplace(static_cast<std::uint32_t>(offset), &f).second, "duplicate verified field");
            ++out.verified_fields;
            if (redirected)
                ++out.thunk_fields;
        } else
            ++out.unavailable_fields;
    }
    std::ranges::sort(spans);
    std::size_t span = 0;
    for (std::size_t n = 0; n < input.bytes.size(); ++n) {
        if (!(n & 65535))
            detail::task_checkpoint(control);
        while (span < spans.size() && spans[span].second <= n)
            ++span;
        if (span < spans.size() && spans[span].first <= n)
            continue;
        if (input.bytes[n] == actual[n])
            ++out.literal_equal;
        else
            ++out.literal_different;
    }
    input.bytes.assign(actual.begin(), actual.end());
    // A call or jump read as the symbol it lands on has no linker field to verify, so it is removed below with its note.
    if (const auto branches = std::ranges::count_if(input.references, [](const Reference& r) { return r.assembled_branch; }))
        std::erase(input.annotations, assembled_branch_note(static_cast<std::size_t>(branches)));
    std::erase_if(input.references, [&](Reference& r) {
        const auto at = verified.find(r.offset);
        if (r.assembled_branch || at == verified.end())
            return true;
        const auto& f = *at->second;
        r.target_address.reset();
        r.target_value_hash.reset();
        if (f.target_source == LinkTargetSource::ProvidedAbsolute) {
            // The link bound this undefined external to another input's absolute
            // definition (VC5/VC6 __except_list in the CRT), so the linked field is
            // that absolute value; it is compared by value like a COFF absolute.
            r.target_absolute_value = f.target_value;
            r.coff_target_location = Location::Absolute;
            r.coff_undefined_external = false;
        }
        const auto literal = parse_real_literal_name(r.target_name);
        if (literal.status == RealNameStatus::Value && *f.target_value >= image.image_base()) {
            const auto rva = *f.target_value - image.image_base();
            if (const auto file = image.file_offset(Rva{rva}, literal.width))
                r.target_value_hash = sha256(image.bytes().subspan(*file, literal.width));
            else
                problem("Referenced linked value-named literal lacks initialized backing");
        }
        return false;
    });
    if (out.unavailable_fields)
        problem("Unverified linked relocation fields are still numeric: " + std::to_string(out.unavailable_fields));
    if (out.literal_different)
        problem("Linked literal bytes differ from the object that was read; transformed layout/extent is unconfirmed");
    if (out.unavailable_fields || out.literal_different) {
        input.storage_ranges.clear();
        input.unreachable_filler.clear();
        input.extent_source = ExtentSource::Inferred;
    }
    if (out.thunk_fields)
        input.annotations.push_back("Verified code-entry thunk aliases: " + std::to_string(out.thunk_fields));
    input.annotations.push_back("Actual linked-image bytes; verified symbolic fields: " +
                                std::to_string(out.verified_fields));
    detail::task_progress(control, "linked-symbol-complete", 1, 1);
    return out;
}

LinkedSymbolCapture read_linked_symbol(const LinkObjectEvidence& evidence, const PeImage& image, std::size_t input,
                                       std::size_t symbol, LinkSymbolLimits limits, const NativeTaskControl* control,
                                       const Object* prototype, std::uint32_t lead)
{
    return read_linked_symbol_impl(evidence, image, input, symbol, limits, control, prototype, false, {}, lead);
}
LinkedSymbolCapture link_detail::read_retained_symbol(const LinkObjectEvidence& evidence, const PeImage& image,
                                                      std::size_t input, std::size_t symbol, std::size_t origins,
                                                      const Object* prototype, const NativeTaskControl* control, std::uint32_t lead)
{
    return read_linked_symbol_impl(evidence, image, input, symbol, {}, control, prototype, true, origins, lead);
}
} // namespace diffzilla::diff
