#include "diff_weak_validation.hpp"
#include "weak_compiler_bytes.hpp"
#include "export_bytes.hpp"
#include "diffzilla/diff_literals.hpp"
#include "diffzilla/metadata.hpp"
#include <algorithm>
#include <map>
#include <set>
namespace diffzilla::diff
{
namespace
{
void need(bool yes, std::string_view why)
{
    if (!yes)
        throw ValidationError("Weak record: " + std::string(why));
}
template <class T> const T& get(const ProjectRecords<T>& rows, std::string_view id)
{
    if (rows.has_id_index()) {
        if (const auto* r = rows.find_id(id))
            return *r;
    } else {
        const auto at = std::ranges::find(rows, id, &T::id);
        if (at != rows.end())
            return *at;
    }
    throw ValidationError("Weak record: missing mapping dependency: " + std::string(id));
}
std::uint32_t word(std::span<const std::byte> bytes, std::size_t at, unsigned width)
{
    need(at <= bytes.size() && width <= bytes.size() - at, "The COFF field extends beyond your object");
    std::uint32_t value = 0;
    for (unsigned n = 0; n < width; ++n)
        value |= std::to_integer<std::uint32_t>(bytes[at + n]) << (8 * n);
    return value;
}
} // namespace
WeakRecordCapture capture_weak_record(const Object& object, std::size_t index, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    need(index < object.symbols().size(), "The weak primary index is outside your object's symbol table");
    const auto& primary = object.symbols()[index];
    need(primary.weak && primary.storage_class == 105, "rebuilt field does not target a real COFF weak primary");
    need(primary.weak->fallback < object.symbols().size(), "The weak fallback index is outside your object's symbol table");
    const auto& fallback = object.symbols()[primary.weak->fallback];
    need(!fallback.weak && fallback.storage_class == 2 &&
             (fallback.location == Location::Defined || fallback.location == Location::Undefined),
         "nested, local, common, ABS or nonordinary weak fallback cannot be projected");
    need(!fallback.section || object.sections()[*fallback.section].storage != Storage::Metadata,
         "metadata-section fallback cannot be projected");
    const auto bytes = object.raw_bytes();
    const auto record = object.symbol_record_bytes();
    // The mapping cites the COFF record it was taken from, and an OMF object has none.
    need(record, "Weak externals of an OMF object cannot be recorded in the mapping yet");
    const auto at = std::uint64_t(object.symbol_table_offset()) + std::uint64_t(primary.raw_index) * record;
    need(at <= bytes.size() && 2 * record <= bytes.size() - at, "The weak auxiliary record is incomplete");
    need(word(bytes, static_cast<std::size_t>(at) + record - 1, 1) == 1, "weak auxiliary count is unsupported");
    for (std::size_t n = record + 8; n < 2 * record; ++n)
        need(bytes[static_cast<std::size_t>(at) + n] == std::byte{0}, "weak auxiliary has unmodelled reserved bytes");
    need(!primary.name.empty() && primary.name.size() <= 4096, "weak linkage name exceeds metadata bounds");
    validate_metadata_text(primary.name);
    need(parse_real_literal_name(primary.name).status == RealNameStatus::Ordinary,
         "value-named weak primary requires link-context value information");
    std::size_t same = 0;
    for (const auto& symbol : object.symbols()) {
        detail::task_checkpoint(control);
        same += symbol.weak && symbol.name == primary.name;
    }
    need(same == 1, "duplicate raw weak primary name is not representable as one saved unit declaration");
    return {index, primary.weak->fallback, at};
}
MappedWeakFallback capture_weak_fallback(const ProjectReadView& model, const PeImage& image, const Object& object,
                                         const WeakRecordCapture& captured, std::string_view id,
                                         const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    need(!id.empty(), "requires a mapped fallback ID");
    need(captured.primary < object.symbols().size() && captured.fallback < object.symbols().size(),
         "The weak record indices are outside your object");
    const auto& raw = object.symbols()[captured.fallback];
    const auto members = model.fold_members();
    const bool member = members.has_id_index() ? members.find_id(id) != nullptr
                                               : std::ranges::find(members, id, &FoldMember::id) != members.end();
    MappedWeakFallback result;
    const ProjectSymbol* symbol = nullptr;
    if (member) {
        const auto& m = get(members, id);
        const auto& group = get(model.fold_groups(), m.group_id);
        need(m.binding == SymbolBinding::External, "fallback member must have external binding");
        result = {WeakFallbackKind::Member, m.name, group.start};
    } else {
        symbol = &get(model.symbols(), id);
        need(symbol->binding == SymbolBinding::External && symbol->rva && !symbol->absolute_value,
             "fallback must be a matching external image symbol or logical member");
        result = {WeakFallbackKind::Symbol, symbol->name, *symbol->rva};
    }
    need(result.name == raw.name,
         "The selected fallback has a different linkage name from your object's fallback. Review the fallback ID in the mapping");
    const auto literal = parse_real_literal_name(result.name);
    need(literal.status != RealNameStatus::Unsupported,
         "unsupported compiler literal name; value identity requires review");
    if (literal.status == RealNameStatus::Value) {
        need(symbol && !symbol->lead && symbol->kind == SymbolKind::Data && (!symbol->size || *symbol->size >= literal.width),
             "compiler literal fallback has incompatible storage or extent");
        if (!symbol->contribution_id.empty()) {
            const auto& owner = get(model.contributions(), symbol->contribution_id);
            need(owner.kind != SectionKind::Bss, "compiler literal fallback needs initialized storage");
            need(result.rva.value >= owner.rva.value &&
                     std::uint64_t(result.rva.value) + literal.width <= std::uint64_t(owner.rva.value) + owner.size,
                 "compiler literal fallback exceeds its declared owner");
        }
        need(image.file_offset(result.rva, literal.width).has_value(),
             "compiler literal fallback lacks complete initialized value information");
        const auto context = detail::capture_weak_context(model, image, {}, 128u * 1024 * 1024, control);
        need(std::ranges::equal(detail::export_bytes(image, context.bytes, result.rva, literal.width, control), literal.bytes()),
             context.bytes ? "compiler literal fallback name does not match compiler stored bytes"
                           : "compiler literal fallback name does not match original stored bytes");
        Listing listing(model, &image);
        ReferenceQuery query;
        query.mode = ReferenceQueryMode::SourceFieldsTouching;
        query.begin = result.rva;
        query.end = std::uint64_t(result.rva.value) + literal.width;
        const auto handle = listing.query_references(query);
        need(handle.total() <= 128, "compiler literal fallback has excessive competing fields");
        const auto page = listing.reference_page(handle, 0, 128);
        need(std::ranges::none_of(page.entries,
                                  [](const auto& r) { return r.reference.state == diffzilla::ReferenceState::Accepted; }),
             "compiler literal fallback contains a symbolic field");
        if (raw.section) {
            const auto& section = object.sections()[*raw.section];
            const auto bytes = object.bytes(section);
            need(raw.value <= bytes.size() && literal.width <= bytes.size() - raw.value,
                 "recorded compiler literal fallback lacks initialized bytes");
            need(std::ranges::equal(bytes.subspan(raw.value, literal.width), literal.bytes()),
                 "recorded compiler literal name does not match stored bytes");
            for (const auto& field : section.relocations) {
                detail::task_checkpoint(control);
                if (!field.raw_type)
                    continue;
                need((field.width && std::uint64_t(field.offset) + field.width <= raw.value) ||
                         field.offset >= std::uint64_t(raw.value) + literal.width,
                     "recorded compiler literal contains a symbolic field");
            }
        }
    }
    return result;
}
// A shared declaration update must also respect the effective logical choice
// on every affected existing projection, including member defaults/overrides.
void validate_weak_declaration_choices(const ProjectReadView& model, const detail::WeakDecisionIndex& decisions,
                                       const WeakExternalDeclaration& d, const NativeTaskControl* control)
{
    const auto& weak = decisions.model();
    std::size_t work = 0;
    const auto step = [&] {
        detail::task_checkpoint(control);
        need(++work <= 4000000, "shared-context work limit exceeded");
    };
    std::map<std::string_view, std::vector<const FoldReferenceChoice*>> choices;
    for (const auto& c : model.fold_choices()) {
        step();
        if (c.unit_id == d.unit_id)
            choices[c.reference_id].push_back(&c);
    }
    std::map<std::string_view, const FoldEmission*> emissions;
    std::map<std::string_view, std::vector<const FoldEmission*>> members;
    for (const auto& e : model.fold_emissions()) {
        step();
        if (e.enabled && e.unit_id == d.unit_id) {
            emissions.emplace(e.id, &e);
            members[e.member_id].push_back(&e);
        }
    }
    const auto rank = [](FoldSourceContext context, std::string_view id, const FoldEmission* e) {
        if (!e)
            return context == FoldSourceContext::Canonical ? 0 : -1;
        if (context == FoldSourceContext::Emission && id == e->id)
            return 2;
        if (context == FoldSourceContext::Member && id == e->member_id)
            return 1;
        return -1;
    };
    std::set<std::pair<std::string_view, std::string_view>> checked;
    const auto check = [&](const WeakReferenceProjection& p, const FoldEmission* e) {
        if (!checked.emplace(p.reference_id, e ? std::string_view(e->id) : std::string_view{}).second)
            return;
        step();
        const auto* effective = decisions.select(d.unit_kind, d.unit_id, p.reference_id, e).weak;
        if (!effective || effective->declaration_id != d.id)
            return;
        const FoldReferenceChoice* choice = nullptr;
        int priority = -1;
        if (const auto at = choices.find(p.reference_id); at != choices.end())
            for (const auto* c : at->second) {
                step();
                const int r = rank(c->context, c->source_id, e);
                if (r > priority) {
                    choice = c;
                    priority = r;
                }
            }
        need(!choice || (d.fallback_kind == WeakFallbackKind::Member && choice->target_member_id == d.fallback_id),
             "shared declaration conflicts with an effective folded target choice");
    };
    for (const auto& p : weak.projections)
        if (p.declaration_id == d.id) {
            step();
            if (p.context == FoldSourceContext::Canonical)
                check(p, nullptr);
            else if (p.context == FoldSourceContext::Emission) {
                if (const auto e = emissions.find(p.source_id); e != emissions.end())
                    check(p, e->second);
            } else if (const auto at = members.find(p.source_id); at != members.end())
                for (const auto* e : at->second) {
                    step();
                    check(p, e);
                }
        }
}

} // namespace diffzilla::diff
