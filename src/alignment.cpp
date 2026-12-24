#include "diffzilla/alignment.hpp"
#include "diffzilla/diff.hpp"
#include "diffzilla/seed.hpp"
#include "data_view.hpp"
#include "json.hpp"
#include "source_classification.hpp"
#include "x86_decoder.hpp"
#include <Zydis/Zydis.h>
#include <algorithm>
#include <bit>
#include <map>
#include <set>
#include <sstream>

namespace diffzilla
{
namespace
{
CsvDocument& table(Project& project, std::string_view prefix, std::string path, std::vector<std::string> header)
{
    for (auto& document : project.extra_tables)
        if (document.path.starts_with(prefix))
            return document;
    project.extra_tables.push_back({std::move(path), std::move(header), {}});
    return project.extra_tables.back();
}
constexpr std::uint32_t maximum_alignment = 8192; // The largest COFF section alignment.

// An instruction with no architectural effect (4.15).
bool no_effect(const ZydisDecodedInstruction& ins, const ZydisDecodedOperand* operands)
{
    if (ins.mnemonic == ZYDIS_MNEMONIC_NOP) return true;
    if (ins.operand_count_visible != 2) return false;
    const auto& a = operands[0];
    const auto& b = operands[1];
    if (a.type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
    // mov/xchg of a register with itself writes back the same value and no flags.
    if ((ins.mnemonic == ZYDIS_MNEMONIC_MOV || ins.mnemonic == ZYDIS_MNEMONIC_XCHG) &&
        b.type == ZYDIS_OPERAND_TYPE_REGISTER)
        return a.reg.value == b.reg.value;
    if (ins.mnemonic == ZYDIS_MNEMONIC_LEA && b.type == ZYDIS_OPERAND_TYPE_MEMORY)
        return b.mem.base == a.reg.value && b.mem.index == ZYDIS_REGISTER_NONE &&
               (!b.mem.disp.has_displacement || b.mem.disp.value == 0) && ins.operand_width == 32;
    return false;
}
std::string fill_kind(std::span<const std::byte> bytes)
{
    if (bytes.empty()) return "none";
    if (std::ranges::all_of(bytes, [](std::byte b) { return b == std::byte{0}; })) return "zero";
    if (std::ranges::all_of(bytes, [](std::byte b) { return b == std::byte{0xcc}; })) return "int3";
    return code_filler(bytes) ? "filler" : "other";
}
std::uint32_t upper_bound(std::uint32_t start)
{
    if (!start) return maximum_alignment;
    return std::min<std::uint32_t>(maximum_alignment, start & (~start + 1));
}
} // namespace

bool code_filler(std::span<const std::byte> bytes)
{
    auto decoder = detail::code_decoder();
    for (std::size_t at = 0; at < bytes.size();) {
        ZydisDecodedInstruction ins;
        ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, bytes.data() + at, bytes.size() - at, &ins, operands)) ||
            !no_effect(ins, operands))
            return false;
        at += ins.length;
    }
    return !bytes.empty();
}

std::string_view alignment_status(AlignmentStatus status) noexcept
{
    switch (status) {
    case AlignmentStatus::Proposed: return "proposed";
    case AlignmentStatus::Current: return "current";
    case AlignmentStatus::Interval: return "interval";
    case AlignmentStatus::Conflict: return "conflict";
    case AlignmentStatus::Unexplained: return "unexplained";
    case AlignmentStatus::ProofBound: return "proof-bound";
    }
    return "interval";
}

std::set<StableId> proof_allocations(const Project& project, const PeImage& image, const NativeTaskControl* control)
{
    // Proofs report dependency references, so their source and target
    // allocations, and every proof root's own allocation, are bound.
    std::map<std::string_view, const ProjectSymbol*> symbols_by_id;
    for (const auto& s : project.symbols) symbols_by_id.emplace(s.id, &s);
    std::map<std::string_view, const ProjectReference*> references_by_id;
    for (const auto& r : project.references) references_by_id.emplace(r.id, &r);
    std::set<StableId> bound;
    const auto bind_symbol = [&](std::string_view id) {
        if (const auto at = symbols_by_id.find(id); at != symbols_by_id.end() && !at->second->contribution_id.empty())
            bound.insert(at->second->contribution_id);
    };
    const auto bind_references = [&](const std::set<StableId>& ids) {
        for (const auto& id : ids)
            if (const auto at = references_by_id.find(id); at != references_by_id.end()) {
                bound.insert(at->second->contribution_id);
                const auto& target = at->second->target_id;
                if (target.starts_with("anchor:")) bound.insert(target.substr(7));
                else bind_symbol(target);
            }
    };
    if (project.required_features.contains("ordinary-data-view")) {
        std::set<StableId> views; // Each capture requires its own empty output.
        (void)detail::ordinary_data_views(project, &image, control, &views);
        bind_references(views);
    }
    if (project.required_features.contains("reference-source-classification")) {
        std::set<StableId> classified;
        (void)detail::reference_source_classifications(project, &image, control, &classified);
        bind_references(classified);
    }
    for (const auto& document : project.extra_tables) {
        if (!document.path.starts_with("evidence/")) continue;
        for (const auto& row : document.rows) {
            detail::task_checkpoint(control);
            if (row.size() == 6 && (row[1].starts_with("ordinary-data-view-v") ||
                                    row[1].starts_with("reference-source-classification-v"))) {
                bind_symbol(row[2]);
                if (const auto at = references_by_id.find(row[2]); at != references_by_id.end())
                    bound.insert(at->second->contribution_id);
                continue;
            }
            if (row.size() != 6 || (row[1] != "function-owned-switch-storage-v2" &&
                                    row[1] != "function-owned-comparison-storage-v1"))
                continue;
            const auto j = nlohmann::json::parse(row[5], nullptr, false);
            if (!j.is_object() || !j.contains("owner_rva") || !j.contains("storage_end")) continue;
            const auto number = [](const nlohmann::json& v) -> std::uint64_t {
                try {
                    return v.is_string() ? std::stoull(v.get<std::string>(), nullptr, 0) : v.get<std::uint64_t>();
                } catch (const std::exception&) {
                    throw ValidationError("The storage record has a nonnumeric owner or end address: " + v.dump());
                }
            };
            const auto start = number(j["owner_rva"]), end = number(j["storage_end"]);
            for (const auto& c : project.contributions)
                if (c.rva.value < end && std::uint64_t(c.rva.value) + c.size > start) bound.insert(c.id);
        }
    }
    return bound;
}

AlignmentSummary review_alignment(const Project& project, const PeImage& image, const std::filesystem::path* rebuilt_root,
                                  std::string_view module_id, const NativeTaskControl* control)
{
    if (project.image.sha256 != image.sha256())
        throw ValidationError("Checking the alignment requires the mapping's original image");
    AlignmentSummary summary;
    // Owned intervals per logical section, so a gap is exactly the unowned bytes.
    std::map<std::string_view, std::vector<const Contribution*>> by_section;
    for (const auto& c : project.contributions) by_section[c.section_id].push_back(&c);
    for (auto& [id, list] : by_section) std::ranges::sort(list, {}, [](const auto* c) { return c->rva.value; });
    std::map<std::string_view, const LogicalSection*> sections;
    for (const auto& s : project.sections) sections.emplace(s.id, &s);
    // A stored proof digests the alignment of the contributions that it depends on.
    const auto bound = proof_allocations(project, image, control);
    std::map<std::string_view, std::optional<diff::Object>> objects;
    const auto rebuilt_alignment = [&](const Contribution& c) -> std::optional<std::uint32_t> {
        if (!rebuilt_root) return {};
        const auto module = std::ranges::find(project.modules, c.module_id, &Module::id);
        if (module == project.modules.end()) return {};
        auto [at, added] = objects.try_emplace(module->id);
        if (added) {
            const auto path = *rebuilt_root / std::filesystem::path(std::u8string(
                                                  module->object_path.begin(), module->object_path.end()));
            if (std::filesystem::is_regular_file(path)) try {
                    at->second = diff::load_coff(path, {}, control);
                } catch (const ValidationError& e) {
                    summary.notes.push_back("rebuilt object of module " + module->id + " gives no alignment: " + e.what());
                }
        }
        if (!at->second) return {};
        // The rebuilt section that defines the contribution's first symbol.
        for (const auto& symbol : project.symbols) {
            if (symbol.contribution_id != c.id || !symbol.rva || symbol.extent_start() != c.rva) continue;
            const auto index = diff::find_definition(*at->second, symbol.name, control);
            if (!index) continue;
            const auto& defined = at->second->symbols()[*index];
            if (defined.section && defined.value == 0) return at->second->sections()[*defined.section].alignment;
        }
        return {};
    };
    std::set<std::string_view> with_symbols;
    for (const auto& s : project.symbols) with_symbols.insert(s.contribution_id);
    for (const auto& c : project.contributions) {
        detail::task_checkpoint(control);
        if (!module_id.empty() && c.module_id != module_id) continue;
        AlignmentResult result;
        result.contribution = c.id;
        result.start = c.rva;
        result.mapped = c.alignment;
        result.upper = upper_bound(c.rva.value);
        const auto& list = by_section[c.section_id];
        std::uint64_t previous_end = 0;
        bool found = false;
        for (const auto* other : list) {
            if (other->rva.value >= c.rva.value) break;
            previous_end = std::max(previous_end, std::uint64_t(other->rva.value) + other->size);
            found = true;
        }
        if (!found) {
            const auto section = sections.find(c.section_id);
            previous_end = section == sections.end() ? c.rva.value : section->second->start.value;
        }
        if (previous_end < c.rva.value) {
            result.gap = static_cast<std::uint32_t>(c.rva.value - previous_end);
            const auto bytes = image.file_offset(Rva{static_cast<std::uint32_t>(previous_end)}, result.gap)
                                   ? image.read(Rva{static_cast<std::uint32_t>(previous_end)}, result.gap)
                                   : std::vector<std::byte>{};
            result.gap_kind = bytes.empty() ? "unbacked" : fill_kind(bytes);
        } else
            result.gap_kind = "none";
        const bool fill = result.gap_kind == "none" || result.gap_kind == "zero" || result.gap_kind == "int3" ||
                          result.gap_kind == "filler" || result.gap_kind == "unbacked";
        if (fill) {
            std::uint32_t owned_fill = 0;
            auto at = c.rva.value - result.gap;
            for (auto other = std::ranges::lower_bound(list, c.rva.value, {}, [](const auto* item) { return item->rva.value; }); other != list.begin();) {
                --other;
                const auto* previous = *other;
                if (std::uint64_t(previous->rva.value) + previous->size != at || previous->kind == SectionKind::Bss || !previous->size ||
                    previous->size > maximum_alignment || with_symbols.contains(previous->id) ||
                    !image.file_offset(previous->rva, previous->size))
                    break;
                if (fill_kind(image.read(previous->rva, previous->size)) == "other") break;
                owned_fill += static_cast<std::uint32_t>(previous->size);
                at = previous->rva.value;
            }
            if (owned_fill && std::bit_ceil(result.gap + owned_fill + 1) <= result.upper) result.fill = owned_fill;
        }
        const auto run = result.gap + result.fill;
        if (run && fill) result.lower = std::bit_ceil(run + 1);
        result.rebuilt = rebuilt_alignment(c);
        if ((result.gap && !fill) || result.lower > result.upper)
            result.status = AlignmentStatus::Unexplained; // May be real code or data, not alignment.
        else if (c.alignment)
            result.status = *c.alignment >= result.lower && *c.alignment <= result.upper ? AlignmentStatus::Current
                                                                                         : AlignmentStatus::Conflict;
        else if (result.rebuilt && *result.rebuilt >= result.lower && *result.rebuilt <= result.upper)
            result.proposed = result.rebuilt;
        else if (result.lower == result.upper)
            result.proposed = result.lower;
        if (result.proposed) result.status = bound.contains(c.id) ? AlignmentStatus::ProofBound : AlignmentStatus::Proposed;
        switch (result.status) {
        case AlignmentStatus::Proposed: ++summary.proposed; break;
        case AlignmentStatus::Current: ++summary.current; break;
        case AlignmentStatus::Interval: ++summary.intervals; break;
        case AlignmentStatus::Conflict: ++summary.conflicts; break;
        case AlignmentStatus::Unexplained: ++summary.unexplained; break;
        case AlignmentStatus::ProofBound: ++summary.proof_bound; break;
        }
        summary.contributions.push_back(std::move(result));
    }
    return summary;
}

void apply_alignment(Project& draft, const PeImage& image, const AlignmentSummary& summary)
{
    std::vector<std::pair<Contribution*, const AlignmentResult*>> changes;
    for (const auto& result : summary.contributions) {
        if (result.status != AlignmentStatus::Proposed) continue;
        const auto c = std::ranges::find(draft.contributions, result.contribution, &Contribution::id);
        if (c == draft.contributions.end() || c->alignment || c->rva != result.start)
            throw ValidationError("Reviewed contribution changed before its alignment was applied: " + result.contribution);
        changes.emplace_back(&*c, &result);
    }
    if (changes.empty()) return;
    const auto source = derived_id(image.sha256(), "source", "alignment");
    auto& sources = table(draft, "sources.csv", "sources.csv", {"id", "label", "sha256", "records"});
    auto row = std::ranges::find_if(sources.rows, [&](const auto& r) { return !r.empty() && r[0] == source; });
    std::uint64_t record = 0;
    if (row == sources.rows.end()) {
        sources.rows.push_back({source, draft.image.name + "#alignment", image.sha256(), "0"});
        row = std::prev(sources.rows.end());
    } else
        record = std::stoull((*row)[3]);
    auto& evidence = table(draft, "evidence/", "evidence/idrange-00000000-100000000.csv",
                           {"id", "kind", "entity", "source", "record", "detail"});
    for (auto [c, result] : changes) {
        ++record;
        c->alignment = *result->proposed;
        evidence.rows.push_back(
            {derived_id(image.sha256(), "evidence-alignment", c->id), "alignment", c->id, source,
             std::to_string(record),
             "alignment " + std::to_string(*result->proposed) + " within the recorded range [" +
                 std::to_string(result->lower) + ", " + std::to_string(result->upper) + "] from " +
                 std::to_string(result->gap) + " " + result->gap_kind + " gap bytes" +
                 (result->rebuilt == result->proposed ? "; rebuilt section declares it" : "")});
    }
    (*row)[3] = std::to_string(record);
}

std::string alignment_report(const AlignmentSummary& summary)
{
    std::ostringstream out;
    out << summary.contributions.size() << " contributions: " << summary.proposed << " proposed, " << summary.current
        << " current, " << summary.intervals << " intervals, " << summary.conflicts << " conflicting, "
        << summary.unexplained << " unexplained, " << summary.proof_bound << " proof-bound\n";
    for (const auto& note : summary.notes) out << "note: " << note << '\n';
    for (const auto& r : summary.contributions) {
        if (r.status == AlignmentStatus::Current || r.status == AlignmentStatus::Interval) continue;
        out << alignment_status(r.status) << ' ' << r.contribution << " 0x" << std::hex << r.start.value << std::dec
            << " [" << r.lower << ", " << r.upper << "] gap " << r.gap << ' ' << r.gap_kind;
        if (r.fill) out << " fill " << r.fill;
        if (r.mapped) out << " mapped " << *r.mapped;
        if (r.rebuilt) out << " rebuilt " << *r.rebuilt;
        if (r.proposed) out << " -> " << *r.proposed;
        out << '\n';
    }
    return out.str();
}
} // namespace diffzilla
