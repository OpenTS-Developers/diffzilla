#include "diffzilla/symbol_growth.hpp"
#include "diffzilla/annotations.hpp"
#include "diffzilla/image.hpp"
#include "operations_execution.hpp"
#include "project_read_access.hpp"
#include "text_format.hpp"

#include <algorithm>
#include <set>

namespace diffzilla {
namespace {

using detail::hex;

std::string bytes_text(std::uint64_t count) { return std::to_string(count) + (count == 1 ? " byte" : " bytes"); }

std::string kind_text(SectionKind kind)
{
    switch (kind) {
    case SectionKind::Code: return "code";
    case SectionKind::ReadOnlyData: return "read-only data";
    case SectionKind::Data: return "data";
    case SectionKind::Bss: return "BSS";
    }
    return "data";
}

// One run of bytes the allocation would take: a gap, or bytes of a following allocation.
struct Step {
    std::uint64_t start = 0, end = 0;
    const Contribution* allocation = nullptr;
};

class Planner {
public:
    Planner(const ProjectReadView& model, std::string_view symbol_id) : model_(model)
    {
        symbol_ = find_by_id(nullptr, model.symbols(), symbol_id);
        if (!symbol_) throw ValidationError("No symbol has the identity " + std::string(symbol_id));
        if (!symbol_->rva || symbol_->contribution_id.empty() || symbol_->absolute_value) return;
        owner_ = find_by_id(nullptr, model.contributions(), symbol_->contribution_id);
        if (!owner_) return;
        result_.allocated = true;
        result_.allocation = owner_->id;
        result_.image_base = model.image().image_base;
        result_.allocation_end = std::uint64_t{owner_->rva.value} + owner_->size;
        result_.end = result_.allocation_end;
        for (const auto& section : model.sections())
            if (section.id == owner_->section_id) section_ = &section;
    }

    SymbolGrowth plan(std::optional<std::uint64_t> wanted)
    {
        if (!result_.allocated) return result_;
        const auto start = result_.allocation_end;
        if (wanted && *wanted <= start) return result_;
        const auto section_end = section_ ? std::max<std::uint64_t>(section_->end, start) : start;
        wanted_ = wanted.value_or(section_end);
        reach_ = std::min(wanted_, section_end);
        if (reach_ < wanted_ || !wanted)
            block(reach_, wanted ? "The symbol would run past the end of section " + section_name() + " at " + va(section_end) + "."
                                 : "Section " + section_name() + " ends at " + va(section_end) + ".",
                  section_name(), section_ ? section_->id : StableId{}, Rva{static_cast<std::uint32_t>(std::min<std::uint64_t>(section_end, UINT32_MAX))});
        walk_allocations();
        if (reach_ > start) check_symbols();
        if (reach_ > start) check_claims();
        if (reach_ > start) check_references();
        settle_claims();
        if (wanted && reach_ < *wanted) {
            result_.end = reach_;
            result_.blocker = blocker_;
            result_.claims.clear();
            return result_;
        }
        if (wanted) blocker_.reset();
        result_.end = reach_;
        result_.blocker = blocker_;
        if (wanted) build_operations();
        else result_.grown = reach_ - start;
        return result_;
    }

private:
    std::string va(std::uint64_t rva) const { return "VA " + hex(model_.image().image_base + rva); }
    std::string section_name() const { return section_ ? section_->name : std::string("of the allocation"); }
    std::string module_name(const StableId& id) const
    {
        const auto* module = find_by_id(nullptr, model_.modules(), id);
        return module ? module->name : id;
    }
    // "The next 4 bytes" right after the allocation, else "The 4 bytes at VA ...".
    std::string bytes_at(std::uint64_t at, std::uint64_t end, std::string_view plural, std::string_view single) const
    {
        const auto number = std::max<std::uint64_t>(1, std::min(end, wanted_) - at);
        const auto count = bytes_text(number);
        return (at == result_.allocation_end ? "The next " + count : "The " + count + " at " + va(at)) + " "
            + std::string(number == 1 ? single : plural);
    }
    void block(std::uint64_t at, std::string reason, std::string name = {}, StableId id = {}, std::optional<Rva> rva = {})
    {
        if (at > reach_ || (at == reach_ && blocker_)) return;
        reach_ = at;
        blocker_ = GrowthBlocker{std::move(reason), std::move(name), std::move(id), rva};
        while (!steps_.empty() && steps_.back().start >= reach_) steps_.pop_back();
        if (!steps_.empty()) steps_.back().end = std::min(steps_.back().end, reach_);
    }
    void walk_allocations()
    {
        const auto start = result_.allocation_end;
        std::vector<const Contribution*> ahead;
        for (const auto& c : model_.contributions()) {
            if (&c == owner_ || c.id == owner_->id || c.size == 0) continue;
            const auto c_end = std::uint64_t{c.rva.value} + c.size;
            if (c_end <= start || c.rva.value >= reach_) continue;
            if (c.rva.value < start) {
                block(start, bytes_at(start, c_end, "also belong", "also belongs") + " to the allocation at " + va(c.rva.value) + " of module "
                    + module_name(c.module_id) + ".", module_name(c.module_id), c.id, c.rva);
                return;
            }
            ahead.push_back(&c);
        }
        std::ranges::sort(ahead, [](const Contribution* a, const Contribution* b) {
            return std::tie(a->rva.value, a->id) < std::tie(b->rva.value, b->id);
        });
        auto cursor = start;
        for (const auto* c : ahead) {
            if (c->rva.value >= reach_) break;
            const auto c_end = std::uint64_t{c->rva.value} + c->size;
            if (c->rva.value < cursor) {
                // It overlaps bytes already planned, so neither can be taken.
                block(steps_.empty() ? start : steps_.back().start, bytes_at(c->rva.value, c_end, "belong", "belongs")
                    + " to overlapping allocations.", {}, c->id, c->rva);
                return;
            }
            if (c->rva.value > cursor) steps_.push_back({cursor, c->rva.value, nullptr});
            cursor = c->rva.value;
            if (c->module_id != owner_->module_id) {
                block(cursor, bytes_at(cursor, c_end, "belong", "belongs") + " to module " + module_name(c->module_id) + ".",
                      module_name(c->module_id), c->id, c->rva);
                return;
            }
            if (c->section_id != owner_->section_id || c->kind != owner_->kind) {
                block(cursor, bytes_at(cursor, c_end, "belong", "belongs") + " to a " + kind_text(c->kind) + " allocation"
                    + (c->section_id != owner_->section_id ? " of another logical section." : "."), {}, c->id, c->rva);
                return;
            }
            steps_.push_back({cursor, std::min(c_end, reach_), c});
            cursor = c_end;
            if (cursor >= reach_) return;
        }
        if (cursor < reach_) steps_.push_back({cursor, reach_, nullptr});
    }
    void check_symbols()
    {
        const auto start = result_.allocation_end;
        std::set<std::string_view> taken;
        for (const auto& step : steps_) if (step.allocation) taken.insert(step.allocation->id);
        for (const auto& s : model_.symbols()) {
            if (&s == symbol_ || s.id == symbol_->id) continue;
            if (taken.contains(s.contribution_id)) {
                const auto step = std::ranges::find_if(steps_, [&](const Step& value) {
                    return value.allocation && value.allocation->id == s.contribution_id;
                });
                if (step == steps_.end()) continue;
                const auto& c = *step->allocation;
                const auto c_end = std::uint64_t{c.rva.value} + c.size;
                block(c.rva.value, s.rva && *s.rva == c.rva
                    ? bytes_at(c.rva.value, c_end, "belong", "belongs") + " to " + s.name + "."
                    : bytes_at(c.rva.value, c_end, "are", "is") + " in an allocation that owns " + s.name + ".", s.name, s.id, s.rva);
                continue;
            }
            if (!s.rva) continue;
            const auto first = s.extent_start().value;
            const auto last = std::uint64_t{s.rva->value} + std::max<std::uint64_t>(1, s.size.value_or(0));
            if (last <= start || first >= reach_) continue;
            const auto at = std::max<std::uint64_t>(first, start);
            block(at, bytes_at(at, last, "belong", "belongs") + " to " + s.name + ".", s.name, s.id, s.rva);
        }
    }
    // An unidentified claim on the bytes stops growth, unless growth can take it whole: it lies entirely inside
    // the grown bytes, has no owner, has no candidate owner or this module as its candidate, and is in no
    // replica group. Such a claim is removed. A batch can split or remove any other claim before the edit
    // that grows the symbol.
    void check_claims()
    {
        const auto start = result_.allocation_end;
        const auto module = "module:" + owner_->module_id;
        for (const auto& claim : project_claims(model_)) {
            if (claim.end <= start || claim.start.value >= reach_) continue;
            if (claim.start.value >= start && claim.end <= wanted_ && claim.owner.empty()
                && (claim.candidate_owner.empty() || claim.candidate_owner == module) && claim.replica_group.empty()) {
                whole_.push_back(claim);
                continue;
            }
            block_claim(claim);
        }
    }
    void block_claim(const Claim& claim)
    {
        const auto at = std::max<std::uint64_t>(claim.start.value, result_.allocation_end);
        const auto until = std::min(claim.end, wanted_);
        block(at, bytes_at(at, claim.end, "are", "is") + " in claim " + claim.id + " at VA [" + hex(model_.image().image_base + at)
            + ", " + hex(model_.image().image_base + std::max(until, at + 1)) + "). Split the claim or remove it in the same "
            "batch, before this edit.", claim.id, claim.id, claim.start);
    }
    // Other blockers can end the growth early. A claim that growth could take whole is removed only when it
    // still lies before the end; one that the end cuts stops growth at its start.
    void settle_claims()
    {
        std::ranges::sort(whole_, {}, [](const Claim& claim) { return claim.start.value; });
        for (const auto& claim : whole_) {
            if (claim.start.value >= reach_) break;
            if (claim.end > reach_) {
                block_claim(claim);
                break;
            }
            taken_.push_back(&claim);
            result_.claims.push_back({claim.id, claim.start, claim.end});
        }
    }
    void check_references()
    {
        const auto start = result_.allocation_end;
        std::set<std::string, std::less<>> anchors;
        for (const auto& step : steps_) if (step.allocation) anchors.insert(anchor_id(step.allocation->id));
        for (const auto& r : model_.references()) {
            const auto field_end = std::uint64_t{r.source.value} + 4;
            if (field_end > start && r.source.value < reach_) {
                const auto at = std::max<std::uint64_t>(r.source.value, start);
                block(at, "A reference field at " + va(r.source.value) + " is in the way.", {}, r.id, r.source);
                continue;
            }
            if (r.state == ReferenceState::Rejected || r.target_id == symbol_->id) continue;
            if (anchors.contains(r.target_id)) {
                const auto step = std::ranges::find_if(steps_, [&](const Step& value) {
                    return value.allocation && anchor_id(value.allocation->id) == r.target_id;
                });
                if (step == steps_.end()) continue;
                const auto at = step->allocation->rva.value;
                block(at, "A reference at " + va(r.source.value) + " points into the allocation at " + va(at) + ".", {}, r.id, r.source);
                continue;
            }
            // A reference bound to a symbol elsewhere only lands here through its addend, such as a pointer
            // past the end of an array. Its binding does not depend on which allocation owns these bytes.
            if (r.target_id.empty() && r.observed_target && r.observed_target->value >= start && r.observed_target->value < reach_)
                block(r.observed_target->value, "A reference at " + va(r.source.value) + " points to "
                    + va(r.observed_target->value) + ".", {}, r.id, r.source);
        }
    }
    // Each removed claim: its removal, as op = "claim" with remove = true, and a claim origin row that says
    // the symbol took the claim's range, as split-claim writes one.
    void claim_operations()
    {
        std::set<std::string, std::less<>> origins;
        for (const auto& table : model_.extra_tables())
            if (metadata_kind(table.path) == MetadataKind::ClaimOrigin)
                for (const auto& row : table.rows) if (!row.empty()) origins.insert(row[0]);
        for (const auto* claim : taken_) {
            const auto first = std::to_string(claim->start.value), last = std::to_string(claim->end);
            auto id = origin_id({claim->id, symbol_->id, first, last});
            for (unsigned attempt = 2; origins.contains(id); ++attempt)
                id = origin_id({claim->id, symbol_->id, first, last, std::to_string(attempt)});
            origins.insert(id);
            result_.operations.emplace_back(ClaimOperation{claim->id, EditMode::Remove, {}});
            result_.operations.emplace_back(MetadataOperation{MetadataKind::ClaimOrigin, id, EditMode::Add,
                {{"symbol", symbol_->id}, {"former_claim", claim->id}, {"start", first}, {"end", last},
                 {"reason", claim->reason}, {"replica_group", claim->replica_group}, {"replica_slot", claim->replica_slot}}});
        }
    }
    static StableId origin_id(std::initializer_list<std::string_view> fields)
    {
        std::string framed;
        for (const auto field : fields) framed += std::to_string(field.size()) + ":" + std::string(field);
        return "claim-origin:" + sha256(framed).substr(0, 24);
    }
    void build_operations()
    {
        claim_operations();
        auto end = result_.allocation_end, pending = end;
        for (const auto& step : steps_) {
            if (step.start >= reach_) break;
            const auto step_end = std::min(step.end, reach_);
            if (!step.allocation) { pending = step_end; continue; }
            if (pending > end) {
                result_.operations.emplace_back(ResizeOperation{owner_->id, std::nullopt, pending});
                end = pending;
            }
            if (step_end == std::uint64_t{step.allocation->rva.value} + step.allocation->size) {
                result_.operations.emplace_back(MergeOperation{owner_->id, step.allocation->id});
                end = pending = step_end;
            } else {
                result_.operations.emplace_back(ResizeOperation{step.allocation->id, Rva{static_cast<std::uint32_t>(step_end)}, std::nullopt});
                pending = step_end;
            }
        }
        if (reach_ > end) result_.operations.emplace_back(ResizeOperation{owner_->id, std::nullopt, reach_});
        result_.grown = reach_ - result_.allocation_end;
    }

    const ProjectReadView& model_;
    const ProjectSymbol* symbol_ = nullptr;
    const Contribution* owner_ = nullptr;
    const LogicalSection* section_ = nullptr;
    SymbolGrowth result_;
    std::uint64_t wanted_ = 0, reach_ = 0;
    std::optional<GrowthBlocker> blocker_;
    std::vector<Step> steps_;
    std::vector<Claim> whole_;         // Claims that growth could take whole, before other blockers settle.
    std::vector<const Claim*> taken_;  // Those it takes.
};

} // namespace

SymbolGrowth plan_symbol_growth(const ProjectReadView& model, std::string_view symbol_id, std::uint64_t size)
{
    Planner planner(model, symbol_id);
    const auto* symbol = find_by_id(nullptr, model.symbols(), symbol_id);
    if (!symbol->rva) return planner.plan(std::nullopt);
    if (size > (std::uint64_t{1} << 32) - symbol->rva->value) throw ValidationError("The size runs past the end of the address space");
    return planner.plan(std::uint64_t{symbol->rva->value} + size);
}

SymbolGrowth plan_symbol_growth(const Project& project, std::string_view symbol_id, std::uint64_t size)
{
    return plan_symbol_growth(detail::ProjectReadAccess::borrow(project), symbol_id, size);
}

SymbolGrowth symbol_growth_limit(const ProjectReadView& model, std::string_view symbol_id)
{
    return Planner(model, symbol_id).plan(std::nullopt);
}

SymbolGrowth symbol_growth_limit(const Project& project, std::string_view symbol_id)
{
    return symbol_growth_limit(detail::ProjectReadAccess::borrow(project), symbol_id);
}

void apply_symbol_growth(Project& project, const SymbolGrowth& growth)
{
    // Claim removals and origin rows run as the claim and metadata edits run them, before the allocation changes.
    std::vector<Operation> annotations;
    for (const auto& operation : growth.operations)
        if (std::holds_alternative<ClaimOperation>(operation.data()) || std::holds_alternative<MetadataOperation>(operation.data()))
            annotations.push_back(operation);
    if (!annotations.empty()) (void)detail::execute_operation_sequence(project, annotations, nullptr, nullptr);
    for (const auto& operation : growth.operations) {
        if (const auto* merge = std::get_if<MergeOperation>(&operation.data())) {
            merge_contributions(project, merge->id, merge->next_id);
        } else if (const auto* resize = std::get_if<ResizeOperation>(&operation.data())) {
            const auto found = std::ranges::find(project.contributions, resize->id, &Contribution::id);
            if (found == project.contributions.end()) throw ValidationError("No allocation has the identity " + resize->id);
            auto replacement = *found;
            const auto first = resize->start.value_or(replacement.rva);
            const auto last = resize->end.value_or(std::uint64_t{replacement.rva.value} + replacement.size);
            replacement.rva = first;
            replacement.size = last - first.value;
            update_contribution(project, replacement);
        }
    }
}

std::string symbol_growth_text(const SymbolGrowth& growth)
{
    if (!growth.grown) return {};
    const auto claims = symbol_growth_claims_text(growth);
    return "The allocation grew by " + bytes_text(growth.grown) + " to fit the symbol." + (claims.empty() ? "" : " " + claims);
}

std::string symbol_growth_claims_text(const SymbolGrowth& growth)
{
    const auto count = growth.claims.size();
    if (!count) return {};
    std::string text = count == 1 ? "Claim " : "Claims ";
    for (std::size_t n = 0; n < count; ++n) {
        const auto& claim = growth.claims[n];
        if (n) text += n + 1 == count ? " and " : ", ";
        text += claim.id + " at VA [" + hex(growth.image_base + claim.start.value) + ", " + hex(growth.image_base + claim.end) + ")";
    }
    return text + (count == 1 ? " is removed: the symbol takes all its bytes." : " are removed: the symbol takes all their bytes.");
}

} // namespace diffzilla
