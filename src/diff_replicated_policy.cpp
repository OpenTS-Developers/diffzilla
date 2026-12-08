#include "review_work.hpp"
#include "project_read_access.hpp"
#include "diff_replicated_policy.hpp"
#include "diffzilla/post_link.hpp"
#include "diffzilla/diff_literals.hpp"
#include "project_read_access.hpp"
#include "replicated_image_index.hpp"
#include "switch_storage_budget.hpp"
#include "switch_storage_v2.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <tuple>
namespace diffzilla::diff
{
struct ReplicatedPolicyReviewData {
    ProjectReadView model;
    std::shared_ptr<const PeImage> image;
    ReplicatedDataReview input;
    ReplicatedLifecycleReview lifecycle;
    ReplicatedPolicyRequest request;
    ReplicatedPolicyReviewSummary summary;
    ReplicatedPolicyReviewData(ProjectReadView p, std::shared_ptr<const PeImage> i, ReplicatedDataReview d,
                               ReplicatedLifecycleReview l, ReplicatedPolicyRequest r)
        : model(std::move(p)), image(std::move(i)), input(std::move(d)), lifecycle(std::move(l)), request(std::move(r))
    {
    }
};
namespace
{
void need(bool valid, std::string_view message)
{
    if (!valid)
        throw ValidationError("Replicated policy review: " + std::string(message));
}
Storage storage(SectionKind kind)
{
    switch (kind) {
    case SectionKind::Code:
        return Storage::Code;
    case SectionKind::ReadOnlyData:
        return Storage::ReadOnlyData;
    case SectionKind::Bss:
        return Storage::Bss;
    default:
        return Storage::Data;
    }
}
struct Context {
    ReplicatedPolicyReviewData& data;
    ReplicatedPolicyReviewLimits limits;
    const NativeTaskControl* control;
    std::set<StableId, std::less<>>* named_symbols = nullptr;
    std::optional<review_detail::ReplicatedImageIndex> image_index;
    std::map<std::string_view, const ReplicatedLifecycleRoleFact*> roles;
    std::map<std::string_view, const ProjectSymbol*> symbols;
    std::map<std::string_view, const Contribution*> owners;
    std::map<std::string_view, const ReplicatedLifecycleEdge*> observations;
    std::map<std::string_view, std::string_view> counterparts, identities;
    std::map<std::string_view, SymbolInput> inputs;
    std::set<std::string_view> storage_functions, proof_owners;
    std::map<std::string_view, bool> literals;
    detail::SwitchProofBudget proof;
    NativeTaskControl quiet;
    auto& out() { return data.summary; }
    std::vector<std::byte> bytes(Rva start, std::size_t count)
    {
        const auto& source = data.input.compiler_bytes();
        if (!source) {
            const auto file = image_index->file_offset(start,count,*this);
            need(file.has_value(),"comparison bytes have no complete backing");
            const auto raw = data.image->bytes().subspan(*file,count);
            return {raw.begin(),raw.end()};
        }
        PostLinkLimits admission;
        admission.working_bytes = source->retained_bytes() + limits.retained_bytes - out().retained_bytes;
        admission.read_bytes = count;
        const auto work = 128 + 4 * data.image->sections().size() + 8 * source->records().size() + count / 4096;
        step(work); admission.work = work;
        return read_pre_link(*data.image,*source,PostLinkLocation::Rva,start.value,count,admission,&quiet).bytes;
    }
    void step(std::size_t count = 1)
    {
        detail::task_checkpoint(control);
        if (count > limits.visits - out().visits)
            throw ExportLimitError("Replicated policy work limit exceeded");
        out().visits += count;
    }
    void charge(std::size_t count)
    {
        if (count > limits.retained_bytes - out().retained_bytes)
            throw ExportLimitError("Replicated policy memory limit exceeded");
        out().retained_bytes += count;
    }
    void text(std::string_view value)
    {
        need(value.size() <= limits.retained_bytes / 4, "text exceeds memory limit");
        charge(4 * value.size() + 64);
    }
    const ReplicatedLifecycleRoleFact& role(std::string_view id)
    {
        step();
        auto at = roles.find(id);
        need(at != roles.end(), "role ID is not in this group");
        return *at->second;
    }
    const ReplicatedLifecycleNode& node(const ReplicatedLifecycleRoleFact& r)
    {
        step();
        need(r.node < data.lifecycle.summary().nodes.size(), "role node is missing");
        return data.lifecycle.summary().nodes[r.node];
    }
    // Other groups whose recorded single policy is current: their copies compare as their home. Each is framed with
    // its current data digest of the same generation as the digest being built.
    struct OtherGroup {
        std::string id, data_digest, data_digest_v1;
    };
    std::vector<OtherGroup> other_groups;
    ReplicatedDefinitions other_records; // Identities name these records' IDs, so they live as long as the review.
    void identity(std::string_view id, std::string_view canonical)
    {
        step();
        charge(96);
        const auto [at, inserted] = identities.emplace(id, canonical);
        need(inserted || at->second == canonical, "physical identity has contradictory role correspondences");
    }
};
void literal_domain(Context& c, std::string_view home, std::string_view member)
{
    c.step();
    const auto left = parse_real_literal_name(home), right = parse_real_literal_name(member);
    need((left.status == RealNameStatus::Ordinary && right.status == RealNameStatus::Ordinary) ||
             (left.status == RealNameStatus::Value && right.status == RealNameStatus::Value &&
              left.width == right.width && std::equal(left.bytes().begin(), left.bytes().end(), right.bytes().begin())),
         "value-named literal correspondence requires the same recognized value domain");
}
bool literal_value(Context& c, const ProjectSymbol& symbol)
{
    if (!symbol.name.starts_with("__real@"))
        return true;
    const auto existing = c.literals.find(symbol.id);
    if (existing != c.literals.end())
        return existing->second;
    c.step(symbol.name.size());
    c.charge(128);
    const auto literal = parse_real_literal_name(symbol.name);
    bool valid = literal.status == RealNameStatus::Value && symbol.kind == SymbolKind::Data && symbol.rva &&
                 !symbol.absolute_value && (!symbol.size || *symbol.size == literal.width);
    if (valid) {
        const auto owner = c.owners.find(symbol.contribution_id);
        valid = owner != c.owners.end() && owner->second->kind != SectionKind::Bss &&
                symbol.rva->value >= owner->second->rva.value &&
                std::uint64_t(symbol.rva->value) + literal.width <=
                    std::uint64_t(owner->second->rva.value) + owner->second->size;
    }
    if (valid) {
        need(literal.width <= c.limits.input_bytes - c.out().input_bytes, "Reading literal bytes exceeded the input limit");
        c.out().input_bytes += literal.width;
        c.step(literal.width);
        const auto file = c.image_index->file_offset(*symbol.rva, literal.width, c);
        if (file) {
            c.charge(2 * literal.width);
            const auto bytes = c.bytes(*symbol.rva,literal.width);
            valid = std::equal(literal.bytes().begin(),literal.bytes().end(),bytes.begin());
        } else valid = false;
    }
    c.literals.emplace(symbol.id, valid);
    return valid;
}
void prepare(Context& c)
{
    c.charge(sizeof(ReplicatedPolicyReviewData));
    c.text(c.out().group);
    c.text(c.out().image_sha256);
    c.image_index.emplace(*c.data.image, c);
    for (const auto& s : c.data.model.symbols()) {
        c.step();
        c.charge(128);
        c.symbols.emplace(s.id, &s);
    }
    for (const auto& owner : c.data.model.contributions()) {
        c.step();
        c.charge(128);
        c.owners.emplace(owner.id, &owner);
    }
    for (const auto& r : c.data.lifecycle.summary().roles) {
        c.step();
        c.charge(128);
        c.roles.emplace(r.original.id, &r);
    }
    for (const auto& edge : c.data.lifecycle.summary().edges) {
        c.step();
        if (edge.kind == ReplicatedLifecycleEdgeKind::Field && edge.original) {
            c.charge(128);
            need(c.observations.emplace(edge.original->id, &edge).second, "duplicate original-field facts");
        }
    }
    const auto home_symbol = c.symbols.find(c.data.input.summary().group.home_symbol);
    need(home_symbol != c.symbols.end(), "home definition disappeared");
    for (const auto& copy : c.data.input.summary().copies) {
        literal_domain(c, home_symbol->second->name, copy.original.raw_name);
        c.identity(copy.original.symbol, c.data.input.summary().group.home_symbol);
    }
    for (const auto& table : c.data.model.extra_tables())
        if (table.path.starts_with("evidence/"))
            for (const auto& row : table.rows) {
                c.step();
                if (row.size() == 6 &&
                    (row[1] == "function-owned-switch-storage-v2" ||
                     row[1] == "function-owned-comparison-storage-v1")) {
                    c.charge(96);
                    c.storage_functions.insert(row[2]);
                }
            }
    std::set<std::pair<std::string_view, std::string_view>> home_in_copy;
    for (const auto& pair : c.data.request.pairs) {
        c.step();
        c.text(pair.home);
        c.text(pair.member);
        c.charge(384);
        const auto& home = c.role(pair.home).original;
        const auto& member = c.role(pair.member).original;
        need(home.copy == c.data.input.summary().group.home_copy && member.copy != home.copy,
             "pair must identify a home role and a nonhome role");
        need(home.role == member.role && home.entity_kind == member.entity_kind, "role kinds or entity domains differ");
        need(c.counterparts.emplace(pair.member, pair.home).second, "member role is paired more than once");
        need(home_in_copy.emplace(member.copy, pair.home).second, "home role is paired more than once in this copy");
        if (home.entity_kind == ReplicatedEntityKind::Symbol) {
            literal_domain(c, home.raw_name, member.raw_name);
            c.identity(home.entity, home.entity);
            c.identity(member.entity, home.entity);
        }
    }
    for (const auto& pair : c.data.request.pairs) {
        c.step();
        const auto& h = c.role(pair.home).original;
        const auto& m = c.role(pair.member).original;
        need(h.parent.empty() == m.parent.empty(), "paired parent topology differs");
        if (!h.parent.empty()) {
            const auto parent = c.counterparts.find(m.parent);
            need(parent != c.counterparts.end() && parent->second == h.parent,
                 "parent correspondence is missing or differs");
        }
    }
    if (c.control)
        c.quiet.stop_token = c.control->stop_token;
}
// A role that reads a copy of another group reads that group's one definition once its single policy is recorded
// and still matches the original data: then each of its copies compares as its home. Groups without a recorded
// policy, or whose data changed since, keep their copies distinct, so a role reading them still differs.
void other_groups(Context& c, ReplicatedReviewDataMemo* same_revision_data)
{
    const auto& own = c.data.input.summary().group;
    ReplicatedLimits limits;
    limits.visited_records = std::min(limits.visited_records, c.limits.visits - c.out().visits);
    limits.retained_bytes = c.limits.retained_bytes - c.out().retained_bytes;
    c.other_records = replicated_definitions(c.data.model, limits, &c.quiet);
    const auto& records = c.other_records;
    c.step(records.visited_records);
    c.charge(records.retained_bytes);
    std::map<std::string_view, std::string_view> group_of_symbol;
    for (const auto& copy : records.copies) {
        c.step();
        if (copy.group != own.id)
            group_of_symbol.emplace(copy.symbol, copy.group);
    }
    std::set<std::string_view> read;
    for (const auto& edge : c.data.lifecycle.summary().edges) {
        c.step();
        if (edge.original)
            if (const auto at = group_of_symbol.find(edge.original->target_id); at != group_of_symbol.end())
                read.insert(at->second);
    }
    for (const auto group_id : read) {
        c.step();
        const auto group = std::ranges::find(records.groups, group_id, &ReplicatedDefinition::id);
        const auto reviewed = std::ranges::find(records.reviews, group_id, &ReplicatedPolicyRecord::group);
        if (group == records.groups.end() || reviewed == records.reviews.end() ||
            reviewed->policy != ReplicatedPolicy::Single)
            continue;
        // The other group's data review has its own budget, which grows with the mapping like this one's; only
        // its digest stays, so it is one step here.
        ReplicatedDataDigests local;
        const auto collect = [&] {
            const auto data = review_replicated_data(c.data.model, c.data.image, StableId(group_id), {}, &c.quiet);
            const auto& summary = data.summary();
            return ReplicatedDataDigests{summary.dependency_digest, summary.dependency_digest_v1,
                                         summary.payload_equivalent};
        };
        const ReplicatedDataDigests* digests;
        if (same_revision_data) {
            auto at = same_revision_data->find(group_id);
            if (at == same_revision_data->end())
                at = same_revision_data->emplace(group_id, collect()).first;
            digests = &at->second;
        } else {
            local = collect();
            digests = &local;
        }
        c.step();
        // A saved review can match either generation of the same data facts.
        if (!digests->payload_equivalent || (digests->current != reviewed->data_digest &&
                                             digests->legacy != reviewed->data_digest))
            continue;
        for (const auto& copy : records.copies)
            if (copy.group == group_id)
                c.identity(copy.symbol, group->home_symbol);
        c.text(group_id);
        c.text(digests->current);
        c.text(digests->legacy);
        c.other_groups.push_back({std::string(group_id), digests->current, digests->legacy});
    }
}
void missing(SymbolInput& input, std::string_view reason, Context& c)
{
    c.text(reason);
    c.charge(2 * sizeof(std::string));
    input.diagnostics.emplace_back(reason);
}
void capture_input(Context& c, const ReplicatedLifecycleRoleFact& fact)
{
    const auto& r = fact.original;
    const auto& n = c.node(fact);
    c.charge(sizeof(SymbolInput) * 2 + 512);
    SymbolInput input;
    c.text(r.raw_name);
    input.name = r.raw_name;
    input.address = std::uint64_t(c.data.image->image_base()) + n.start.value;
    input.size = n.size;
    input.extent_source = n.extent_confirmed ? ExtentSource::Mapping : ExtentSource::Unknown;
    const auto owner = c.owners.find(n.owner);
    need(owner != c.owners.end(), "role owner disappeared");
    input.storage = storage(owner->second->kind);
    if (r.entity_kind == ReplicatedEntityKind::Symbol) {
        const auto symbol = c.symbols.find(r.entity);
        need(symbol != c.symbols.end(), "role symbol disappeared");
        if (!literal_value(c, *symbol->second))
            missing(input, "Compiler value-name disagrees with original bytes or extent", c);
    }
    if (!n.extent_confirmed || !n.backed || !n.unique_owner)
        missing(input, "Original role geometry is incomplete or ambiguous", c);
    if (n.contextual || r.entity_kind == ReplicatedEntityKind::Emission)
        missing(input, "Folded logical occurrence requires contextual routing review", c);
    if (n.kind == ReplicatedLifecycleNodeKind::Function && !n.decoded)
        missing(input, "Original function or native storage is not completely decoded and checked", c);
    if (!input.diagnostics.empty()) {
        c.inputs.emplace(r.id, std::move(input));
        return;
    }
    if (n.kind == ReplicatedLifecycleNodeKind::Function && c.storage_functions.contains(r.entity)) {
        need(c.proof_owners.size() < c.limits.storage_owners || c.proof_owners.contains(r.entity),
             "The number of storage owners exceeds the mapping limit");
        c.step();
        c.charge(128);
        c.proof_owners.insert(r.entity);
        const auto& source = c.data.input.compiler_bytes();
        auto layout = detail::function_storage_layout(c.data.model, *c.data.image, r.entity, &c.quiet,
            source ? &source : nullptr, c.named_symbols);
        need(layout.has_value(), "The declared storage could not be verified against the original");
        need(layout->start == n.start && layout->storage_end >= std::uint64_t(n.start.value) + n.size,
             "The role extends outside the function's storage range");
        input.size = layout->storage_end - n.start.value;
        for (const auto& range : layout->ranges) {
            c.step();
            if (range.kind != FunctionStorageRangeKind::Executable && range.size) {
                c.charge(2 * sizeof(StorageRange));
                input.storage_ranges.push_back({static_cast<std::uint32_t>(range.start.value - n.start.value),
                                                static_cast<std::uint32_t>(range.size),
                                                range.kind == FunctionStorageRangeKind::Padding
                                                    ? StorageRangeKind::Padding
                                                    : StorageRangeKind::Data});
            }
        }
    } else if (n.kind != ReplicatedLifecycleNodeKind::Function && input.storage == Storage::Code && input.size) {
        c.charge(2 * sizeof(StorageRange));
        input.storage_ranges.push_back({0, static_cast<std::uint32_t>(input.size), StorageRangeKind::Data});
    }
    if (input.storage != Storage::Bss) {
        need(input.size <= c.limits.input_bytes - c.out().input_bytes, "Reading bytes from the original exceeded the input limit");
        auto file = c.image_index->file_offset(n.start, input.size, c);
        need(file.has_value(), "The original file does not contain the full range for comparison");
        c.out().input_bytes += static_cast<std::size_t>(input.size);
        c.charge(2 * static_cast<std::size_t>(input.size));
        input.bytes = c.bytes(n.start,static_cast<std::size_t>(input.size));
    }
    c.inputs.emplace(r.id, std::move(input));
}
void fields(Context& c)
{
    // A bounded selected-role capture: unrelated references are scanned once.
    std::vector<std::pair<std::uint64_t, std::uint64_t>> spans;
    for (const auto& [id, input] : c.inputs) {
        c.step();
        c.charge(2 * sizeof(spans[0]));
        spans.emplace_back(input.address - c.data.image->image_base(),
                           input.address - c.data.image->image_base() + input.size);
    }
    std::size_t levels = 0;
    for (auto count = spans.size(); count > 1; count >>= 1)
        ++levels;
    c.step(spans.size() * levels);
    std::ranges::sort(spans);
    std::vector<std::pair<std::uint64_t, std::uint64_t>> merged;
    for (const auto& span : spans) {
        c.step();
        c.charge(2 * sizeof(span));
        if (merged.empty() || span.first > merged.back().second)
            merged.push_back(span);
        else
            merged.back().second = std::max(merged.back().second, span.second);
    }
    std::size_t selected = 0;
    for (const auto& original : c.data.model.references()) {
        c.step();
        const auto first = original.source.value;
        std::size_t lo = 0, hi = merged.size();
        while (lo < hi) {
            c.step();
            const auto mid = lo + (hi - lo) / 2;
            if (merged[mid].second <= first)
                lo = mid + 1;
            else
                hi = mid;
        }
        if (lo == merged.size() || merged[lo].first >= std::uint64_t(first) + 4)
            continue;
        need(++selected <= c.limits.fields, "selected original field limit exceeded");
        for (auto& [id, input] : c.inputs) {
            c.step();
            const auto begin = input.address - c.data.image->image_base(), end = begin + input.size;
            if (std::uint64_t(first) + 4 <= begin || first >= end)
                continue;
            if (first < begin || std::uint64_t(first) + 4 > end ||
                original.contribution_id != c.node(c.role(id)).owner) {
                if (original.state != diffzilla::ReferenceState::Rejected)
                    missing(input, "Reference crosses or competes with the selected role", c);
                continue;
            }
            c.charge(4 * sizeof(Reference) + 512);
            Reference ref;
            ref.offset = static_cast<std::uint32_t>(first - begin);
            ref.type = original.kind == RelocationKind::Dir32 ? 6 : 20;
            ref.addend = original.addend;
            ref.state = original.state == diffzilla::ReferenceState::Accepted   ? ReferenceState::Accepted
                        : original.state == diffzilla::ReferenceState::Rejected ? ReferenceState::Rejected
                                                                                : ReferenceState::Unresolved;
            const auto observed = c.observations.find(original.id);
            if (ref.state != ReferenceState::Rejected &&
                (observed == c.observations.end() || !observed->second->consistent || observed->second->contextual))
                missing(input, "Original reference needs consistent records that do not depend on context", c);
            if (original.target_id.starts_with("anchor:")) {
                c.text(original.target_id);
                ref.target_name = original.target_id;
            } else if (!original.target_id.empty()) {
                const auto target = c.symbols.find(original.target_id);
                need(target != c.symbols.end(), "original target disappeared");
                if (!literal_value(c, *target->second))
                    missing(input, "Referenced compiler value-name disagrees with original bytes or extent", c);
                c.text(target->second->name);
                ref.target_name = target->second->name;
                if (target->second->absolute_value) {
                    ref.target_absolute_value = *target->second->absolute_value;
                    ref.coff_target_location = Location::Absolute;
                } else {
                    const auto owner = c.owners.find(target->second->contribution_id);
                    if (owner != c.owners.end())
                        ref.target_storage = storage(owner->second->kind);
                }
            }
            if (original.kind == RelocationKind::Rel32 && observed != c.observations.end() &&
                observed->second->destination && !observed->second->destination->absolute &&
                observed->second->destination->value >= begin && observed->second->destination->value < end &&
                ref.state == ReferenceState::Accepted)
                ref.local_target_offset = static_cast<std::uint32_t>(observed->second->destination->value - begin);
            // Provenance identifies fields for explicit correspondence capture.
            // Only strict equality is retained; code-only relaxations are not used.
            c.text(original.id);
            c.text(original.target_id);
            ref.native_id = original.id;
            ref.native_target = original.target_id;
            input.references.push_back(std::move(ref));
        }
    }
}
ReplicatedRoleDifference keep(Result value, Context& c)
{
    need(!value.masked && !value.padding_applied, "expected an unmasked physical comparison");
    // The core may also offer a secondary padding-policy result. This review
    // keeps the physical root, including every original byte and difference.
    value.policy.reset();
    ReplicatedRoleDifference result;
    result.complete = value.complete;
    result.extent_confirmed = value.extent_confirmed;
    result.row_count = value.row_count;
    result.penalty = value.penalty;
    result.maximum_penalty = value.maximum_penalty;
    result.strict_percent = value.strict_percent;
    result.equivalent = value.complete && value.extent_confirmed && value.placement_matches &&
                        (value.data_statistics ? value.data_statistics->fully_matched() : value.penalty == 0);
    c.charge(2 * value.rows.capacity() * sizeof(Row));
    for (const auto& row : value.rows) {
        c.step();
        for (const auto* line : {&row.target, &row.base})
            if (*line) {
                c.charge(2 * (**line).tokens.capacity() * sizeof(Token));
                for (const auto& token : (**line).tokens) {
                    c.step();
                    c.text(token.text);
                }
            }
        c.charge(2 * row.causes.capacity() * sizeof(std::string));
        for (const auto& cause : row.causes)
            c.text(cause);
    }
    c.charge(2 * value.diagnostics.capacity() * sizeof(std::string));
    for (const auto& message : value.diagnostics)
        c.text(message);
    result.rows = std::move(value.rows);
    result.diagnostics = std::move(value.diagnostics);
    return result;
}
SymbolInput corresponding(Context& c, const SymbolInput& original)
{
    c.charge(2 * sizeof(SymbolInput) + 2 * original.bytes.size() + 4 * original.references.size() * sizeof(Reference));
    c.text(original.name);
    for (const auto& ref : original.references) {
        c.text(ref.target_name);
        c.text(ref.native_id);
        c.text(ref.native_target);
    }
    for (const auto& message : original.diagnostics)
        c.text(message);
    c.charge(2 * original.storage_ranges.size() * sizeof(StorageRange));
    auto input = original;
    for (auto& ref : input.references) {
        c.step();
        if (ref.state == ReferenceState::Accepted) {
            auto found = c.identities.find(ref.native_target);
            const auto id = found == c.identities.end() ? std::string_view(ref.native_target) : found->second;
            c.text(id);
            ref.target_name = "native:" + std::string(id);
            // A compiler value constant compares by its contents: two `__real@...` definitions whose name and bytes
            // both hold the same value are one operand, whichever module's copy a role reads.
            if (found == c.identities.end())
                if (const auto s = c.symbols.find(ref.native_target);
                    s != c.symbols.end() && s->second->name.starts_with("__real@") && literal_value(c, *s->second)) {
                    c.text(s->second->name);
                    ref.target_name = "value:" + s->second->name;
                }
        }
        ref.native_id.clear();
        ref.native_target.clear();
    }
    return input;
}
void compare_roles(Context& c)
{
    c.out().comparisons_complete = !c.data.request.pairs.empty();
    c.out().corresponding_roles_equal = !c.data.request.pairs.empty();
    CompareOptions options;
    options.padding = PaddingPolicy::Report;
    options.analyze_data_padding = false;
    options.criteria.relax_externals = false;
    options.instruction_limit = 8192;
    options.alignment_cells = 262144;
    options.row_limit = 128;
    options.toolchain = c.data.model.toolchain();
    for (const auto& pair : c.data.request.pairs) {
        c.step();
        const auto& home = c.inputs.at(pair.home);
        const auto& member = c.inputs.at(pair.member);
        ReplicatedRoleComparison value;
        c.text(pair.home);
        c.text(pair.member);
        c.text(c.role(pair.member).original.copy);
        c.charge(4 * sizeof(value));
        value.pair = pair;
        value.copy = c.role(pair.member).original.copy;
        value.kind = c.role(pair.home).original.role;
        // Retained UI rows keep raw names. Raw scores use the same criteria.
        value.raw = keep(compare(home, member, options, &c.quiet), c);
        auto left = corresponding(c, home), right = corresponding(c, member);
        value.corresponding = keep(compare(left, right, options, &c.quiet), c);
        c.out().comparisons_complete &= value.corresponding.complete && value.corresponding.extent_confirmed;
        c.out().corresponding_roles_equal &= value.corresponding.equivalent;
        c.out().comparisons.push_back(std::move(value));
    }
    c.out().all_declared_roles_paired = true;
    for (const auto& role : c.data.lifecycle.summary().roles) {
        c.step();
        const auto& r = role.original;
        if (r.copy == c.data.input.summary().group.home_copy)
            continue;
        if (!c.counterparts.contains(r.id)) {
            c.text(r.id);
            c.charge(2 * sizeof(StableId));
            c.out().unpaired_roles.push_back(r.id);
            c.out().all_declared_roles_paired = false;
        }
        if (c.data.request.policy == ReplicatedPolicy::Single && r.enabled) {
            c.out().declared_nonhome_initializers += r.role == ReplicatedRoleKind::Initializer;
            c.out().declared_nonhome_destructors += r.role == ReplicatedRoleKind::Destructor;
            c.out().declared_nonhome_slots += r.role == ReplicatedRoleKind::InitializerSlot;
        }
    }
    c.out().suppresses_all_declared_initializers = c.data.request.policy == ReplicatedPolicy::Single &&
                                                   c.out().declared_nonhome_initializers &&
                                                   !c.data.lifecycle.summary().home_has_initializer;
}
void finish(Context& c)
{
    // Generation 1 chains the first formula of the data and lifecycle digests, generation 2 the second.
    const auto digest = [&](int generation) {
        const bool first = generation == 1;
        std::vector<std::string> facts;
        const auto fact = [&](std::initializer_list<std::string_view> values) {
            std::string row;
            for (auto value : values) {
                c.step();
                c.text(value);
                row += std::to_string(value.size()) + ":" + std::string(value);
            }
            c.charge(2 * sizeof(std::string));
            facts.push_back(std::move(row));
        };
        const auto& data = c.data.input.summary();
        const auto& lifecycle = c.data.lifecycle.summary();
        fact({first ? "replicated-policy-comparison-v1" : "replicated-policy-comparison-v2",
              first ? data.dependency_digest_v1 : data.dependency_digest,
              first ? lifecycle.dependency_digest_v1 : lifecycle.dependency_digest, c.data.model.toolchain(),
              c.data.request.policy == ReplicatedPolicy::Single ? "single" : "per-unit"});
        for (const auto& p : c.data.request.pairs)
            fact({"pair", p.home, p.member});
        for (const auto& other : c.other_groups)
            fact({"other-group", other.id, first ? other.data_digest_v1 : other.data_digest});
        std::size_t levels = 0;
        for (auto count = facts.size(); count > 1; count >>= 1)
            ++levels;
        c.step(facts.size() * levels);
        std::ranges::sort(facts);
        std::string frame;
        for (const auto& row : facts) {
            c.step();
            c.text(row);
            frame += std::to_string(row.size()) + ":" + row;
        }
        return sha256(frame);
    };
    c.out().dependency_digest_v1 = digest(1);
    c.out().dependency_digest = digest(2);
}
} // namespace
const std::shared_ptr<const PostLinkPatchSet>& ReplicatedPolicyReview::compiler_bytes() const noexcept
{
    return data_->input.compiler_bytes();
}
const ReplicatedPolicyReviewSummary& ReplicatedPolicyReview::summary() const noexcept { return data_->summary; }
const ReplicatedDataReviewSummary& ReplicatedPolicyReview::data_summary() const noexcept
{
    return data_->input.summary();
}
const ReplicatedLifecycleReviewSummary& ReplicatedPolicyReview::lifecycle_summary() const noexcept
{
    return data_->lifecycle.summary();
}

bool ReplicatedPolicyReview::is_current(const ProjectReadView& model, const PeImage& image) const noexcept
{
    return detail::ProjectReadAccess::same_source(model, data_->model) && data_->input.is_current(model, image) &&
           data_->lifecycle.is_current(model, image);
}
ReplicatedPolicyReview review_replicated_policy(ProjectReadView model, std::shared_ptr<const PeImage> image,
                                                ReplicatedDataReview input, ReplicatedLifecycleReview lifecycle,
                                                ReplicatedPolicyRequest request, ReplicatedPolicyReviewLimits limits,
                                                const NativeTaskControl* control,
                                                std::set<StableId, std::less<>>* named_symbols,
                                                ReplicatedReviewDataMemo* same_revision_data)
{
    detail::task_checkpoint(control);
    need(image && input.is_current(model, *image) && lifecycle.is_current(model, *image), "original inputs are stale");
    need(input.summary().group.id == lifecycle.summary().group, "data and lifecycle groups differ");
    need(request.policy == ReplicatedPolicy::PerUnit || request.policy == ReplicatedPolicy::Single, "unknown policy");
    ReplicatedPolicyReviewLimits max;
    const auto rows = detail::mapping_rows(detail::ProjectReadFields(model));
    max.visits = detail::scaled_visit_limit(max.visits, max.visits, rows);
    limits.visits = detail::scaled_visit_limit(limits.visits, ReplicatedPolicyReviewLimits{}.visits, rows);
    max.retained_bytes = detail::scaled_byte_limit(max.retained_bytes, max.retained_bytes, rows);
    limits.retained_bytes = detail::scaled_byte_limit(limits.retained_bytes, ReplicatedPolicyReviewLimits{}.retained_bytes, rows);
    need(limits.visits <= max.visits && limits.retained_bytes <= max.retained_bytes && limits.pairs <= max.pairs &&
             limits.fields <= max.fields && limits.input_bytes <= max.input_bytes &&
             limits.storage_owners <= max.storage_owners,
         "limits may only be lowered");
    need(request.pairs.size() <= limits.pairs, "pair limit exceeded");
    auto data = std::make_shared<ReplicatedPolicyReviewData>(std::move(model), std::move(image), std::move(input),
                                                             std::move(lifecycle), std::move(request));
    Context c{*data, limits, control};
    c.named_symbols = named_symbols;
    c.out().group = c.data.input.summary().group.id;
    c.out().policy = c.data.request.policy;
    c.out().image_sha256 = c.data.image->sha256();
    c.out().changes_data_identity = c.out().policy == ReplicatedPolicy::Single;
    c.out().payload_equivalent = c.data.input.summary().payload_equivalent;
    c.out().ordinary_consumers_routable = c.data.input.summary().ordinary_consumers_routable;
    c.out().known_consumer_closed = c.data.lifecycle.summary().known_consumer_closed;
    c.out().compiler_patch_set_sha256 = c.data.lifecycle.summary().compiler_patch_set_sha256;
    if (!c.out().compiler_patch_set_sha256.empty()) {
        const auto& audit = c.data.lifecycle.summary().original_runtime;
        need(audit.has_value(),"compiler lifecycle lacks an original-runtime audit");
        c.out().original_runtime_checked = audit->scope_checked;
        c.out().original_role_omissions_compatible = audit->role_omissions_compatible;
        c.out().original_nonhome_data_uses = audit->unrouted_data_uses.size();
        c.out().known_consumer_closed &= audit->scope_checked && audit->role_omissions_compatible;
        c.out().ordinary_consumers_routable &= audit->scope_checked && audit->unrouted_data_uses.empty();
    }
    for (const auto& edge : c.data.lifecycle.summary().edges) {
        c.step();
        if (!edge.strong || (edge.original && edge.original->state == diffzilla::ReferenceState::Accepted)) continue;
        const bool retained = edge.source_nodes.empty() || std::ranges::any_of(edge.source_nodes,[&](auto n) {
            return !c.data.lifecycle.summary().nodes.at(n).nonhome_candidate;
        });
        c.step(edge.source_nodes.size() + edge.target_copies.size());
        if (retained && std::ranges::any_of(edge.target_copies,[&](const auto& id) {
                return id != c.data.input.summary().group.home_copy;
            })) ++c.out().unrouted_compiler_data_uses;
    }
    c.out().ordinary_consumers_routable &= !c.out().unrouted_compiler_data_uses;
    prepare(c);
    if (same_revision_data)
        same_revision_data->try_emplace(c.out().group, c.data.input.summary().dependency_digest,
            c.data.input.summary().dependency_digest_v1, c.data.input.summary().payload_equivalent);
    other_groups(c, same_revision_data);
    c.proof.control = &c.quiet;
    {
        detail::ScopedSwitchProofBudget proof_scope(c.proof);
        for (const auto& pair : c.data.request.pairs)
            for (const auto& id : {pair.home, pair.member})
                if (!c.inputs.contains(id))
                    capture_input(c, c.role(id));
    }
    c.out().native_proof_steps = c.proof.steps;
    c.out().native_proof_staging_peak = c.proof.staging_peak;
    c.out().native_proof_retained = c.proof.retained;
    fields(c);
    compare_roles(c);
    finish(c);
    detail::task_progress(control, "replicated-policy-review-ready", 1, 1);
    return ReplicatedPolicyReview(std::move(data));
}
} // namespace diffzilla::diff
