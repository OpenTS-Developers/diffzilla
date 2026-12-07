#include "review_work.hpp"
#include "project_read_access.hpp"
#include "diff_replicated_lifecycle.hpp"
#include "weak_compiler_bytes.hpp"
#include "diffzilla/weak.hpp"
#include "project_read_access.hpp"
#include "replicated_image_index.hpp"
#include "switch_storage_budget.hpp"
#include "switch_storage_v2.hpp"
#include "text_format.hpp"
#include <Zydis/Zydis.h>
#include <algorithm>
#include <deque>
#include <map>
#include <set>
#include <tuple>
namespace diffzilla::diff
{
struct ReplicatedLifecycleReviewData {
    ProjectReadView model;
    std::shared_ptr<const PeImage> image;
    ReplicatedDataReview input;
    std::shared_ptr<const PostLinkPatchSet> compiler;
    ReplicatedLifecycleReviewSummary summary;
    ReplicatedLifecycleReviewData(ProjectReadView p, std::shared_ptr<const PeImage> i, ReplicatedDataReview r)
        : model(std::move(p)), image(std::move(i)), input(std::move(r)), compiler(input.compiler_bytes())
    {
    }
};
namespace
{
void need(bool yes, std::string_view text)
{
    if (!yes)
        throw ValidationError("Replicated lifecycle review: " + std::string(text));
}
bool function(ReplicatedRoleKind k)
{
    return k == ReplicatedRoleKind::Initializer || k == ReplicatedRoleKind::InitializerHelper ||
           k == ReplicatedRoleKind::Destructor || k == ReplicatedRoleKind::DestructorHelper;
}
bool intersects(std::uint64_t a, std::uint64_t b, std::uint64_t c, std::uint64_t d) { return a < d && c < b; }
// Half-open spans sorted by start with a running maximum end. A query returns the overlapping items' indices in
// the order they were added, so callers keep the records' order. C charges the work (step) and memory (charge).
struct Overlaps {
    struct Item {
        std::uint64_t start, end, max_end = 0;
        std::size_t index = 0;
    };
    std::vector<Item> items;
    template <class C> void add(std::uint64_t start, std::uint64_t end, std::size_t index, C& c)
    {
        c.step();
        c.charge(2 * sizeof(Item));
        items.push_back({start, end, 0, index});
    }
    template <class C> void finish(C& c)
    {
        std::size_t levels = 1;
        for (auto n = items.size(); n > 1; n >>= 1)
            ++levels;
        c.step(items.size() * levels);
        std::ranges::sort(items, {}, &Item::start);
        std::uint64_t high = 0;
        for (auto& item : items)
            item.max_end = high = std::max(high, item.end);
    }
    template <class C> std::vector<std::size_t> overlapping(std::uint64_t begin, std::uint64_t end, C& c) const
    {
        std::vector<std::size_t> out;
        auto it = std::lower_bound(items.begin(), items.end(), end,
                                   [](const Item& item, std::uint64_t value) { return item.start < value; });
        while (it != items.begin()) {
            --it;
            c.step();
            if (it->max_end <= begin)
                break;
            if (intersects(begin, end, it->start, it->end))
                out.push_back(it->index);
        }
        std::ranges::sort(out);
        return out;
    }
};
struct Context {
    ReplicatedLifecycleReviewData& data;
    ReplicatedLifecycleReviewLimits limits;
    const NativeTaskControl* control;
    bool runtime_pass = false;
    std::optional<review_detail::ReplicatedImageIndex> image_index;
    std::map<std::string_view, const ProjectSymbol*> symbols;
    std::map<std::string_view, const Contribution*> owners;
    std::map<std::uint32_t, std::vector<const ProjectReference*>> fields;
    std::map<std::string_view, std::vector<std::size_t>> symbolic_nodes;
    std::map<std::string_view, std::vector<std::string_view>> symbolic_copies;
    std::map<std::string_view, std::vector<std::size_t>> owner_nodes;
    std::map<std::string_view, std::vector<std::string_view>> owner_copies;
    std::set<StableId> contextual_refs, storage_functions;
    std::map<StableId, std::optional<FunctionSwitchStorage>> layouts;
    const std::map<StableId, std::optional<FunctionSwitchStorage>>* verified_layouts = nullptr;
    std::set<StableId, std::less<>>* named_symbols = nullptr;
    std::vector<ImageRange> covered;
    std::vector<ImageRange> initializers; // Every group's initializer roles with an extent.
    std::vector<std::string> dependency_facts, dependency_facts_v2;
    std::size_t node_bytes = 0;
    detail::SwitchProofBudget native_budget;
    NativeTaskControl quiet;
    const ProjectReadView& model() const { return data.model; }
    const PeImage& image() const { return *data.image; }
    const ReplicatedDataReviewSummary& input() const { return data.input.summary(); }
    ReplicatedLifecycleReviewSummary& out() { return data.summary; }
    std::vector<std::byte> read(Rva start, std::size_t count)
    {
        need(bool(data.compiler), "The compiler bytes to read have no source");
        PostLinkLimits read_limits;
        read_limits.working_bytes = data.compiler->retained_bytes() + limits.retained_bytes - out().retained_bytes;
        read_limits.read_bytes = count;
        const auto work = 128 + 4 * image().sections().size() + 8 * data.compiler->records().size() + count / 4096;
        step(work);
        read_limits.work = work;
        NativeTaskControl silent;
        if (control) silent.stop_token = control->stop_token;
        return read_pre_link(image(), *data.compiler, PostLinkLocation::Rva, start.value, count,
                             read_limits, &silent).bytes;
    }
    bool uses_compiler() const noexcept { return bool(data.compiler) && !runtime_pass; }
    bool original_partition(Rva start, std::uint64_t size)
    {
        PostLinkLimits admission;
        admission.working_bytes = data.compiler->retained_bytes() + limits.retained_bytes - out().retained_bytes;
        admission.read_bytes = static_cast<std::size_t>(size);
        const auto work = 128 + 4 * image().sections().size() + 8 * data.compiler->records().size() + size / 4096;
        step(static_cast<std::size_t>(work)); admission.work = static_cast<std::size_t>(work);
        const auto range = inspect_post_link_range(image(), *data.compiler, PostLinkLocation::Rva,
            start.value, size, admission, &quiet);
        charge(4 * (range.backing.size() * sizeof(PostLinkPart) + range.intersections.size() * sizeof(PostLinkIntersection)));
        for (const auto& hit : range.intersections) {
            step();
            const auto bytes = data.compiler->preimage(hit.record);
            if (!bytes) return false;
            const auto part = std::lower_bound(range.backing.begin(), range.backing.end(), hit.offset,
                [&](const auto& p, auto at) { step(); return p.patch_offset + p.size <= at; });
            need(part != range.backing.end() && hit.offset >= part->patch_offset &&
                 hit.size <= part->size - (hit.offset - part->patch_offset), "invalid original partition backing");
            const auto file = part->file_offset + hit.offset - part->patch_offset;
            for (std::size_t at = 0; at < hit.size;) {
                step(); const auto n = std::min<std::size_t>(65536, static_cast<std::size_t>(hit.size) - at);
                const auto raw = image().bytes().subspan(static_cast<std::size_t>(file) + at, n);
                const auto preimage = bytes->subspan(static_cast<std::size_t>(hit.patch_offset) + at, n);
                if (!std::equal(raw.begin(), raw.end(), preimage.begin())) return false;
                at += n;
            }
        }
        return true;
    }
    void step(std::size_t n = 1)
    {
        detail::task_checkpoint(control);
        if (n > limits.visits - out().visits)
            throw ExportLimitError("Lifecycle work limit exceeded");
        out().visits += n;
    }
    void charge(std::size_t n)
    {
        if (n > limits.retained_bytes - out().retained_bytes)
            throw ExportLimitError("Lifecycle memory limit exceeded");
        out().retained_bytes += n;
    }
    void text(std::string_view s)
    {
        need(s.size() <= limits.retained_bytes / 4, "text exceeds budget");
        charge(s.size() * 4 + 64);
    }
    void issue(std::string code, std::string id, std::string message, Severity severity = Severity::Error)
    {
        need(out().diagnostics.size() < 4096, "diagnostic limit exceeded");
        text(code);
        text(id);
        text(message);
        charge(2 * sizeof(Diagnostic));
        out().diagnostics.push_back({severity, std::move(code), std::move(id), {}, std::move(message)});
    }
    std::shared_ptr<const ProjectNameIndex> ids; // The model's fixed ID index, so a lookup is not a scan.
    template <class T> const T& get(const ProjectRecords<T>& rows, std::string_view id)
    {
        step();
        if constexpr (name_indexed_by_id<T>)
            if (!rows.has_id_index() && !ids)
                ids = model().fixed_name_index();
        if (rows.has_id_index() || (name_indexed_by_id<T> && ids)) {
            if (const auto* row = find_by_id(ids.get(), rows, id))
                return *row;
        } else
            for (const auto& row : rows) {
                step();
                if (row.id == id)
                    return row;
            }
        throw ValidationError("Lifecycle dependency is missing from the mapping: " + std::string(id));
    }
    const ProjectSymbol& symbol(std::string_view id)
    {
        step();
        const auto at = symbols.find(id);
        need(at != symbols.end(), "symbol disappeared");
        return *at->second;
    }
    const Contribution& owner(std::string_view id)
    {
        step();
        const auto at = owners.find(id);
        need(at != owners.end(), "owner disappeared");
        return *at->second;
    }
    // A fact both generations of the digest frame the same way.
    void fact(std::initializer_list<std::string_view> values)
    {
        std::string value;
        for (auto v : values) {
            step();
            text(v);
            value += std::to_string(v.size()) + ":" + std::string(v);
        }
        charge(2 * sizeof(std::string) + value.size());
        dependency_facts_v2.push_back(value);
        dependency_facts.push_back(std::move(value));
    }
    // A fact generation 1 frames as `first` and generation 2 as `second`.
    void fact(std::initializer_list<std::string_view> first, std::initializer_list<std::string_view> second)
    {
        std::string value;
        for (auto v : first) {
            step();
            text(v);
            value += std::to_string(v.size()) + ":" + std::string(v);
        }
        charge(2 * sizeof(std::string));
        dependency_facts.push_back(std::move(value));
        value.clear();
        for (auto v : second)
            value += std::to_string(v.size()) + ":" + std::string(v);
        charge(2 * sizeof(std::string) + value.size());
        dependency_facts_v2.push_back(std::move(value));
    }
    // Nodes and copies by address. Nodes are only added while they are captured, so the node index is rebuilt
    // when their count changes; copies come from the data review and do not change.
    Overlaps node_spans, copy_spans;
    std::size_t indexed_nodes = static_cast<std::size_t>(-1);
    bool copies_indexed = false;
    std::vector<std::size_t> nodes(std::uint64_t begin, std::uint64_t end)
    {
        if (indexed_nodes != out().nodes.size()) {
            node_spans.items.clear();
            for (std::size_t n = 0; n < out().nodes.size(); ++n) {
                const auto& node = out().nodes[n];
                if (node.extent_confirmed)
                    node_spans.add(node.start.value, std::uint64_t(node.start.value) + node.size, n, *this);
            }
            node_spans.finish(*this);
            indexed_nodes = out().nodes.size();
        }
        auto result = node_spans.overlapping(begin, end, *this);
        charge(2 * sizeof(std::size_t) * result.size());
        return result;
    }
    std::vector<StableId> copies(std::optional<TargetValue> value)
    {
        std::vector<StableId> result;
        if (!value || value->absolute)
            return result;
        if (!copies_indexed) {
            for (std::size_t n = 0; n < input().copies.size(); ++n) {
                const auto& copy = input().copies[n];
                if (copy.size && *copy.size <= std::uint64_t(UINT32_MAX) + 1 - copy.original.start.value)
                    copy_spans.add(copy.original.start.value, std::uint64_t(copy.original.start.value) + *copy.size, n,
                                   *this);
            }
            copy_spans.finish(*this);
            copies_indexed = true;
        }
        for (const auto n : copy_spans.overlapping(value->value, std::uint64_t(value->value) + 1, *this)) {
            const auto& copy = input().copies[n];
            text(copy.original.id);
            result.push_back(copy.original.id);
        }
        return result;
    }
    std::optional<TargetValue> intended(const ProjectReference& r)
    {
        if (r.target_id.empty())
            return {};
        std::optional<TargetValue> target;
        if (r.target_id.starts_with("anchor:"))
            target = owner(std::string_view(r.target_id).substr(7)).rva;
        else {
            const auto& s = symbol(r.target_id);
            if (s.absolute_value)
                target = TargetValue(*s.absolute_value, true);
            else if (s.rva)
                target = *s.rva;
        }
        if (!target)
            return {};
        const auto value = std::int64_t(target->value) + r.addend;
        if (value < 0 || value > UINT32_MAX)
            return {};
        target->value = static_cast<std::uint32_t>(value);
        return target;
    }
    std::uint32_t word(std::uint32_t offset) const
    {
        std::uint32_t value = 0;
        const auto bytes = image().bytes().subspan(offset, 4);
        for (unsigned n = 0; n < 4; ++n)
            value |= std::to_integer<std::uint32_t>(bytes[n]) << (8 * n);
        return value;
    }
    std::uint32_t current_word(const ProjectReference& r, std::uint32_t file)
    {
        if (!uses_compiler()) return word(file);
        const auto bytes = read(r.source, 4);
        std::uint32_t value = 0;
        for (unsigned n = 0; n < 4; ++n)
            value |= std::to_integer<std::uint32_t>(bytes[n]) << (8 * n);
        return value;
    }
    std::optional<TargetValue> observed(const ProjectReference& r, std::optional<TargetValue> want, std::uint32_t raw)
    {
        if (want && want->absolute) {
            if (r.kind != RelocationKind::Dir32)
                return {};
            return TargetValue(raw, true);
        }
        const auto value = r.kind == RelocationKind::Dir32
                               ? std::int64_t(raw) - image().image_base()
                               : std::int64_t(r.source.value) + 4 + static_cast<std::int32_t>(raw);
        if (value < 0 || value > UINT32_MAX)
            return {};
        return TargetValue(Rva{static_cast<std::uint32_t>(value)});
    }
    // Owners by address, built on first use: the owners are all known once the review is prepared.
    Overlaps owner_spans;
    std::vector<const Contribution*> owner_rows;
    bool owners_indexed = false;
    // Whether an owner other than `id` overlaps [begin, end).
    bool other_owner(std::uint64_t begin, std::uint64_t end, std::string_view id)
    {
        if (!owners_indexed) {
            for (const auto& [key, other] : owners) {
                if (other->size)
                    owner_spans.add(other->rva.value, std::uint64_t(other->rva.value) + other->size, owner_rows.size(),
                                    *this);
                owner_rows.push_back(other);
            }
            owner_spans.finish(*this);
            owners_indexed = true;
        }
        for (const auto n : owner_spans.overlapping(begin, end, *this))
            if (owner_rows[n]->id != id)
                return true;
        return false;
    }
    bool original(const ProjectReference& r, std::optional<TargetValue>& actual)
    {
        const auto at = image_index->file_offset(r.source, 4, *this);
        const auto want = intended(r);
        if (!at)
            return false;
        const auto raw = observed(r, want, word(*at));
        actual = observed(r, want, current_word(r, *at));
        const auto found = owners.find(r.contribution_id);
        if (found == owners.end())
            return false;
        const auto& allocation = *found->second;
        if (allocation.kind == SectionKind::Bss || r.source.value < allocation.rva.value ||
            std::uint64_t(r.source.value) + 4 > std::uint64_t(allocation.rva.value) + allocation.size)
            return false;
        if (other_owner(r.source.value, std::uint64_t(r.source.value) + 4, allocation.id))
            return false;
        auto at_field = fields.lower_bound(r.source.value > 3 ? r.source.value - 3 : 0);
        for (; at_field != fields.end() && at_field->first < std::uint64_t(r.source.value) + 4; ++at_field)
            for (const auto* other : at_field->second) {
                step();
                if (other->id != r.id && other->state == diffzilla::ReferenceState::Accepted)
                    return false;
            }
        if (r.state == diffzilla::ReferenceState::Rejected)
            return true;
        return r.state == diffzilla::ReferenceState::Accepted &&
               (runtime_pass || (want && actual && *want == *actual)) &&
               (!r.observed_target || (raw && !raw->absolute && raw->value == r.observed_target->value)) &&
               (!r.observed_absolute_value || (raw && raw->absolute && raw->value == *r.observed_absolute_value));
    }
    const ProjectReference* field(Rva source, RelocationKind kind, std::uint8_t width)
    {
        if (width != 4)
            return nullptr;
        step();
        const auto at = fields.find(source.value);
        if (at == fields.end() || at->second.size() != 1)
            return nullptr;
        return at->second[0]->kind == kind ? at->second[0] : nullptr;
    }
    template <class Map, class Value> void index_target(Map& map, std::string_view id, Value value)
    {
        step();
        charge(128);
        auto& values = map[id];
        step(values.size());
        if (std::ranges::find(values, value) == values.end()) {
            charge(2 * sizeof(Value));
            values.push_back(value);
        }
    }
    bool has_symbolic(const ProjectReference& r)
    {
        step();
        if (r.state != diffzilla::ReferenceState::Accepted)
            return false;
        const bool anchor = r.target_id.starts_with("anchor:");
        const std::string_view id = anchor ? std::string_view(r.target_id).substr(7) : std::string_view(r.target_id);
        return anchor ? (owner_nodes.contains(id) || owner_copies.contains(id))
                      : (symbolic_nodes.contains(id) || symbolic_copies.contains(id));
    }
    void symbolic(ReplicatedLifecycleEdge& edge, const ProjectReference* original)
    {
        if (runtime_pass) return; // Compiler linkage is not a raw runtime use.
        if (!original || original->state != diffzilla::ReferenceState::Accepted)
            return;
        step();
        const auto& r = *original;
        const bool anchor = r.target_id.starts_with("anchor:");
        const std::string_view id = anchor ? std::string_view(r.target_id).substr(7) : std::string_view(r.target_id);
        const auto& node_index = anchor ? owner_nodes : symbolic_nodes;
        const auto& copy_index = anchor ? owner_copies : symbolic_copies;
        const auto node_at = node_index.find(id);
        if (node_at != node_index.end())
            for (auto n : node_at->second) {
                step();
                charge(2 * sizeof(std::size_t));
                edge.symbolic_target_nodes.push_back(n);
            }
        const auto copy_at = copy_index.find(id);
        if (copy_at != copy_index.end())
            for (auto copy : copy_at->second) {
                step();
                text(copy);
                charge(2 * sizeof(StableId));
                edge.symbolic_target_copies.emplace_back(copy);
            }
        if (anchor && (!edge.symbolic_target_nodes.empty() || !edge.symbolic_target_copies.empty())) {
            text(id);
            charge(2 * sizeof(StableId));
            edge.symbolic_target_owners.emplace_back(id);
        }
    }
    void edge(ReplicatedLifecycleEdge edge, const ProjectReference* original, std::string_view source_function = {})
    {
        bool original_relevant = false;
        if (uses_compiler() && original) {
            const auto& r = *original;
            if (const auto file = image_index->file_offset(r.source, 4, *this))
                edge.original_destination = observed(r, intended(r), word(*file));
            if (edge.original_destination && !edge.original_destination->absolute)
                original_relevant = !nodes(edge.original_destination->value,
                    std::uint64_t(edge.original_destination->value) + 1).empty() || !copies(edge.original_destination).empty();
        }
        if (edge.destination && !edge.destination->absolute) {
            edge.target_nodes = nodes(edge.destination->value, std::uint64_t(edge.destination->value) + 1);
            edge.target_copies = copies(edge.destination);
        }
        edge.source_nodes =
            nodes(edge.source.value, std::uint64_t(edge.source.value) + std::max<unsigned>(edge.width, 1));
        symbolic(edge, original);
        if (edge.source_nodes.empty() && edge.target_nodes.empty() && edge.target_copies.empty() &&
            edge.symbolic_target_nodes.empty() && edge.symbolic_target_copies.empty() && !original_relevant)
            return;
        need(out().edges.size() < limits.edges, "edge limit exceeded");
        charge(4 * sizeof(edge) + 1024);
        // Most decoded addresses belong to no group. Copy the IDs and reference only for retained edges.
        edge.source_function.assign(source_function);
        if (original) {
            for (std::string_view s : {original->id, original->contribution_id, original->target_id,
                                       original->provenance, original->file})
                text(s);
            edge.original = *original;
            edge.contextual |= contextual_refs.contains(original->id);
        }
        for (auto n : edge.source_nodes)
            edge.contextual |= out().nodes[n].contextual;
        for (auto n : edge.target_nodes)
            edge.contextual |= out().nodes[n].contextual;
        for (auto n : edge.symbolic_target_nodes) {
            step();
            edge.contextual |= out().nodes[n].contextual;
        }
        if (edge.symbolic_target_copies.size() > 1)
            edge.contextual = true;
        if (!edge.strong)
            ++out().address_hints;
        out().edges.push_back(std::move(edge));
    }
};
using Key = std::tuple<std::uint32_t, std::uint64_t, std::string_view, ReplicatedLifecycleNodeKind>;
void prepare(Context& c)
{
    c.charge(sizeof(ReplicatedLifecycleReviewData));
    if (c.uses_compiler()) {
        need(c.data.compiler->sha256() == c.input().compiler_patch_set_sha256,
             "data review and lifecycle compiler sources differ");
        c.charge(c.data.compiler->retained_bytes());
        c.out().compiler_patch_set_sha256 = c.data.compiler->sha256();
    }
    c.image_index.emplace(c.image(), c);
    for (const auto& s : c.model().symbols()) {
        c.step();
        c.charge(128);
        c.symbols.emplace(s.id, &s);
    }
    for (const auto& owner : c.model().contributions()) {
        c.step();
        c.charge(128);
        c.owners.emplace(owner.id, &owner);
    }
    for (const auto& r : c.model().references()) {
        c.step();
        c.charge(192);
        c.fields[r.source.value].push_back(&r);
    }
    for (const auto& choice : c.model().fold_choices()) {
        c.step();
        c.text(choice.reference_id);
        c.contextual_refs.insert(choice.reference_id);
    }
    if (c.control)
        c.quiet.stop_token = c.control->stop_token;
    if (!c.runtime_pass && c.model().required_features().contains("weak-externals")) {
        WeakModelLimits limits;
        limits.visited_records = std::min(limits.visited_records, c.limits.visits - c.out().visits);
        limits.retained_bytes = c.limits.retained_bytes - c.out().retained_bytes;
        const auto weak = c.data.compiler
            ? detail::weak_externals_with_bytes(c.model(), c.image(), c.data.compiler, limits,
                limits.retained_bytes + c.data.compiler->retained_bytes(), &c.quiet)
            : detail::weak_externals_for_context(c.model(), c.image(), limits, limits.retained_bytes, &c.quiet);
        c.step(weak.visited_records);
        c.charge(weak.retained_bytes);
        for (const auto& r : weak.projections) {
            c.step();
            c.text(r.reference_id);
            c.contextual_refs.insert(r.reference_id);
        }
        for (const auto& r : weak.ordinary_overrides) {
            c.step();
            c.text(r.reference_id);
            c.contextual_refs.insert(r.reference_id);
        }
    }
    for (const auto& table : c.model().extra_tables())
        if (table.path.starts_with("evidence/"))
            for (const auto& row : table.rows) {
                c.step();
                if (row.size() == 6 &&
                    (row[1] == "function-owned-switch-storage-v2" ||
                     row[1] == "function-owned-comparison-storage-v1")) {
                    c.text(row[2]);
                    c.storage_functions.insert(row[2]);
                }
            }
}
void capture_nodes(Context& c)
{
    std::map<Key, std::size_t> physical;
    for (const auto& role : c.input().lifecycle) {
        c.step();
        const auto kind = function(role.role)                                   ? ReplicatedLifecycleNodeKind::Function
                          : role.entity_kind == ReplicatedEntityKind::Reference ? ReplicatedLifecycleNodeKind::Slot
                                                                                : ReplicatedLifecycleNodeKind::Storage;
        const auto key = Key{role.start.value, role.size.value_or(0), role.owner, kind};
        auto at = physical.find(key);
        if (at == physical.end()) {
            need(c.out().nodes.size() < c.limits.nodes, "node limit exceeded");
            c.charge(4 * sizeof(ReplicatedLifecycleNode) + 2048);
            ReplicatedLifecycleNode node;
            node.kind = kind;
            node.owner = role.owner;
            node.start = role.start;
            node.size = role.size.value_or(0);
            const auto& owner = c.owner(role.owner);
            node.extent_confirmed =
                node.size && node.size <= std::uint64_t(UINT32_MAX) + 1 - node.start.value &&
                node.start.value >= owner.rva.value &&
                std::uint64_t(node.start.value) + node.size <= std::uint64_t(owner.rva.value) + owner.size &&
                std::uint64_t(node.start.value) + node.size <= c.image().image_size();
            if (!node.extent_confirmed)
                c.issue("lifecycle-extent", role.id, "Role needs a complete established original extent");
            else {
                node.unique_owner =
                    !c.other_owner(node.start.value, std::uint64_t(node.start.value) + node.size, owner.id);
                if (!node.unique_owner)
                    c.issue("lifecycle-owner", role.id, "Role has competing original ownership");
                const auto file = c.image_index->file_offset(node.start, node.size, c);
                node.backed = file.has_value();
                if (kind == ReplicatedLifecycleNodeKind::Storage && owner.kind == SectionKind::Bss &&
                    review_detail::loads_zero(*c.image_index, c.image(), node.start, node.size, c)) {
                    node.backed = true;
                    node.payload_sha256 = sha256("bss:" + std::to_string(node.size));
                } else if (!file)
                    c.issue("lifecycle-backing", role.id, "Role has no complete original file backing");
                else {
                    if (node.size > c.limits.total_code_bytes - c.node_bytes)
                        throw ExportLimitError("Lifecycle node-byte limit exceeded");
                    c.node_bytes += static_cast<std::size_t>(node.size);
                    c.step();
                    if (c.uses_compiler()) {
                        c.charge(2 * static_cast<std::size_t>(node.size));
                        node.payload_sha256 = sha256(c.read(node.start, static_cast<std::size_t>(node.size)));
                    } else
                        node.payload_sha256 = sha256(c.image().bytes().subspan(*file, static_cast<std::size_t>(node.size)));
                }
                if (kind == ReplicatedLifecycleNodeKind::Function &&
                    !c.image_index->executable(node.start, node.size, c))
                    c.issue("lifecycle-execute", role.id, "Function role is not inside one executable image mapping");
                if (c.image().entry_point().value >= node.start.value &&
                    c.image().entry_point().value < std::uint64_t(node.start.value) + node.size)
                    node.image_root = true;
                for (unsigned n = 0; n < 16; ++n) {
                    c.step();
                    const auto d = c.image().directory(static_cast<ImageDirectory>(n));
                    if (d.size && intersects(node.start.value, std::uint64_t(node.start.value) + node.size, d.rva,
                                             std::uint64_t(d.rva) + d.size))
                        node.image_root = true;
                }
            }
            at = physical.emplace(key, c.out().nodes.size()).first;
            c.out().nodes.push_back(std::move(node));
        }
        auto& node = c.out().nodes[at->second];
        c.text(role.id);
        c.text(role.copy);
        node.roles.push_back(role.id);
        node.copies.push_back(role.copy);
        node.contextual |= role.entity_kind == ReplicatedEntityKind::Emission;
        c.charge(4 * sizeof(ReplicatedLifecycleRoleFact) + 2048);
        for (std::string_view value :
             {role.entity, role.parent, role.unit, role.module, role.owner, role.raw_name, role.provenance})
            c.text(value);
        c.out().roles.push_back({role, at->second, false});
        if (role.role == ReplicatedRoleKind::Initializer) {
            if (role.copy == c.input().group.home_copy)
                c.out().home_has_initializer = true;
            else
                c.out().nonhome_has_initializer = true;
        }
    }
    ReplicatedLimits limits;
    limits.visited_records = std::min(limits.visited_records, c.limits.visits - c.out().visits);
    limits.retained_bytes = c.limits.retained_bytes - c.out().retained_bytes;
    const auto all = replicated_definitions(c.model(), limits, &c.quiet);
    c.step(all.visited_records);
    c.charge(all.retained_bytes);
    for (const auto& role : all.roles) {
        c.step();
        if (role.role == ReplicatedRoleKind::Initializer && role.size && *role.size &&
            *role.size <= std::uint64_t(UINT32_MAX) + 1 - role.start.value) {
            c.charge(2 * sizeof(ImageRange));
            c.initializers.push_back({role.start, std::uint64_t(role.start.value) + *role.size});
        }
    }
    std::set<StableId> selected;
    for (const auto& r : c.out().roles)
        selected.insert(r.original.id);
    // Roles, fold groups and symbols by address, so each node reads only what it overlaps, in the records' order.
    const auto end_of = [](Rva start, const std::optional<std::uint64_t>& size) {
        return size && *size <= std::uint64_t(UINT32_MAX) + 1 - start.value
                   ? std::uint64_t(start.value) + *size
                   : (size ? std::uint64_t(UINT32_MAX) + 1 : std::uint64_t(start.value) + 1);
    };
    Overlaps role_spans, fold_spans, symbol_spans;
    for (std::size_t n = 0; n < all.roles.size(); ++n)
        role_spans.add(all.roles[n].start.value, end_of(all.roles[n].start, all.roles[n].size), n, c);
    role_spans.finish(c);
    const auto folds = c.model().fold_groups();
    std::vector<const FoldGroup*> fold_rows;
    for (const auto& group : folds) {
        fold_spans.add(group.start.value, std::uint64_t(group.start.value) + group.size, fold_rows.size(), c);
        fold_rows.push_back(&group);
    }
    fold_spans.finish(c);
    std::vector<const ProjectSymbol*> symbol_rows;
    for (const auto& s : c.model().symbols()) {
        c.step();
        if (!s.rva)
            continue;
        symbol_spans.add(s.extent_start().value, end_of(*s.rva, s.size), symbol_rows.size(), c);
        symbol_rows.push_back(&s);
    }
    symbol_spans.finish(c);
    std::set<std::pair<std::size_t, std::string_view>> role_symbols;
    for (const auto& r : c.out().roles) {
        c.step();
        if (r.original.entity_kind == ReplicatedEntityKind::Symbol)
            role_symbols.emplace(r.node, r.original.entity);
    }
    for (auto& node : c.out().nodes) {
        bool home = false, nonhome = false;
        for (const auto& id : node.copies) {
            home |= id == c.input().group.home_copy;
            nonhome |= id != c.input().group.home_copy;
        }
        const auto node_end = std::uint64_t(node.start.value) + node.size;
        for (const auto n : role_spans.overlapping(node.start.value, node_end, c)) {
            const auto& role = all.roles[n];
            if (!selected.contains(role.id)) {
                c.text(role.id);
                node.other_roles.push_back(role.id);
                c.fact({"other-role", role.id, role.copy, role.entity, role.unit, role.owner,
                        std::to_string(role.start.value), role.size ? std::to_string(*role.size) : "unknown",
                        role.enabled ? "1" : "0"});
            }
        }
        node.shared = (home && nonhome) || !node.other_roles.empty();
        if (!fold_spans.overlapping(node.start.value, node_end, c).empty())
            node.contextual = true;
        const auto index = static_cast<std::size_t>(&node - c.out().nodes.data());
        for (const auto n : symbol_spans.overlapping(node.start.value, node_end, c)) {
            const auto& s = *symbol_rows[n];
            if (!role_symbols.contains({index, std::string_view(s.id)})) {
                c.text(s.id);
                node.aliases.push_back(s.id);
            }
        }
        node.nonhome_candidate = nonhome && !home && !node.shared && !node.contextual && node.extent_confirmed &&
                                 node.backed && node.unique_owner && !node.image_root;
        if (node.shared) {
            bool entry = false;
            for (const auto& r : c.out().roles)
                if (r.node == static_cast<std::size_t>(&node - c.out().nodes.data()))
                    entry |= r.original.role == ReplicatedRoleKind::Initializer ||
                             r.original.role == ReplicatedRoleKind::Destructor ||
                             r.original.role == ReplicatedRoleKind::InitializerSlot;
            c.issue("lifecycle-shared", node.roles.front(),
                    "Physical storage is also declared for a retained copy or another group",
                    entry ? Severity::Error : Severity::Warning);
        }
        if (node.image_root)
            c.issue("lifecycle-image-root", node.roles.front(),
                    "Role overlaps an original image entry or declared directory");
    }
}
void capture_symbolic_targets(Context& c)
{
    for (const auto& role : c.out().roles) {
        c.step();
        if (role.original.entity_kind == ReplicatedEntityKind::Symbol)
            c.index_target(c.symbolic_nodes, std::string_view(role.original.entity), role.node);
    }
    for (std::size_t n = 0; n < c.out().nodes.size(); ++n) {
        c.step();
        c.index_target(c.owner_nodes, std::string_view(c.out().nodes[n].owner), n);
        for (const auto& id : c.out().nodes[n].aliases)
            c.index_target(c.symbolic_nodes, std::string_view(id), n);
    }
    for (const auto& copy : c.input().copies) {
        c.step();
        c.index_target(c.symbolic_copies, std::string_view(copy.original.symbol), std::string_view(copy.original.id));
        c.index_target(c.owner_copies, std::string_view(copy.original.owner), std::string_view(copy.original.id));
    }
    for (const auto& alias : c.input().aliases) {
        c.step();
        for (const auto& copy : alias.copies)
            c.index_target(c.symbolic_copies, std::string_view(alias.symbol.id), std::string_view(copy));
    }
}
void native_edges(Context& c)
{
    for (const auto& r : c.model().references()) {
        c.step();
        auto value = c.intended(r);
        const auto file = c.image_index->file_offset(r.source, 4, c);
        auto actual = file ? c.observed(r, value, c.current_word(r, *file)) : std::nullopt;
        const auto raw = file && c.uses_compiler() ? c.observed(r, value, c.word(*file)) : std::nullopt;
        const bool raw_relevant = raw && !raw->absolute &&
            (!c.nodes(raw->value, std::uint64_t(raw->value) + 1).empty() || !c.copies(raw).empty());
        const auto target = actual && !actual->absolute ? c.nodes(actual->value, std::uint64_t(actual->value) + 1)
                                                        : std::vector<std::size_t>{};
        const auto source = c.nodes(r.source.value, std::uint64_t(r.source.value) + 4);
        if (source.empty() && target.empty() && c.copies(actual).empty() && !c.has_symbolic(r) && !raw_relevant)
            continue;
        ReplicatedLifecycleEdge edge;
        edge.kind = ReplicatedLifecycleEdgeKind::Field;
        edge.source = r.source;
        edge.width = 4;
        edge.destination = actual;
        edge.consistent = c.original(r, edge.destination);
        edge.strong = edge.consistent && actual && r.state == diffzilla::ReferenceState::Accepted;
        for (auto n : source) {
            const auto& node = c.out().nodes[n];
            if (r.source.value < node.start.value ||
                std::uint64_t(r.source.value) + 4 > std::uint64_t(node.start.value) + node.size) {
                c.out().nodes[n].nonhome_candidate = false;
                c.issue("lifecycle-crossing-field", r.id, "Field crosses a lifecycle extent");
            }
        }
        if (!edge.consistent)
            c.issue("lifecycle-field", r.id,
                    "Relevant original field, owner, observation or decision is incomplete/inconsistent");
        c.edge(std::move(edge), &r);
    }
}
std::vector<ImageRange> executable_ranges(Context& c, const ProjectSymbol& s, bool& complete)
{
    complete = true;
    if (!c.storage_functions.contains(s.id))
        return {{*s.rva, std::uint64_t(s.rva->value) + *s.size}};
    if (!c.runtime_pass && !c.layouts.contains(s.id)) {
        need(c.layouts.size() < c.limits.storage_owners, "The number of storage owners exceeds the mapping limit");
        std::optional<FunctionSwitchStorage> layout;
        {
            detail::ScopedSwitchProofStaging temporary(c.native_budget);
            layout = detail::function_storage_layout(c.model(), c.image(), s.id, &c.quiet,
                c.data.compiler ? &c.data.compiler : nullptr, c.named_symbols);
        }
        c.layouts.emplace(s.id, std::move(layout));
    }
    const auto& layouts = c.runtime_pass ? *c.verified_layouts : c.layouts;
    if (!layouts.contains(s.id)) { complete = false; return {}; }
    const auto& layout = layouts.at(s.id);
    if (c.runtime_pass && layout && !c.original_partition(layout->start,
            layout->storage_end - layout->start.value)) {
        complete = false;
        c.issue("runtime-native-partition", s.id,
            "The verification record for the compiler bytes does not confirm the storage ranges in the original");
        return {};
    }
    if (!layout) {
        complete = false;
        return {};
    }
    std::vector<ImageRange> ranges;
    for (const auto& range : layout->ranges) {
        c.step();
        const auto end = std::uint64_t(range.start.value) + range.size;
        if (range.kind == FunctionStorageRangeKind::Executable)
            ranges.push_back({range.start, end});
        else if (range.size) {
            c.charge(2 * sizeof(ImageRange));
            c.covered.push_back({range.start, end});
        }
    }
    return ranges;
}
void decoded_edge(Context& c, const ProjectSymbol& s, Rva instruction, Rva field, std::uint8_t width,
                  ReplicatedLifecycleEdgeKind kind, std::optional<TargetValue> destination, bool certain,
                  bool indexed = false, bool writes = false)
{
    ReplicatedLifecycleEdge edge;
    edge.kind = kind;
    edge.writes = writes;
    edge.source = field;
    edge.width = width;
    edge.instruction = instruction;
    edge.destination = destination;
    edge.strong = certain;
    edge.consistent = true;
    edge.indexed = indexed;
    const auto* original =
        c.field(field,
                kind == ReplicatedLifecycleEdgeKind::Call || kind == ReplicatedLifecycleEdgeKind::Branch
                    ? RelocationKind::Rel32
                    : RelocationKind::Dir32,
                width);
    if (original) {
        std::optional<TargetValue> actual;
        edge.consistent = c.original(*original, actual);
        if (!certain)
            edge.strong = edge.consistent && original->state == diffzilla::ReferenceState::Accepted;
        if (actual && actual->absolute && !certain)
            edge.destination = actual;
    }
    c.edge(std::move(edge), original, s.id);
}
void scan_code(Context& c)
{
    ZydisDecoder decoder;
    ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
    std::map<std::tuple<std::uint32_t, std::uint64_t, std::string_view>, const ProjectSymbol*> functions;
    for (const auto& s : c.model().symbols()) {
        c.step();
        if (s.kind != SymbolKind::Function || !s.rva)
            continue;
        if (!s.size || !*s.size || *s.size > c.limits.function_bytes ||
            *s.size > std::uint64_t(UINT32_MAX) + 1 - s.rva->value || s.contribution_id.empty()) {
            ++c.out().unscanned_functions;
            continue;
        }
        const auto key = std::tuple{s.rva->value, *s.size, std::string_view(s.contribution_id)};
        c.charge(128);
        const auto [at, inserted] = functions.emplace(key, &s);
        if (!inserted) {
            const bool old_storage = c.storage_functions.contains(at->second->id),
                       new_storage = c.storage_functions.contains(s.id);
            if ((new_storage && !old_storage) || (new_storage == old_storage && s.id < at->second->id))
                at->second = &s;
        }
    }
    for (const auto& [key, selected] : functions) {
        (void)key;
        const auto& s = *selected;
        c.step();
        need(c.out().functions_scanned < c.limits.functions, "function scan limit exceeded");
        const auto& owner = c.owner(s.contribution_id);
        if (owner.kind != SectionKind::Code || s.rva->value < owner.rva.value ||
            std::uint64_t(s.rva->value) + *s.size > std::uint64_t(owner.rva.value) + owner.size) {
            ++c.out().unscanned_functions;
            continue;
        }
        bool complete = true;
        std::vector<ImageRange> ranges;
        try {
            ranges = executable_ranges(c, s, complete);
        } catch (const ExportLimitError&) {
            throw;
        } catch (const ValidationError& e) {
            complete = false;
            c.issue("lifecycle-native-storage", s.id, e.what());
        }
        std::map<std::uint32_t, RelocationKind> decoded_fields;
        for (const auto& range : ranges) {
            c.step();
            const auto size = range.end - range.start.value;
            if (size > c.limits.total_code_bytes - c.out().code_bytes)
                throw ExportLimitError("Lifecycle code-byte limit exceeded");
            const auto file = c.image_index->file_offset(range.start, size, c);
            if (!file || !c.image_index->executable(range.start, size, c)) {
                complete = false;
                continue;
            }
            c.out().code_bytes += size;
            std::vector<std::byte> restored;
            if (c.uses_compiler()) {
                c.charge(2 * static_cast<std::size_t>(size));
                restored = c.read(range.start, static_cast<std::size_t>(size));
            }
            const auto bytes = c.uses_compiler() ? std::span<const std::byte>(restored)
                : c.image().bytes().subspan(*file, static_cast<std::size_t>(size));
            // Generation 2 leaves out the function's name and its allocation: the bytes it decodes are what count.
            const auto start = std::to_string(range.start.value), length = std::to_string(size),
                       digest = sha256(bytes);
            c.fact({"function", s.id, s.name, s.contribution_id, start, length, digest},
                   {"function", s.id, start, length, digest});
            std::size_t offset = 0;
            while (offset < bytes.size()) {
                c.step();
                if (++c.out().instructions > c.limits.instructions)
                    throw ExportLimitError("Lifecycle instruction limit exceeded");
                ZydisDecodedInstruction ins{};
                ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
                if (!ZYAN_SUCCESS(
                        ZydisDecoderDecodeFull(&decoder, bytes.data() + offset, bytes.size() - offset, &ins, ops))) {
                    complete = false;
                    break;
                }
                const auto at = range.start.value + static_cast<std::uint32_t>(offset);
                const bool call = ins.meta.category == ZYDIS_CATEGORY_CALL;
                const bool branch =
                    ins.meta.category == ZYDIS_CATEGORY_COND_BR || ins.meta.category == ZYDIS_CATEGORY_UNCOND_BR;
                bool direct = false;
                for (unsigned n = 0; n < ins.operand_count_visible; ++n) {
                    const auto& op = ops[n];
                    c.step();
                    if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && ins.raw.disp.size == 32) {
                        c.charge(128);
                        decoded_fields.emplace(at + ins.raw.disp.offset, RelocationKind::Dir32);
                    }
                    if (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && ins.raw.imm[0].size == 32) {
                        c.charge(128);
                        decoded_fields.emplace(at + ins.raw.imm[0].offset,
                                               op.imm.is_relative ? RelocationKind::Rel32 : RelocationKind::Dir32);
                    }
                    if (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && op.imm.is_relative) {
                        direct = true;
                        ZyanU64 target{};
                        std::optional<TargetValue> dest;
                        if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&ins, &op, at, &target)) && target <= UINT32_MAX)
                            dest = Rva{static_cast<std::uint32_t>(target)};
                        else
                            complete = false;
                        const auto width = static_cast<std::uint8_t>(ins.raw.imm[0].size / 8);
                        decoded_edge(c, s, Rva{at}, Rva{at + ins.raw.imm[0].offset}, width,
                                     call ? ReplicatedLifecycleEdgeKind::Call : ReplicatedLifecycleEdgeKind::Branch,
                                     dest, call || branch);
                    } else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && ins.raw.disp.size == 32 &&
                               op.mem.base == ZYDIS_REGISTER_NONE && op.mem.segment != ZYDIS_REGISTER_FS &&
                               op.mem.segment != ZYDIS_REGISTER_GS) {
                        const auto raw = static_cast<std::uint32_t>(op.mem.disp.value);
                        if (raw >= c.image().image_base() &&
                            std::uint64_t(raw) < std::uint64_t(c.image().image_base()) + c.image().image_size())
                            decoded_edge(c, s, Rva{at}, Rva{at + ins.raw.disp.offset}, 4,
                                         ReplicatedLifecycleEdgeKind::Memory, Rva{raw - c.image().image_base()}, true,
                                         op.mem.index != ZYDIS_REGISTER_NONE,
                                         (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0);
                    } else if (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && !op.imm.is_relative &&
                               ins.raw.imm[0].size == 32) {
                        const auto raw = static_cast<std::uint32_t>(op.imm.value.u);
                        if (raw >= c.image().image_base() &&
                            std::uint64_t(raw) < std::uint64_t(c.image().image_base()) + c.image().image_size())
                            decoded_edge(c, s, Rva{at}, Rva{at + ins.raw.imm[0].offset}, 4,
                                         ReplicatedLifecycleEdgeKind::Immediate, Rva{raw - c.image().image_base()},
                                         false);
                    }
                }
                if ((call || branch) && !direct)
                    ++c.out().indirect_transfers;
                offset += ins.length;
            }
        }
        auto field = c.fields.lower_bound(s.rva->value > 3 ? s.rva->value - 3 : 0);
        const auto end = std::uint64_t(s.rva->value) + *s.size;
        for (; field != c.fields.end() && field->first < end; ++field)
            for (const auto* r : field->second) {
                c.step();
                if (r->state == diffzilla::ReferenceState::Rejected)
                    continue;
                bool code_field = false;
                for (const auto& range : ranges) {
                    c.step();
                    if (intersects(r->source.value, std::uint64_t(r->source.value) + 4, range.start.value, range.end))
                        code_field = true;
                }
                const auto encoded = decoded_fields.find(r->source.value);
                if (code_field &&
                    (r->state != diffzilla::ReferenceState::Accepted || encoded == decoded_fields.end() ||
                     encoded->second != r->kind))
                    complete = false;
            }
        if (complete)
            for (const auto& range : ranges) {
                c.charge(2 * sizeof(ImageRange));
                c.covered.push_back(range);
            }
        ++c.out().functions_scanned;
        if (!complete)
            ++c.out().unscanned_functions;
        for (auto& node : c.out().nodes) {
            c.step();
            if (node.kind == ReplicatedLifecycleNodeKind::Function && node.owner == s.contribution_id &&
                node.start == *s.rva && node.size == *s.size) {
                node.decoded = complete;
                if (!complete) {
                    node.nonhome_candidate = false;
                    c.issue("lifecycle-decode", node.roles.front(),
                            "Function role has unproved code or native storage");
                }
            }
        }
    }
    for (auto& node : c.out().nodes) {
        c.step();
        if (node.kind == ReplicatedLifecycleNodeKind::Function && !node.decoded)
            node.nonhome_candidate = false;
    }
}
// A copy is a constant only while nothing but its own initializer writes it. A decoded instruction anywhere else
// whose memory operand it writes lies in a copy refuses the group, naming the copy's module, the instruction and
// the initializer it is outside of.
void written_copies(Context& c)
{
    c.out().copies_constant = true;
    for (const auto& edge : c.out().edges) {
        c.step();
        if (!edge.writes || edge.target_copies.empty())
            continue;
        for (const auto& copy_id : edge.target_copies) {
            c.step(c.out().roles.size());
            std::vector<const ReplicatedLifecycleRoleFact*> initializers;
            bool inside = false;
            for (const auto& role : c.out().roles)
                if (role.original.copy == copy_id && role.original.role == ReplicatedRoleKind::Initializer) {
                    initializers.push_back(&role);
                    inside |= std::ranges::find(edge.source_nodes, role.node) != edge.source_nodes.end();
                }
            if (inside)
                continue;
            c.out().copies_constant = false;
            const auto copy = std::ranges::find(c.input().copies, copy_id,
                                                [](const auto& value) { return value.original.id; });
            need(copy != c.input().copies.end(), "written copy disappeared");
            std::string module = copy->original.module;
            for (const auto& m : c.model().modules()) {
                c.step();
                if (m.id == copy->original.module)
                    module = m.name;
            }
            std::string outside;
            for (const auto* role : initializers)
                outside += (outside.empty() ? "" : " and ") +
                           (role->original.raw_name.empty() ? role->original.entity : role->original.raw_name);
            const auto at = std::uint64_t(c.image().image_base()) + (edge.instruction ? edge.instruction->value
                                                                                       : edge.source.value);
            c.issue("lifecycle-written-copy", copy_id,
                    module + "'s copy is written at " + detail::hex(at) + ", outside " +
                        (outside.empty() ? std::string("any initializer") : outside) + " (by " +
                        c.symbol(edge.source_function).name + ")");
        }
    }
}
// A copy with no initializer of its own (a constant with real bytes) joins only through its readers: a group
// member's initializer must read it. Equal bytes alone are a suggestion, not evidence; a copy whose symbol has the
// group's own linkage name is more than equal bytes and stands on its name. A group whose copies no group
// initializer reads at all is a data-only group, which stands on its records as before.
void unread_constants(Context& c)
{
    c.out().constants_read = true;
    auto spans = c.initializers;
    c.step(spans.size());
    std::ranges::sort(spans, {}, [](const auto& r) { return r.start.value; });
    const auto in_initializer = [&](std::uint32_t at) {
        auto next = std::ranges::upper_bound(spans, at, {}, [](const auto& r) { return r.start.value; });
        return next != spans.begin() && at < std::prev(next)->end;
    };
    std::set<std::string_view> read;
    for (const auto& edge : c.out().edges) {
        c.step();
        if (edge.target_copies.empty() || !in_initializer(edge.instruction ? edge.instruction->value : edge.source.value))
            continue;
        for (const auto& copy : edge.target_copies) {
            c.charge(128);
            read.insert(copy);
        }
    }
    if (read.empty())
        return;
    std::set<std::string_view> initialized;
    for (const auto& role : c.out().roles)
        if (role.original.role == ReplicatedRoleKind::Initializer)
            initialized.insert(role.original.copy);
    for (const auto& copy : c.input().copies) {
        c.step();
        const auto& id = copy.original.id;
        if (id == c.input().group.home_copy || initialized.contains(id) || read.contains(id) ||
            copy.original.raw_name == c.input().group.linkage_name)
            continue;
        c.out().constants_read = false;
        std::string module = copy.original.module;
        for (const auto& m : c.model().modules()) {
            c.step();
            if (m.id == copy.original.module)
                module = m.name;
        }
        c.issue("lifecycle-unread-constant", id,
                (copy.original.raw_name.empty() ? copy.original.symbol : copy.original.raw_name) + " in " + module +
                    " at " + detail::hex(std::uint64_t(c.image().image_base()) + copy.original.start.value) +
                    " has no initializer, and no group initializer reads it: equal bytes alone do not make it a copy");
    }
}
// Every module that includes the header gets its own copy, initializer and slot, so each member's parts lie in the
// copy's module: an initializer or destructor in another module, a slot in another module than its initializer, or
// an initializer that no recorded slot reaches refuses the group, naming the part and both modules.
void member_parts(Context& c)
{
    c.out().parts_in_place = true;
    const auto module_name = [&](const StableId& id) {
        for (const auto& m : c.model().modules()) {
            c.step();
            if (m.id == id)
                return m.name;
        }
        return std::string(id);
    };
    const auto name = [](const ReplicatedRole& r) { return r.raw_name.empty() ? std::string(r.entity) : r.raw_name; };
    std::map<StableId, const ReplicatedRole*> by_id;
    for (const auto& r : c.out().roles) {
        c.step();
        by_id.emplace(r.original.id, &r.original);
    }
    std::set<StableId> reached;
    for (const auto& r : c.out().roles)
        if (r.original.role == ReplicatedRoleKind::InitializerSlot && !r.original.parent.empty())
            reached.insert(r.original.parent);
    for (const auto& fact : c.out().roles) {
        c.step();
        const auto& r = fact.original;
        const auto copy = std::ranges::find(c.input().copies, r.copy, [](const auto& v) { return v.original.id; });
        if (copy == c.input().copies.end())
            continue;
        const bool function = r.role == ReplicatedRoleKind::Initializer || r.role == ReplicatedRoleKind::Destructor;
        const char* kind = r.role == ReplicatedRoleKind::Destructor ? "destructor " : "initializer ";
        if (function && r.module != copy->original.module) {
            c.out().parts_in_place = false;
            c.issue("lifecycle-part-module", r.id,
                    kind + name(r) + " in " + module_name(r.module) + ", copy in " + module_name(copy->original.module));
        }
        if (r.role == ReplicatedRoleKind::InitializerSlot && !r.parent.empty()) {
            const auto parent = by_id.find(r.parent);
            if (parent != by_id.end() && parent->second->module != r.module) {
                c.out().parts_in_place = false;
                c.issue("lifecycle-part-module", r.id,
                        "slot in " + module_name(r.module) + ", its initializer " + name(*parent->second) + " in " +
                            module_name(parent->second->module));
            }
        }
        if (r.role == ReplicatedRoleKind::Initializer && !reached.contains(r.id)) {
            c.out().parts_in_place = false;
            c.issue("lifecycle-unreached-initializer", r.id,
                    "no slot reaches " + name(r) + " in " + module_name(r.module) +
                        ": record the .CRT$XCU slot that points to it as its initializer-slot role");
        }
    }
}
void relationships(Context& c)
{
    std::map<StableId, const ReplicatedLifecycleRoleFact*> roles;
    for (const auto& r : c.out().roles) {
        c.step();
        c.charge(128);
        roles.emplace(r.original.id, &r);
    }
    c.out().declared_relationships_observed = true;
    for (auto& role : c.out().roles) {
        c.step();
        if (role.original.parent.empty()) {
            role.relationship_observed = true;
            continue;
        }
        const auto at = roles.find(role.original.parent);
        need(at != roles.end(), "role parent disappeared");
        const auto parent = at->second->node;
        if (role.original.role == ReplicatedRoleKind::InitializerSlot) {
            for (const auto& edge : c.out().edges) {
                c.step();
                if (!edge.original || edge.original->id != role.original.entity || !edge.strong || !edge.consistent ||
                    edge.contextual)
                    continue;
                const auto& p = at->second->original;
                if (p.entity_kind == ReplicatedEntityKind::Symbol && edge.original->target_id == p.entity &&
                    edge.original->addend == 0)
                    role.relationship_observed = true;
            }
        } else {
            c.charge(1024);
            std::deque<std::size_t> pending{parent};
            std::set<std::size_t> seen{parent};
            while (!pending.empty() && !role.relationship_observed) {
                const auto current = pending.front();
                pending.pop_front();
                c.step();
                for (const auto& edge : c.out().edges) {
                    c.step();
                    c.step(edge.source_nodes.size());
                    if (!edge.strong || !edge.consistent || edge.contextual ||
                        std::ranges::find(edge.source_nodes, current) == edge.source_nodes.end())
                        continue;
                    for (auto target : edge.target_nodes) {
                        c.step();
                        if (target == role.node) {
                            role.relationship_observed = true;
                            break;
                        }
                        c.step(c.out().nodes[target].copies.size());
                        if (std::ranges::find(c.out().nodes[target].copies, role.original.copy) !=
                                c.out().nodes[target].copies.end() &&
                            !seen.contains(target)) {
                            c.charge(128);
                            seen.insert(target);
                            pending.push_back(target);
                        }
                    }
                }
            }
        }
        if (!role.relationship_observed) {
            c.out().declared_relationships_observed = false;
            c.issue("lifecycle-parent-use", role.original.id,
                    "Declared relationship lacks a matching observed use in this scope");
        }
    }
    bool changed = true;
    for (auto& node : c.out().nodes) {
        if (node.contextual || !node.extent_confirmed || !node.backed || !node.unique_owner)
            node.nonhome_candidate = false;
    }
    while (changed) {
        changed = false;
        for (const auto& edge : c.out().edges) {
            c.step();
            if (!edge.strong && edge.symbolic_target_nodes.empty())
                continue;
            bool retained = edge.source_nodes.empty() || edge.contextual || !edge.consistent;
            for (auto n : edge.source_nodes) {
                c.step();
                retained |= !c.out().nodes[n].nonhome_candidate;
            }
            if (!retained)
                continue;
            const auto retain = [&](std::size_t n) {
                c.step();
                auto& node = c.out().nodes[n];
                if (node.nonhome_candidate) {
                    node.nonhome_candidate = false;
                    node.retained_by_known_use = true;
                    changed = true;
                }
            };
            if (edge.strong)
                for (auto n : edge.target_nodes)
                    retain(n);
            // Linkage needs the named definition independently of the resolved
            // address. Keep it even when accepted intent and bytes disagree.
            for (auto n : edge.symbolic_target_nodes)
                retain(n);
        }
        // A retained overlapping physical range also prevents whole-span omission.
        for (std::size_t a = 0; a < c.out().nodes.size(); ++a)
            if (c.out().nodes[a].nonhome_candidate)
                for (std::size_t b = 0; b < c.out().nodes.size(); ++b) {
                    c.step();
                    if (a == b || c.out().nodes[b].nonhome_candidate)
                        continue;
                    const auto& one = c.out().nodes[a];
                    const auto& two = c.out().nodes[b];
                    if (intersects(one.start.value, std::uint64_t(one.start.value) + one.size, two.start.value,
                                   std::uint64_t(two.start.value) + two.size)) {
                        c.out().nodes[a].nonhome_candidate = false;
                        c.out().nodes[a].retained_by_known_use = true;
                        changed = true;
                        break;
                    }
                }
    }
    bool any = false;
    c.step(c.out().edges.size() + c.out().nodes.size());
    c.out().known_consumer_closed = c.out().declared_relationships_observed && !c.out().roles.empty() &&
        std::ranges::all_of(c.out().edges, [](const auto& e) { return e.consistent; }) &&
        std::ranges::all_of(c.out().nodes, [](const auto& n) {
            return n.kind != ReplicatedLifecycleNodeKind::Function || n.decoded;
        });
    for (const auto& r : c.out().roles)
        if (r.original.copy != c.input().group.home_copy && r.original.enabled &&
            (r.original.role == ReplicatedRoleKind::Initializer || r.original.role == ReplicatedRoleKind::Destructor ||
             r.original.role == ReplicatedRoleKind::InitializerSlot)) {
            any = true;
            const auto& node = c.out().nodes[r.node];
            if (!node.nonhome_candidate)
                c.out().known_consumer_closed = false;
        }
    if (!any)
        c.out().known_consumer_closed = false;
    written_copies(c);
    unread_constants(c);
    member_parts(c);
}
void finish(Context& c)
{
    // Count physical code-section coverage; shared function aliases count once.
    c.charge((3 * c.covered.size() + 1) * sizeof(ImageRange));
    auto ranges = c.covered;
    std::size_t levels = 0;
    for (auto n = ranges.size(); n > 1; n >>= 1)
        ++levels;
    c.step(ranges.size() * levels);
    std::ranges::sort(ranges, {}, [](const auto& r) { return r.start.value; });
    std::vector<ImageRange> merged;
    for (const auto& r : ranges) {
        c.step();
        if (merged.empty() || r.start.value > merged.back().end)
            merged.push_back(r);
        else
            merged.back().end = std::max(merged.back().end, r.end);
    }
    for (const auto& section : c.image().sections()) {
        c.step();
        if (!(section.characteristics & 0x20000020u))
            continue;
        const auto end = std::uint64_t(section.rva) + std::max(section.raw_size, section.virtual_size);
        std::uint64_t covered = 0;
        for (const auto& range : merged) {
            c.step();
            const auto lo = std::max<std::uint64_t>(range.start.value, section.rva);
            const auto hi = std::min(range.end, end);
            if (lo < hi)
                covered += hi - lo;
        }
        c.out().unscanned_executable_bytes += end - section.rva - covered;
    }
    for (unsigned n = 0; n < 16; ++n) {
        c.step();
        const auto d = c.image().directory(static_cast<ImageDirectory>(n));
        if (d.size && n != 5 && n != 6)
            ++c.out().unparsed_image_roots;
    }
    c.fact({"replicated-lifecycle-v2", c.input().dependency_digest_v1, c.image().sha256()},
           {"replicated-lifecycle-v3", c.input().dependency_digest, c.image().sha256()});
    // A role's raw name is its entity's name in the mapping, so generation 2 leaves it out.
    for (const auto& role : c.out().roles)
        c.fact({"role", role.original.id, role.original.copy, role.original.entity, role.original.parent,
                role.original.unit, role.original.raw_name, role.original.enabled ? "1" : "0",
                role.relationship_observed ? "1" : "0"},
               {"role", role.original.id, role.original.copy, role.original.entity, role.original.parent,
                role.original.unit, role.original.enabled ? "1" : "0", role.relationship_observed ? "1" : "0"});
    for (const auto& node : c.out().nodes)
        c.fact({"node", node.owner, std::to_string(node.start.value), std::to_string(node.size), node.payload_sha256,
                node.nonhome_candidate ? "1" : "0", node.shared ? "1" : "0", node.contextual ? "1" : "0"});
    for (const auto& edge : c.out().edges)
        c.fact({"edge", std::to_string(edge.source.value), std::to_string(static_cast<int>(edge.kind)),
                edge.original ? edge.original->id : "", edge.original ? edge.original->target_id : "",
                edge.original ? std::to_string(edge.original->addend) : "",
                edge.original ? std::to_string(static_cast<int>(edge.original->kind)) : "",
                edge.original ? std::to_string(static_cast<int>(edge.original->state)) : "",
                edge.destination ? std::to_string(edge.destination->value) : "",
                edge.destination && edge.destination->absolute ? "fixed" : "image", edge.strong ? "1" : "0",
                edge.consistent ? "1" : "0", edge.contextual ? "1" : "0"});
    for (const auto& edge : c.out().edges) {
        if (c.uses_compiler() && edge.original) {
            const auto& r = *edge.original;
            c.fact({"compiler-reference-v1", r.id, r.contribution_id,
                r.observed_target ? std::to_string(r.observed_target->value) : "",
                r.observed_absolute_value ? std::to_string(*r.observed_absolute_value) : "",
                r.provenance, r.file, std::to_string(r.line)});
        }
        if (c.uses_compiler())
            c.fact({"original-edge", std::to_string(edge.source.value), std::to_string(static_cast<int>(edge.kind)),
                edge.original ? edge.original->id : "",
                edge.original_destination ? std::to_string(edge.original_destination->value) : "",
                edge.original_destination && edge.original_destination->absolute ? "fixed" : "image"});
        for (auto n : edge.symbolic_target_nodes) {
            c.step();
            const auto& node = c.out().nodes[n];
            c.fact({"symbolic-node", edge.original ? edge.original->id : "", node.owner,
                    std::to_string(node.start.value), std::to_string(node.size)});
        }
        for (const auto& id : edge.symbolic_target_copies) {
            c.step();
            c.fact({"symbolic-copy", edge.original ? edge.original->id : "", id});
        }
    }
    for (const auto& edge : c.out().edges)
        for (const auto& owner : edge.symbolic_target_owners) {
            c.step();
            c.fact({"symbolic-owner", edge.original ? edge.original->id : "", owner});
        }
    c.fact({"coverage", std::to_string(c.out().unscanned_functions), std::to_string(c.out().unscanned_executable_bytes),
            std::to_string(c.out().indirect_transfers), std::to_string(c.out().unparsed_image_roots)});
    std::size_t sort = 0;
    for (auto n = c.dependency_facts.size(); n > 1; n >>= 1)
        ++sort;
    c.step(c.dependency_facts.size() * sort);
    std::ranges::sort(c.dependency_facts);
    std::string frame;
    for (const auto& fact : c.dependency_facts) {
        c.step();
        c.text(fact);
        frame += std::to_string(fact.size()) + ":" + fact;
    }
    c.out().dependency_digest_v1 = sha256(frame);
    // Generation 2 has the same number of facts, which the steps above already bound.
    std::ranges::sort(c.dependency_facts_v2);
    frame.clear();
    for (const auto& fact : c.dependency_facts_v2)
        frame += std::to_string(fact.size()) + ":" + fact;
    c.charge(frame.size());
    c.out().dependency_digest = sha256(frame);
}
void original_runtime(Context& current)
{
    // Borrow the exact immutable model, image and compiler proof results. Raw
    // observations and decoded runtime uses get their own graph, never a fake PE.
    ReplicatedLifecycleReviewData raw(current.data.model, current.data.image, current.data.input);
    auto limits = current.limits;
    limits.visits -= current.out().visits;
    limits.retained_bytes -= current.out().retained_bytes;
    Context c{raw, limits, current.control, true};
    c.verified_layouts = &current.layouts;
    c.out().group = current.out().group;
    c.out().image_sha256 = current.image().sha256();
    prepare(c);
    capture_nodes(c);
    capture_symbolic_targets(c);
    native_edges(c);
    scan_code(c);
    // No compiler parent/linkage inference is applied to factual raw uses.
    finish(c);
    need(c.out().nodes.size() == current.out().nodes.size(), "runtime physical node roster differs");
    std::vector<unsigned char> candidates;
    c.charge(c.out().nodes.size() * 2);
    for (std::size_t n = 0; n < c.out().nodes.size(); ++n) {
        c.step(); const auto& expected = current.out().nodes[n]; auto& node = c.out().nodes[n];
        need(node.owner == expected.owner && node.start == expected.start && node.size == expected.size &&
             node.kind == expected.kind, "runtime physical node identity differs");
        candidates.push_back(expected.nonhome_candidate && node.extent_confirmed && node.backed &&
            node.unique_owner && (node.kind != ReplicatedLifecycleNodeKind::Function || node.decoded));
    }
    const auto retained_source = [&](const ReplicatedLifecycleEdge& edge) {
        c.step(edge.source_nodes.size() + 1);
        return edge.source_nodes.empty() || !edge.consistent || std::ranges::any_of(edge.source_nodes,
            [&](auto n) { return !candidates.at(n); });
    };
    bool changed = true;
    while (changed) {
        changed = false;
        for (const auto& edge : c.out().edges) {
            c.step();
            if (!edge.strong || !retained_source(edge)) continue;
            for (auto n : edge.target_nodes) {
                c.step();
                if (candidates.at(n)) { candidates[n] = false; changed = true; }
            }
        }
        for (std::size_t a = 0; a < candidates.size(); ++a) if (candidates[a])
            for (std::size_t b = 0; b < candidates.size(); ++b) {
                c.step();
                if (a == b || candidates[b]) continue;
                const auto& one = c.out().nodes[a]; const auto& two = c.out().nodes[b];
                if (intersects(one.start.value,std::uint64_t(one.start.value)+one.size,
                               two.start.value,std::uint64_t(two.start.value)+two.size)) {
                    candidates[a] = false; changed = true; break;
                }
            }
    }
    ReplicatedOriginalRuntimeAudit audit;
    c.charge(sizeof(audit));
    audit.scope_checked = !c.out().unscanned_functions &&
        std::ranges::all_of(c.out().nodes, [](const auto& n) {
            return n.extent_confirmed && n.backed && n.unique_owner &&
                (n.kind != ReplicatedLifecycleNodeKind::Function || n.decoded);
        }) && std::ranges::all_of(c.out().edges, [](const auto& e) { return e.consistent; });
    // Both generations share the tail; only the header differs.
    std::string facts, header_v2;
    const auto fact = [&](std::initializer_list<std::string_view> values) {
        for (auto value : values) { c.step(); c.text(value);
            facts += std::to_string(value.size()) + ':' + std::string(value); }
    };
    fact({"replicated-original-runtime-v1",current.out().dependency_digest_v1,c.out().dependency_digest_v1,
          audit.scope_checked ? "1" : "0"});
    const auto header_v1 = facts.size();
    for (std::string_view value : {std::string_view("replicated-original-runtime-v2"),
             std::string_view(current.out().dependency_digest),std::string_view(c.out().dependency_digest),
             std::string_view(audit.scope_checked ? "1" : "0")})
        header_v2 += std::to_string(value.size()) + ':' + std::string(value);
    c.charge(header_v2.size());
    for (std::size_t n = 0; n < candidates.size(); ++n) {
        c.step(); auto& node = c.out().nodes[n];
        node.nonhome_candidate = candidates[n];
        node.retained_by_known_use = current.out().nodes[n].nonhome_candidate && !candidates[n];
        if (node.retained_by_known_use)
            for (const auto& role : node.roles) {
                c.text(role); c.charge(2 * sizeof(StableId)); audit.retained_roles.push_back(role);
                fact({"retain-role",role});
            }
    }
    std::map<std::string_view,const ReplicatedLifecycleEdge*> compiler_fields;
    for (const auto& edge : current.out().edges) {
        c.step();
        if (edge.kind == ReplicatedLifecycleEdgeKind::Field && edge.original && edge.consistent && !edge.contextual) {
            c.charge(128); compiler_fields.emplace(edge.original->id,&edge);
        }
    }
    for (std::size_t n = 0; n < c.out().edges.size(); ++n) {
        c.step(); const auto& edge = c.out().edges[n];
        if (!edge.strong || !retained_source(edge)) continue;
        c.step(edge.target_copies.size());
        if (std::ranges::any_of(edge.target_copies,[&](const auto& id) { return id != current.input().group.home_copy; })) {
            c.charge(2 * sizeof(std::size_t)); audit.nonhome_data_uses.push_back(n);
            fact({"nonhome-data",std::to_string(edge.source.value),std::to_string(static_cast<int>(edge.kind)),
                edge.original ? edge.original->id : ""});
            bool matched = false;
            if (edge.original && edge.original->state == diffzilla::ReferenceState::Accepted) {
                c.step(); const auto found = compiler_fields.find(edge.original->id);
                matched = found != compiler_fields.end() && found->second->destination == edge.destination;
            }
            if (!matched) {
                c.charge(2 * sizeof(std::size_t)); audit.unrouted_data_uses.push_back(n);
                fact({"unrouted-data",std::to_string(edge.source.value),std::to_string(static_cast<int>(edge.kind)),
                    edge.original ? edge.original->id : ""});
            }
        }
    }
    audit.role_omissions_compatible = audit.scope_checked && audit.retained_roles.empty();
    audit.dependency_digest_v1 = sha256(facts);
    audit.dependency_digest = sha256(header_v2 + facts.substr(header_v1));
    audit.instructions = c.out().instructions; audit.functions_scanned = c.out().functions_scanned;
    audit.unscanned_functions = c.out().unscanned_functions; audit.indirect_transfers = c.out().indirect_transfers;
    audit.code_bytes = c.out().code_bytes; audit.unscanned_executable_bytes = c.out().unscanned_executable_bytes;
    audit.nodes = std::move(c.out().nodes); audit.edges = std::move(c.out().edges);
    audit.diagnostics = std::move(c.out().diagnostics);
    audit.visits = c.out().visits; audit.retained_bytes = c.out().retained_bytes;
    current.step(audit.visits); current.charge(audit.retained_bytes);
    std::string joined, joined_v2;
    for (std::string_view value : {std::string_view("replicated-lifecycle-with-runtime-v1"),
             std::string_view(current.out().dependency_digest_v1),std::string_view(audit.dependency_digest_v1)}) {
        current.step(); current.text(value); joined += std::to_string(value.size()) + ':' + std::string(value);
    }
    for (std::string_view value : {std::string_view("replicated-lifecycle-with-runtime-v2"),
             std::string_view(current.out().dependency_digest),std::string_view(audit.dependency_digest)})
        joined_v2 += std::to_string(value.size()) + ':' + std::string(value);
    current.out().dependency_digest_v1 = sha256(joined);
    current.out().dependency_digest = sha256(joined_v2);
    current.out().original_runtime.emplace(std::move(audit));
}
} // namespace
const ReplicatedLifecycleReviewSummary& ReplicatedLifecycleReview::summary() const noexcept { return data_->summary; }
bool ReplicatedLifecycleReview::is_current(const ProjectReadView& model, const PeImage& image) const noexcept
{
    return detail::ProjectReadAccess::same_source(model, data_->model) && data_->input.is_current(model, image);
}
ReplicatedLifecycleReview review_replicated_lifecycle(ProjectReadView model, std::shared_ptr<const PeImage> image,
                                                      ReplicatedDataReview input,
                                                      ReplicatedLifecycleReviewLimits limits,
                                                      const NativeTaskControl* control,
                                                      std::set<StableId, std::less<>>* named_symbols)
{
    detail::task_checkpoint(control);
    need(image && input.is_current(model, *image), "data review is stale or original image changed");
    ReplicatedLifecycleReviewLimits max;
    const auto rows = detail::mapping_rows(detail::ProjectReadFields(model));
    max.visits = detail::scaled_visit_limit(max.visits, max.visits, rows);
    limits.visits = detail::scaled_visit_limit(limits.visits, ReplicatedLifecycleReviewLimits{}.visits, rows);
    max.retained_bytes = detail::scaled_byte_limit(max.retained_bytes, max.retained_bytes, rows);
    limits.retained_bytes = detail::scaled_byte_limit(limits.retained_bytes, ReplicatedLifecycleReviewLimits{}.retained_bytes, rows);
    need(limits.visits <= max.visits && limits.retained_bytes <= max.retained_bytes && limits.nodes <= max.nodes &&
             limits.edges <= max.edges && limits.functions <= max.functions &&
             limits.instructions <= max.instructions && limits.function_bytes <= max.function_bytes &&
             limits.total_code_bytes <= max.total_code_bytes && limits.storage_owners <= max.storage_owners,
         "limits may only be lowered");
    auto data = std::make_shared<ReplicatedLifecycleReviewData>(std::move(model), std::move(image), std::move(input));
    Context c{*data, limits, control};
    c.named_symbols = named_symbols;
    c.out().group = c.input().group.id;
    c.out().image_sha256 = c.image().sha256();
    c.out().data_payload_equivalent = c.input().payload_equivalent;
    prepare(c);
    capture_nodes(c);
    capture_symbolic_targets(c);
    native_edges(c);
    c.native_budget.control = &c.quiet;
    if (c.data.compiler)
        c.native_budget.staging_limit = std::min(c.native_budget.staging_limit,
            c.limits.retained_bytes - c.out().retained_bytes);
    {
        detail::ScopedSwitchProofBudget native(c.native_budget);
        scan_code(c);
    }
    c.out().native_proof_steps = c.native_budget.steps;
    c.out().native_proof_staging_peak = c.native_budget.staging_peak;
    c.out().native_proof_retained = c.native_budget.retained;
    c.charge(c.native_budget.retained);
    relationships(c);
    finish(c);
    if (c.data.compiler) original_runtime(c);
    detail::task_progress(control, "replicated-lifecycle-ready", 1, 1);
    return ReplicatedLifecycleReview(std::move(data));
}
} // namespace diffzilla::diff
