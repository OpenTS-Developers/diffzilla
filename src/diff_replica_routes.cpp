#include "diffzilla/annotations.hpp"
#include "diffzilla/diff_literals.hpp"
#include "diff_replica_routes.hpp"
#include "diff_replica_group_store.hpp"
#include "replica_instruction_scan.hpp"
#include "replicated_image_index.hpp"
#include "diff_replicated_facts.hpp"
#include "project_read_access.hpp"
#include "sha256.hpp"
#include "x86_decoder.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <map>
#include <set>
#include <type_traits>
namespace diffzilla::diff
{
namespace
{
using Clock = std::chrono::steady_clock;
std::atomic<std::uint64_t> preparations, preparation_ns, input_digest_ns;
std::atomic<std::size_t> retained_bytes;
std::atomic<std::uint64_t> groups_prepared, groups_reused;
std::array<std::atomic<std::uint64_t>, 3> group_stage_ns;
constexpr std::size_t retained_limit = 32 * 1024 * 1024;

struct PreparationTimer {
    const Clock::time_point start = Clock::now();
    PreparationTimer() { ++preparations; }
    ~PreparationTimer() {
        preparation_ns += std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - start).count();
    }
};
struct InputDigestTimer {
    const Clock::time_point start = Clock::now();
    ~InputDigestTimer() {
        input_digest_ns += std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - start).count();
    }
};
class InputDigest {
public:
    template<class... T> void fields(const T&... values) { (add(values), ...); }
    std::string finish() const { return hash_.finish(); }
private:
    void add(std::string_view value) {
        add(value.size());
        hash_.update(value);
    }
    void add(const std::string& value) { add(std::string_view(value)); }
    void add(Rva value) { add(value.value); }
    template<class T> requires (std::is_integral_v<T> || std::is_enum_v<T>)
    void add(T value) {
        const auto word = static_cast<std::uint64_t>(value);
        hash_.update(std::as_bytes(std::span(&word, 1)));
    }
    template<class T> void add(const std::optional<T>& value) {
        add(bool(value));
        if (value) add(*value);
    }
    detail::Sha256 hash_;
};

using ReplicaSpan = std::pair<std::uint64_t, std::uint64_t>;
void merge_ranges(std::vector<ReplicaSpan>& ranges)
{
    std::ranges::sort(ranges);
    std::size_t merged = 0;
    for (const auto range : ranges) {
        if (merged && range.first <= ranges[merged - 1].second)
            ranges[merged - 1].second = std::max(ranges[merged - 1].second, range.second);
        else
            ranges[merged++] = range;
    }
    ranges.resize(merged);
}

bool touches(const std::vector<ReplicaSpan>& ranges, const ProjectSymbol& symbol)
{
    if (!symbol.rva) return false;
    const auto at = std::ranges::upper_bound(ranges, symbol.extent_start().value, {}, &ReplicaSpan::second);
    const auto end = symbol.rva->value + std::min(symbol.size.value_or(1),
                                                std::uint64_t(UINT32_MAX) + 1 - symbol.rva->value);
    return at != ranges.end() && at->first < end;
}

void group_symbol(InputDigest& key, const ProjectSymbol& s, bool scoped = false)
{
    key.fields(scoped, s.id, s.contribution_id, s.name, s.display_name, s.absolute_value,
               s.binding, s.kind, s.type_id, s.catalog_id, s.provenance, s.lead);
    if (!scoped) key.fields(s.rva, s.size);
}

std::string mapping_input(const ProjectReadView& model, const PeImage& image, ExportMode mode,
                          const NativeTaskControl* control, bool include_symbols = true)
{
    InputDigest key;
    const auto features = detail::comparison_features(model);
    key.fields(model.id(), model.image().id, image.sha256(), image.image_base(),
               image.image_size(), detail::comparison_schema(model, features), model.toolchain(), mode);
    key.fields(features.size());
    for (const auto& [feature, version] : features) key.fields(feature, version);
    const auto family = [&](const auto& rows, const auto& append) {
        key.fields(rows.size());
        for (const auto& row : rows) {
            detail::task_checkpoint(control);
            append(row);
        }
    };
    family(model.sections(), [&](const auto& s) { key.fields(s.id, s.name, s.start, s.end); });
    family(model.modules(), [&](const auto& m) { key.fields(m.id, m.name, m.object_path, m.file); });
    family(model.contributions(), [&](const auto& c) {
        key.fields(c.id, c.module_id, c.section_id, c.rva, c.size, c.kind, c.alignment, c.comdat, c.provenance);
        if (c.common) key.fields(std::string_view("common-allocation-v1"));
    });
    if (include_symbols) family(model.symbols(), [&](const auto& s) {
        key.fields(s.id, s.contribution_id, s.rva, s.absolute_value, s.binding, s.kind, s.size,
                   s.type_id, s.catalog_id, s.provenance);
        // Entering or leaving the compiler value-name domain can change policy normalization.
        key.fields(s.name.starts_with("__real@") ? std::string_view(s.name) : std::string_view{});
        if (s.lead) key.fields(std::string_view("symbol-lead-v1"), s.lead);
    });
    family(model.references(), [&](const auto& r) {
        key.fields(r.id, r.contribution_id, r.source, r.kind, r.target_id, r.addend, r.observed_target,
                   r.observed_absolute_value, r.state, r.provenance, r.file, r.line);
    });
    family(model.types(), [&](const auto& t) { key.fields(t.id, t.name, t.size, t.alignment, t.bundle); });
    family(model.fold_groups(), [&](const auto& f) {
        key.fields(f.id, f.body_symbol_id, f.contribution_id, f.start, f.size, f.evidence_id, f.provenance,
                   f.verification_digest);
    });
    family(model.fold_members(), [&](const auto& m) {
        key.fields(m.id, m.group_id, m.declaration_key, m.name, m.scope, m.binding, m.size, m.name_evidence,
                   m.declaration, m.evidence_id, m.provenance);
    });
    family(model.fold_emissions(), [&](const auto& e) {
        key.fields(e.id, e.member_id, e.unit_id, e.source_view, e.enabled, e.required, e.provenance);
    });
    family(model.fold_choices(), [&](const auto& c) {
        key.fields(c.id, c.reference_id, c.unit_id, c.context, c.source_id, c.target_member_id, c.evidence_id, c.provenance);
    });
    family(model.comparison_units(), [&](const auto& u) {
        key.fields(u.id, u.module_id, u.name, u.object_path, u.translation_unit, u.source_view, u.provenance);
    });
    // Compiler patches, switch storage, weak externals, and adopted policies all use auxiliary rows.
    key.fields(std::ranges::count_if(model.extra_tables(), [](const auto& table) {
        return !annotation_table(table.path);
    }));
    for (const auto& table : model.extra_tables()) {
        detail::task_checkpoint(control);
        if (annotation_table(table.path)) continue;
        key.fields(table.path, table.header.size());
        for (const auto& cell : table.header) key.fields(cell);
        key.fields(table.rows.size());
        for (const auto& row : table.rows) {
            detail::task_checkpoint(control);
            key.fields(row.size());
            for (const auto& cell : row) key.fields(cell);
        }
    }
    return key.finish();
}

std::string spelling_input(const ProjectReadView& model, const ProjectReplicaRoutes::Input& input,
                           const NativeTaskControl* control)
{
    InputDigest key;
    if (input.all_spellings) key.fields(model.name());
    for (const auto& s : model.symbols()) {
        detail::task_checkpoint(control);
        if (input.all_spellings || input.reads.switch_symbols.contains(s.id))
            key.fields(s.id, s.name, s.display_name);
        else if (input.reads.symbol_names.contains(s.id))
            key.fields(s.id, s.name);
    }
    return key.finish();
}

bool review_facts_match(const ProjectReadView& model, const ReplicatedRouteReads& reads,
                        const NativeTaskControl* control)
{
    return std::ranges::all_of(reads.review_facts, [&](const auto& read) {
        detail::task_checkpoint(control);
        return read.second == replicated_review_facts_digest(load_replicated_review_facts(model.root(), read.first));
    });
}
struct RetainedRoutes {
    std::shared_ptr<const ProjectReplicaRoutes> routes;
    std::size_t charge = 0;
    ~RetainedRoutes() { retained_bytes -= charge; }
};
template <class... Strings> std::size_t strings(const Strings&... fields)
{
    return (std::size_t{0} + ... + (fields.capacity() + 32));
}
std::size_t route_bytes(const ProjectReplicaRoutes& routes)
{
    const auto vector = [](const auto& rows, const auto& payload) {
        auto bytes = 64 + rows.capacity() * sizeof(rows.front());
        for (const auto& row : rows) bytes += payload(row);
        return bytes;
    };
    const auto map = [](const auto& rows, const auto& payload) {
        auto bytes = 64 + rows.size() * (sizeof(*rows.begin()) + 64);
        for (const auto& [id, row] : rows) bytes += strings(id) + payload(row);
        return bytes;
    };
    const auto& rules = routes.rules;
    const auto& [groups, copies, stale] = routes.summary;
    const auto& input = *routes.input;
    std::size_t input_bytes = sizeof(input) + strings(input.mapping, input.spellings);
    for (const auto& id : input.reads.symbol_names) input_bytes += sizeof(id) + 64 + strings(id);
    for (const auto& id : input.reads.switch_symbols) input_bytes += sizeof(id) + 64 + strings(id);
    for (const auto& [id, digest] : input.reads.review_facts)
        input_bytes += sizeof(id) + sizeof(digest) + 64 + strings(id, digest);
    return sizeof(routes) + 4096 + input_bytes + strings(routes.image_sha256, rules.image_sha256)
        + map(rules.definitions, [](const auto& d) { return strings(d.group, d.home_symbol, d.home_owner, d.home_unit, d.name); })
        + map(rules.aliases, [](const auto& a) {
            return strings(a.group, a.placement, a.copy, a.source_symbol, a.symbol, a.output_symbol,
                           a.home_symbol, a.home_owner, a.home_unit, a.name, a.representative);
        })
        + map(rules.weak, [](const auto& w) {
            return strings(w.group, w.declaration, w.fallback, w.output_symbol, w.unit, w.name, w.fallback_name);
        })
        + vector(rules.cuts, [](const auto& c) { return strings(c.group, c.copy, c.symbol, c.owner, c.unit); })
        + vector(rules.role_cuts, [](const auto& r) { return strings(r.group, r.role, r.copy, r.entity, r.owner, r.unit); })
        + vector(groups, [](const auto& g) {
            return strings(g.group, g.review, g.data_digest, g.lifecycle_digest, g.comparison_digest);
        })
        + vector(copies, [](const auto& c) {
            return strings(c.id, c.group, c.symbol, c.unit, c.module, c.owner, c.raw_name, c.provenance);
        })
        + vector(stale, [&](const auto& s) {
            return strings(s.group, s.linkage_name, s.reason)
                + vector(s.members, [](const auto& id) { return strings(id); });
        })
        + map(*routes.stale_notes, [](const auto& note) { return strings(note); })
        + map(routes.home_storage, [](Storage) { return 0; })
        + map(routes.cuts_by_unit, [&](const auto& cuts) {
            return vector(cuts.copies, [](std::size_t) { return 0; }) + vector(cuts.roles, [](std::size_t) { return 0; });
        });
}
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
std::optional<std::uint64_t> replica_copy_extent(const ProjectReadView& model, const ReplicatedCopy& copy)
{
    if (copy.size) return copy.size;
    if (const auto* symbol = find(model, model.symbols(), copy.symbol); symbol && !symbol->type_id.empty())
        if (const auto* type = find(model, model.types(), symbol->type_id); type && type->size)
            return type->size;
    const auto literal = parse_real_literal_name(copy.raw_name);
    if (literal.status == RealNameStatus::Value) return literal.width;
    return {};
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
} // namespace

void record_replica_group_stage(ReplicaGroupStage stage, Clock::duration elapsed) noexcept
{
    group_stage_ns[static_cast<std::size_t>(stage)] +=
        std::chrono::duration_cast<std::chrono::nanoseconds>(elapsed).count();
}

void record_replica_group_preparation(bool reused) noexcept
{
    ++(reused ? groups_reused : groups_prepared);
}

ReplicaGroupStore::ReplicaGroupStore(const ProjectReadView& model, const PeImage& image, ExportMode mode,
                                     const NativeTaskControl* control)
    : model_(model), image_(image), mode_(mode), control_(control)
{
    if (model_.root().empty() || replica_group_build_identity().empty()) return;
    directory_ = model_.root() / ".local" / "diffzilla" / "diff" / "cache" / "image" / "replica-groups";
}

void ReplicaGroupStore::prepare(const ReplicatedDefinitions& records)
{
    if (directory_.empty()) return;
    const InputDigestTimer timer;
    std::set<std::string_view, std::less<>> shared_symbols, storage_owners, protected_symbols, referenced_symbols,
        contextual_refs;
    std::vector<ReplicaSpan> protected_ranges;
    for (const auto& fold : model_.fold_groups())
        shared_symbols.insert(fold.body_symbol_id);
    for (const auto& choice : model_.fold_choices())
        contextual_refs.insert(choice.reference_id);
    for (const auto& table : model_.extra_tables())
        if (table.path.starts_with("evidence/"))
            for (const auto& row : table.rows) {
                detail::task_checkpoint(control_);
                if (row.size() != 6) continue;
                if (row[1] == "weak-external-v1") shared_symbols.insert(row[2]);
                if (row[1].starts_with("weak-")) contextual_refs.insert(row[2]);
                if (row[1] == "function-owned-switch-storage-v2" ||
                    row[1] == "function-owned-comparison-storage-v1")
                    if (const auto* symbol = find(model_, model_.symbols(), row[2]))
                        storage_owners.insert(symbol->contribution_id);
            }
    std::map<std::string_view, const Contribution*, std::less<>> code_owners;
    std::vector<ReplicaSpan> code_ranges;
    for (const auto& owner : model_.contributions())
        if (owner.kind == SectionKind::Code) {
            code_owners.emplace(owner.id, &owner);
            code_ranges.emplace_back(owner.rva.value, std::uint64_t(owner.rva.value) + owner.size);
            if (storage_owners.contains(owner.id)) protected_ranges.push_back(code_ranges.back());
        }
    merge_ranges(code_ranges);

    struct GroupRange {
        ReplicaSpan span;
        std::uint64_t max_end = 0;
        std::string_view group;
    };
    std::map<std::string_view, std::string_view, std::less<>> group_of_copy;
    std::vector<GroupRange> group_ranges;
    const auto protect = [&](Rva start, std::optional<std::uint64_t> size, std::string_view group) {
        const ReplicaSpan range{start.value, std::uint64_t(start.value) +
            std::min(size.value_or(1), std::uint64_t(UINT32_MAX) + 1 - start.value)};
        protected_ranges.push_back(range);
        group_ranges.push_back({range, 0, group});
    };
    for (const auto& copy : records.copies) {
        group_of_copy.emplace(copy.id, copy.group);
        protected_symbols.insert(copy.symbol);
        protect(copy.start, replica_copy_extent(model_, copy), copy.group);
    }
    for (const auto& role : records.roles) {
        if (role.entity_kind == ReplicatedEntityKind::Symbol) protected_symbols.insert(role.entity);
        protect(role.start, role.size, group_of_copy.at(role.copy));
    }
    merge_ranges(protected_ranges);
    const auto replica_ranges = protected_ranges;
    struct ProbeBudget {
        const NativeTaskControl* control;
        void step(std::size_t = 1) const { detail::task_checkpoint(control); }
        void charge(std::size_t) const {}
    } budget{control_};
    const review_detail::ReplicatedImageIndex backing(image_, budget);
    const auto replica_address = [&](std::uint64_t start, std::uint64_t size) {
        const auto at = std::ranges::upper_bound(replica_ranges, start, {}, &ReplicaSpan::second);
        return at != replica_ranges.end() && at->first < start + size;
    };
    const auto ordinary_call = [&](const ProjectReference& ref) {
        if (ref.kind != RelocationKind::Rel32 || ref.state != diffzilla::ReferenceState::Accepted ||
            contextual_refs.contains(ref.id) ||
            ref.observed_absolute_value || ref.target_id.empty() || ref.target_id.starts_with("anchor:") ||
            replica_address(ref.source.value, 4))
            return false;
        const auto* target = find(model_, model_.symbols(), ref.target_id);
        if (!target || target->kind != SymbolKind::Function || !target->rva ||
            target->absolute_value || replica_address(target->rva->value, 1))
            return false;
        const auto intended = std::int64_t(target->rva->value) + ref.addend;
        if (intended < 0 || intended > UINT32_MAX || replica_address(intended, 1) ||
            (ref.observed_target && ref.observed_target->value != intended))
            return false;
        const auto file = backing.file_offset(ref.source, 4, budget);
        if (!file) return false;
        const auto bytes = image_.bytes().subspan(*file, 4);
        std::uint32_t encoded = 0;
        for (unsigned n = 0; n < 4; ++n)
            encoded |= std::to_integer<std::uint32_t>(bytes[n]) << (n * 8);
        return std::int64_t(ref.source.value) + 4 + static_cast<std::int32_t>(encoded) == intended;
    };
    for (const auto& ref : model_.references()) {
        detail::task_checkpoint(control_);
        const bool ordinary = ordinary_call(ref);
        if (!ref.target_id.empty() && !ref.target_id.starts_with("anchor:")) {
            referenced_symbols.insert(ref.target_id);
            if (!ordinary) shared_symbols.insert(ref.target_id);
        }
        // A proved relative call between ordinary addresses adds no group data field.
        if (!ordinary) protected_ranges.emplace_back(ref.source.value, std::uint64_t(ref.source.value) + 4);
    }
    merge_ranges(protected_ranges);
    std::ranges::sort(group_ranges, {}, &GroupRange::span);
    std::uint64_t max_end = 0;
    for (auto& range : group_ranges)
        range.max_end = max_end = std::max(max_end, range.span.second);

    using Geometry = std::tuple<std::uint32_t, std::uint64_t, std::string_view>;
    const auto geometry = [](const ProjectSymbol& function) -> Geometry {
        return {function.rva->value, *function.size, function.contribution_id};
    };
    const ReplicatedLifecycleReviewLimits limits;
    std::vector<Geometry> functions;
    std::uint64_t code_bytes = 0;
    for (const auto& symbol : model_.symbols())
        if (symbol.kind == SymbolKind::Function && symbol.rva && symbol.size && *symbol.size &&
            *symbol.size <= limits.function_bytes && !symbol.contribution_id.empty()) {
            functions.push_back(geometry(symbol));
            code_bytes += *symbol.size;
        }
    std::ranges::sort(functions);
    // Compiler/runtime dual scans stay whole. Bound the probe before walking original code bytes.
    const bool scope_scan = !model_.required_features().contains("post-link-patches") &&
        functions.size() <= limits.functions && code_bytes <= limits.total_code_bytes;
    const auto scoped_offset = [&](const ProjectSymbol& symbol) -> std::optional<std::uint32_t> {
        if (!scope_scan || !symbol.rva || !symbol.size || !*symbol.size || *symbol.size > limits.function_bytes ||
            symbol.lead || shared_symbols.contains(symbol.id) || protected_symbols.contains(symbol.id) ||
            symbol.name.starts_with("__real@") || touches(protected_ranges, symbol))
            return {};
        const auto at = code_owners.find(symbol.contribution_id);
        if (at == code_owners.end() || symbol.rva->value < at->second->rva.value ||
            std::uint64_t(symbol.rva->value) + *symbol.size >
                std::uint64_t(at->second->rva.value) + at->second->size ||
            !backing.executable(*symbol.rva, *symbol.size, budget))
            return {};
        // Duplicate function geometry changes which name represents a scan. Treat those rows as shared.
        const auto duplicates = std::ranges::equal_range(functions, geometry(symbol));
        if (duplicates.size() != 1) return {};
        return backing.file_offset(*symbol.rva, *symbol.size, budget);
    };

    InputDigest key, scan;
    key.fields(std::string_view("replica-group-v3"), replica_group_build_identity(), model_.name(),
               mapping_input(model_, image_, mode_, control_, false));
    auto decoder = detail::code_decoder();
    std::set<std::string_view, std::less<>> touched;
    std::map<std::string_view, InputDigest, std::less<>> group_reads;
    std::size_t scoped = 0;
    for (const auto& symbol : model_.symbols()) {
        detail::task_checkpoint(control_);
        if (symbol.kind == SymbolKind::Function) {
            if (const auto offset = scoped_offset(symbol)) {
                group_symbol(key, symbol, true);
                if (referenced_symbols.contains(symbol.id)) key.fields(symbol.rva);
                scan.fields(symbol.id, symbol.rva, symbol.size);
                ++scoped;
                touched.clear();
                const auto bytes = image_.bytes().subspan(*offset, static_cast<std::size_t>(*symbol.size));
                for (std::size_t at = 0; at < bytes.size();) {
                    detail::task_checkpoint(control_);
                    ++scoped_instructions_;
                    ZydisDecodedInstruction ins{};
                    ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT]{};
                    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, bytes.data() + at, bytes.size() - at,
                                                            &ins, operands)))
                        break;
                    const auto address = symbol.rva->value + static_cast<std::uint32_t>(at);
                    for (unsigned n = 0; n < ins.operand_count_visible; ++n) {
                        const auto decoded = replica_decoded_address(ins, operands[n], address, image_);
                        if (!decoded || !decoded->destination) continue;
                        const auto target = decoded->destination->value;
                        auto hit = std::ranges::upper_bound(group_ranges, target, {},
                            [](const GroupRange& range) { return range.span.first; });
                        while (hit != group_ranges.begin()) {
                            --hit;
                            if (hit->max_end <= target) break;
                            if (hit->span.second > target) touched.insert(hit->group);
                        }
                    }
                    at += ins.length;
                }
                for (const auto group : touched)
                    group_reads[group].fields(symbol.id, symbol.rva, symbol.size);
            } else {
                group_symbol(key, symbol);
            }
        } else if (code_owners.contains(symbol.contribution_id) || touches(code_ranges, symbol) ||
                   shared_symbols.contains(symbol.id) || symbol.name.starts_with("__real@")) {
            group_symbol(key, symbol);
        } else {
            group_symbols_.push_back(&symbol);
        }
    }
    for (const auto& [group, reads] : group_reads)
        function_inputs_.emplace(group, reads.finish());
    if (scoped) scan_input_ = scan.finish();
    shared_input_ = key.finish();
}

std::string ReplicaGroupStore::key(const ReplicatedDefinitions& records, std::string_view group) const
{
    if (directory_.empty()) return {};
    const InputDigestTimer timer;
    InputDigest key;
    key.fields(shared_input_, group);
    if (const auto found = function_inputs_.find(group); found != function_inputs_.end())
        key.fields(found->second);
    std::set<std::string_view, std::less<>> copies, entities;
    std::vector<ReplicaSpan> ranges;
    const auto extent = [](Rva start, std::optional<std::uint64_t> size) {
        return std::uint64_t(start.value) + std::min(size.value_or(1), std::uint64_t(UINT32_MAX) + 1 - start.value);
    };
    const auto span = [&](Rva start, std::optional<std::uint64_t> size) {
        ranges.emplace_back(start.value, extent(start, size));
    };
    for (const auto& copy : records.copies) {
        if (copy.group != group) continue;
        copies.insert(copy.id);
        entities.insert(copy.symbol);
        span(copy.start, replica_copy_extent(model_, copy));
    }
    for (const auto& role : records.roles) {
        // Another group's initializer can explain a read, and any of its roles can share a lifecycle node.
        if (role.entity_kind == ReplicatedEntityKind::Symbol) entities.insert(role.entity);
        key.fields(role.id, role.start, role.size);
        if (copies.contains(role.copy)) span(role.start, role.size);
    }
    merge_ranges(ranges);
    // Re-evaluate intersections on the new revision, including a symbol whose old extent missed the group.
    for (const auto* symbol : group_symbols_) {
        detail::task_checkpoint(control_);
        if (entities.contains(symbol->id) || touches(ranges, *symbol))
            group_symbol(key, *symbol);
    }
    return key.finish();
}

ReplicaPreparationStats replica_preparation_stats() noexcept
{
    return {preparations.load(), preparation_ns.load(), retained_bytes.load(), input_digest_ns.load(),
        groups_prepared.load(), groups_reused.load(), group_stage_ns[0].load(), group_stage_ns[1].load(),
        group_stage_ns[2].load()};
}

bool ProjectReplicaRoutes::matches(const ProjectReadView& model, const PeImage& image) const noexcept
{
    const auto& memo = detail::ProjectReadAccess::memo(model);
    if (!memo || image_sha256 != image.sha256()) return false;
    const auto slot = rules.mode == ExportMode::Physical ? 0 : 1;
    const auto current = memo->replica_routes_in_use[slot].load().lock();
    return current && current->input == input;
}

std::shared_ptr<const ProjectReplicaRoutes> project_replica_routes(const ProjectReadView& model, const PeImage& image,
                                                                   const NativeTaskControl* control)
{
    return project_replica_routes(model, image, ExportMode::Unfolded, control);
}

std::shared_ptr<const ProjectReplicaRoutes> project_replica_routes(const ProjectReadView& model, const PeImage& image,
                                                                   ExportMode mode, const NativeTaskControl* control)
{
    if (!model.required_features().contains("replicated-definitions")) return nullptr;
    try {
        detail::task_checkpoint(control);
        // The reviewed compiler bytes are derived from the original image and the patch declarations
        // in this mapping. Rebuilt objects and PDBs enter later, when each unit is compared.
        if (!model.structurally_validated() || model.image().sha256 != image.sha256() ||
            model.image().image_base != image.image_base() || model.image().image_size != image.image_size())
            throw ValidationError("Replicated object: original image/revision is unavailable or stale");
        if (mode != ExportMode::Physical && mode != ExportMode::Unfolded)
            throw ValidationError("Replicated object: unknown mode");
        const auto get = [&]() -> std::shared_ptr<const ProjectReplicaRoutes> {
            const auto& memo = detail::ProjectReadAccess::memo(model);
            const auto slot = mode == ExportMode::Physical ? 0 : 1;
            auto& in_use = memo->replica_routes_in_use[slot];
            if (const auto ready = in_use.load().lock(); ready && ready->input->reads.review_facts.empty())
                return ready;
            auto& cache = *memo->replica_cache;
            std::unique_lock lock(cache.mutex, std::defer_lock);
            while (!lock.try_lock_for(std::chrono::milliseconds(25))) detail::task_checkpoint(control);
            detail::task_checkpoint(control);
            auto& cached = memo->replica_routes[slot];
            if (const auto prepared = in_use.load().lock()) {
                if (prepared->input->reads.review_facts.empty()) return prepared;
                const InputDigestTimer timer;
                if (review_facts_match(model, prepared->input->reads, control)) return prepared;
                cached.reset();
                in_use.store({});
            }

            auto input = std::make_shared<ProjectReplicaRoutes::Input>();
            auto& by_input = cache.by_input[slot];
            {
                const InputDigestTimer timer;
                input->mapping = mapping_input(model, image, mode, control);
                std::erase_if(by_input, [](const auto& entry) { return entry.second.expired(); });
                const auto [begin, end] = by_input.equal_range(input->mapping);
                for (auto at = begin; at != end; ++at) {
                    const auto existing = at->second.lock();
                    if (!existing || existing->input->spellings != spelling_input(model, *existing->input, control))
                        continue;
                    if (!review_facts_match(model, existing->input->reads, control)) continue;
                    in_use.store(existing);
                    // Only an entry admitted under the global limit gets a strong cache reference.
                    if (existing->retained) cached = cache.recent[slot] = existing;
                    return existing;
                }
            }
            auto routes = std::make_shared<ProjectReplicaRoutes>();
            routes->input = input;
            routes->image_sha256 = image.sha256();
            const auto original = std::shared_ptr<const PeImage>(std::shared_ptr<const PeImage>{}, &image);
            {
                const PreparationTimer timer;
                ReplicaGroupStore groups(model, image, mode, control);
                auto summary = prepare_replicated_rules(model, original, mode, {}, routes->rules, control,
                                                        &input->reads, &groups);
                groups.prune();
                routes->summary = {std::move(summary.groups), std::move(summary.copies), std::move(summary.stale)};
                routes->index_cuts();
                routes->stale_notes = std::make_shared<const std::map<StableId, std::string, std::less<>>>(
                    replica_stale_notes(*routes));
                for (const auto& [id, definition] : routes->rules.definitions) {
                    (void)id;
                    detail::task_checkpoint(control);
                    const auto* owner = find(model, model.contributions(), definition.home_owner);
                    if (!owner) throw ValidationError("Replica home owner disappeared: " + definition.home_owner);
                    routes->home_storage.emplace(definition.home_owner, storage(owner->kind));
                }
            }
            {
                const InputDigestTimer timer;
                // A stale reason can choose between the two fingerprint generations.
                input->all_spellings = !routes->summary.stale.empty() ||
                    std::ranges::any_of(routes->summary.groups, [](const auto& g) { return g.generation == 1; });
                input->spellings = spelling_input(model, *input, control);
                cache.recent[slot].reset();
            }
            // The export projection limit also covers review temporaries, which have already been released.
            const auto charge = route_bytes(*routes);
            auto retained = retained_bytes.load();
            if (charge <= retained_limit) {
                auto owner = std::make_shared<RetainedRoutes>();
                while (retained <= retained_limit - charge)
                    if (retained_bytes.compare_exchange_weak(retained, retained + static_cast<std::size_t>(charge))) {
                        owner->charge = static_cast<std::size_t>(charge);
                        owner->routes = routes;
                        routes->retained = true;
                        cached = std::shared_ptr<const ProjectReplicaRoutes>(std::move(owner), routes.get());
                        in_use.store(cached);
                        cache.recent[slot] = cached;
                        by_input.emplace(input->mapping, cached);
                        return cached;
                    }
            }
            in_use.store(routes);
            by_input.emplace(input->mapping, routes);
            return routes;
        };
        const auto routes = get();
        detail::task_progress(control, "replicated-source-ready", 1, 1);
        detail::task_checkpoint(control);
        if (image.sha256() != routes->image_sha256 || image.image_base() != model.image().image_base ||
            image.image_size() != model.image().image_size)
            throw ValidationError("Replicated object: original image changed during source delivery");
        return routes;
    } catch (const ReplicatedDiffUnavailable&) {
        throw;
    } catch (const ValidationError& error) {
        throw ReplicatedDiffUnavailable(error.what());
    }
}

const detail::ReplicatedExportAlias* replica_alias(const ProjectReplicaRoutes& routes, std::string_view id)
{
    const auto at = routes.rules.aliases.find(id);
    return at == routes.rules.aliases.end() ? nullptr : &at->second;
}
const detail::ReplicatedExportDefinition* replica_definition(const ProjectReplicaRoutes& routes, std::string_view id)
{
    const auto at = routes.rules.definitions.find(id);
    return at == routes.rules.definitions.end() ? nullptr : &at->second;
}
// A placed alias has its own definition only as the representative output of a
// non-root name, in the home unit; every other alias coalesces into an output.
bool replica_alias_output(const detail::ReplicatedExportAlias& alias)
{
    return alias.output_symbol != alias.home_symbol && alias.representative == alias.symbol;
}
bool replica_alias_defined(const detail::ReplicatedExportAlias& alias, std::string_view unit)
{
    return alias.home_unit == unit && replica_alias_output(alias);
}
ReplicaTarget replica_target(const ProjectReplicaRoutes& routes, const detail::ReplicatedExportAlias* alias,
                             const detail::ReplicatedExportDefinition* definition)
{
    ReplicaTarget t;
    if (alias) {
        t = {alias->symbol, alias->group, alias->output_symbol, alias->home_unit, alias->home_owner, alias->name,
             Storage::Data, alias->home_start, true};
    } else {
        t = {definition->home_symbol, definition->group, definition->home_symbol, definition->home_unit,
             definition->home_owner, definition->name, Storage::Data, definition->home_start, false};
    }
    t.storage = routes.home_storage.at(t.home_owner);
    return t;
}

std::vector<std::pair<StableId, ReplicaTarget>> replica_targets(const ProjectReplicaRoutes& routes)
{
    std::vector<std::pair<StableId, ReplicaTarget>> out;
    for (const auto& [id, definition] : routes.rules.definitions)
        out.emplace_back(id, replica_target(routes, nullptr, &definition));
    for (const auto& [id, alias] : routes.rules.aliases) out.emplace_back(id, replica_target(routes, &alias, nullptr));
    return out;
}

void apply_replica_target(Reference& field, const ReplicaTarget& target, std::string_view unit,
                          std::uint32_t image_base, const std::function<void(std::string_view)>& diagnose)
{
    const auto projected = std::int64_t(target.home_start.value) + field.addend;
    if (projected < 0 || projected > std::int64_t(UINT32_MAX) - std::int64_t(image_base)) {
        diagnose("Projected replica expression leaves PE32 coordinates");
        return;
    }
    field.target_name = target.name;
    field.native_target = target.output_symbol;
    field.mapped_own_static = false; // The policy's single definition is what the field names now.
    if (target.home_unit == unit) field.mapped_in_another_module = false; // This unit has it, whichever copy the original used.
    field.policy_definition = true;
    field.target_address = std::uint64_t(image_base) + target.home_start.value;
    field.target_storage = target.home_unit == unit ? std::optional{target.storage} : std::optional<Storage>{};
    field.local_target_offset.reset();
}

void apply_replica_weak_fallback(Reference& field, const ReplicaTarget& target, std::string_view unit)
{
    const bool defined = target.home_unit == unit;
    field.weak_target->fallback_location = defined ? Location::Defined : Location::Undefined;
    field.weak_target->fallback_storage = defined ? std::optional{target.storage} : std::optional<Storage>{};
}

std::vector<StableId> replica_moved_outputs(const ProjectReplicaRoutes& routes, const ProjectReadView& model,
                                            const ComparisonUnit& unit)
{
    std::vector<StableId> moved;
    for (const auto& [id, alias] : routes.rules.aliases) {
        if (!replica_alias_defined(alias, unit.id)) continue;
        const auto* symbol = find(model, model.symbols(), id);
        const auto* owner = symbol ? find(model, model.contributions(), symbol->contribution_id) : nullptr;
        if (!owner || owner->module_id != unit.module_id) moved.push_back(id);
    }
    return moved;
}

bool replica_weak_context(const ProjectReplicaRoutes& routes, std::string_view declaration, std::string_view target)
{
    return routes.rules.weak.contains(declaration) &&
           (routes.rules.definitions.contains(target) || routes.rules.aliases.contains(target));
}

void ProjectReplicaRoutes::index_cuts()
{
    cuts_by_unit.clear();
    for (std::size_t i = 0; i < rules.cuts.size(); ++i)
        cuts_by_unit[rules.cuts[i].unit].copies.push_back(i);
    for (std::size_t i = 0; i < rules.role_cuts.size(); ++i)
        if (rules.role_cuts[i].entity_kind == ReplicatedEntityKind::Symbol)
            cuts_by_unit[rules.role_cuts[i].unit].roles.push_back(i);
}

bool replica_symbol_hidden(const ProjectReplicaRoutes& routes, const ProjectReadView& model,
                           std::string_view unit, std::string_view symbol)
{
    if (const auto* alias = replica_alias(routes, symbol)) return !replica_alias_defined(*alias, unit);
    const auto at = routes.cuts_by_unit.find(unit);
    if (at == routes.cuts_by_unit.end()) return false;
    const auto* found = find(model, model.symbols(), symbol);
    const auto inside = [&](const auto& cut) {
        return found && found->rva && found->contribution_id == cut.owner && found->rva->value >= cut.start.value &&
               found->rva->value < std::uint64_t(cut.start.value) + cut.size;
    };
    for (const auto index : at->second.copies) {
        const auto& cut = routes.rules.cuts[index];
        if (cut.symbol == symbol || inside(cut)) return true;
    }
    // A cut can omit one symbol and any labels within its extent.
    for (const auto index : at->second.roles) {
        const auto& cut = routes.rules.role_cuts[index];
        if (cut.entity == symbol || inside(cut)) return true;
    }
    return false;
}

std::vector<ReplicaOmission> replica_omissions(const ProjectReplicaRoutes& routes, const ProjectReadView& model,
                                               std::string_view unit)
{
    std::map<std::string_view, const detail::ReplicatedExportDefinition*> groups;
    for (const auto& [id, definition] : routes.rules.definitions) {
        (void)id;
        groups.emplace(definition.group, &definition);
    }
    const auto unit_name = [&](std::string_view id) {
        const auto* module = find(model, model.modules(), id);
        return module ? module->name : std::string(id);
    };
    const auto describe = [&](ReplicaOmission& omission) {
        const auto found = groups.find(omission.group);
        if (found == groups.end()) {
            omission.reason = "Single policy";
            return;
        }
        omission.home_unit = found->second->home_unit;
        omission.linkage_name = found->second->name;
        omission.reason = replica_label(omission.linkage_name, unit_name(omission.home_unit), true);
    };
    const auto symbol_name = [&](std::string_view id, bool& code) {
        const auto* symbol = find(model, model.symbols(), id);
        code = symbol && symbol->kind == SymbolKind::Function;
        return symbol ? symbol->name : std::string(id);
    };
    std::vector<ReplicaOmission> out;
    for (const auto& cut : routes.rules.cuts) {
        if (!unit.empty() && cut.unit != unit) continue;
        ReplicaOmission o{cut.symbol, cut.unit, cut.owner, cut.group, false, false, "copy", cut.start, cut.size};
        o.name = symbol_name(cut.symbol, o.code);
        describe(o);
        out.push_back(std::move(o));
    }
    for (const auto& cut : routes.rules.role_cuts) {
        if (!unit.empty() && cut.unit != unit) continue;
        static constexpr std::string_view roles[] = {"initializer", "initializer-helper", "destructor", "destructor-helper",
                                                     "initializer-storage", "destructor-storage", "initializer-slot"};
        const auto kind = static_cast<std::size_t>(cut.kind);
        ReplicaOmission o{cut.entity, cut.unit, cut.owner, cut.group, cut.entity_kind == ReplicatedEntityKind::Reference,
                          false, kind < std::size(roles) ? roles[kind] : "role", cut.start, cut.size};
        if (o.reference) {
            const auto* field = find(model, model.references(), cut.entity);
            bool code = false;
            o.name = (field ? symbol_name(field->target_id, code) : std::string(cut.entity)) + " slot";
        } else
            o.name = symbol_name(cut.entity, o.code);
        describe(o);
        out.push_back(std::move(o));
    }
    std::ranges::sort(out, [](const auto& a, const auto& b) { return std::tie(a.start.value, a.entity) < std::tie(b.start.value, b.entity); });
    return out;
}

std::map<StableId, std::string, std::less<>> replica_kept_groups(const ProjectReplicaRoutes& routes, std::string_view unit,
                                                                 const Object& object)
{
    const auto at = routes.cuts_by_unit.find(unit);
    if (at == routes.cuts_by_unit.end() || at->second.copies.empty()) return {};
    std::set<std::string_view> statics;
    for (const auto& symbol : object.symbols())
        if (!symbol.section_symbol && !symbol.marker() && symbol.location == Location::Defined && symbol.storage_class == 3)
            statics.insert(symbol.name);
    std::map<StableId, std::string, std::less<>> kept;
    if (statics.empty()) return kept;
    for (const auto index : at->second.copies) {
        const auto& cut = routes.rules.cuts[index];
        const auto definition = routes.rules.definitions.find(cut.symbol);
        if (definition != routes.rules.definitions.end() && definition->second.home_unit != unit &&
            statics.contains(definition->second.name))
            kept.emplace(definition->second.group, definition->second.name);
    }
    return kept;
}
ProjectReplicaRoutes replica_routes_without(const ProjectReplicaRoutes& routes,
                                            const std::map<StableId, std::string, std::less<>>& groups)
{
    ProjectReplicaRoutes out{.input = routes.input, .image_sha256 = routes.image_sha256,
        .rules = routes.rules, .home_storage = routes.home_storage, .stale_notes = routes.stale_notes};
    const auto dropped = [&](const auto& item) { return groups.contains(item.group); };
    std::erase_if(out.rules.definitions, [&](const auto& item) { return dropped(item.second); });
    std::erase_if(out.rules.aliases, [&](const auto& item) { return dropped(item.second); });
    std::erase_if(out.rules.weak, [&](const auto& item) { return dropped(item.second); });
    std::erase_if(out.rules.cuts, dropped);
    std::erase_if(out.rules.role_cuts, dropped);
    out.index_cuts();
    return out;
}
const detail::ReplicatedExportDefinition* replica_group_named(const ProjectReplicaRoutes& routes, std::string_view name)
{
    for (const auto& [id, definition] : routes.rules.definitions)
        if (definition.name == name && definition.home_symbol == id) return &definition;
    return nullptr;
}

std::map<StableId, std::string, std::less<>> replica_stale_notes(const ProjectReplicaRoutes& routes)
{
    std::map<StableId, std::string, std::less<>> notes;
    for (const auto& group : routes.summary.stale) {
        const auto note = "The replicated policy for " + group.linkage_name + " is stale: " + group.reason +
                          ". It is not applied, so this compares as recorded until the group is reviewed again";
        for (const auto& member : group.members) notes.emplace(member, note);
    }
    return notes;
}
} // namespace diffzilla::diff
