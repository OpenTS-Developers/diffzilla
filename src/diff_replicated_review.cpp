#include "diffzilla/annotations.hpp"
#include "review_work.hpp"
#include "project_read_access.hpp"
#include "diff_replicated_review.hpp"
#include "compiler_proof_bytes.hpp"
#include "weak_compiler_bytes.hpp"
#include "diffzilla/diff_literals.hpp"
#include "diffzilla/weak.hpp"
#include "json.hpp"
#include "project_read_access.hpp"
#include "replicated_image_index.hpp"
#include "text_format.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <tuple>
namespace diffzilla::diff
{
struct ReplicatedDataReviewData {
    ProjectReadView model;
    std::shared_ptr<const PeImage> image;
    std::shared_ptr<const PostLinkPatchSet> compiler;
    ReplicatedDataReviewSummary summary;
};
namespace
{
void need(bool yes, std::string_view why)
{
    if (!yes)
        throw ValidationError("Replicated data review: " + std::string(why));
}
struct Capture {
    ReplicatedDataReviewData& data;
    ReplicatedDataReviewLimits limits;
    const NativeTaskControl* control;
    std::size_t diagnostics = 0;
    std::optional<review_detail::ReplicatedImageIndex> backing;
    std::shared_ptr<const ProjectNameIndex> ids; // The model's fixed ID index, so a lookup is not a scan.
    const ProjectReadView& model() const { return data.model; }
    ReplicatedDataReviewSummary& out() { return data.summary; }
    const PeImage& image() const { return *data.image; }
    std::optional<std::uint32_t> file_offset(Rva start, std::uint64_t size)
    {
        need(backing.has_value(), "backing index was not prepared");
        return backing->file_offset(start, size, *this);
    }
    std::vector<std::byte> read(Rva start, std::size_t count)
    {
        if (!data.compiler) {
            const auto at = file_offset(start, count);
            need(at.has_value(), "read lacks complete original backing");
            const auto raw = image().bytes().subspan(*at, count);
            return {raw.begin(), raw.end()};
        }
        // Reserve the complete source plus remaining review space. The source
        // is already charged to this capture; do not admit a second PE copy.
        PostLinkLimits read_limits;
        read_limits.working_bytes = data.compiler->retained_bytes() + limits.retained_bytes - out().retained_bytes;
        read_limits.read_bytes = count;
        // Conservative cumulative allowance, including indexed range lookup,
        // intersection sorting and chunk copies. Each read also has its own cap.
        const auto work = 128 + 4 * image().sections().size() + 8 * data.compiler->records().size() + count / 4096;
        step(work);
        read_limits.work = work;
        NativeTaskControl quiet;
        if (control)
            quiet.stop_token = control->stop_token;
        return read_pre_link(image(), *data.compiler, PostLinkLocation::Rva, start.value, count,
                             read_limits, &quiet).bytes;
    }
    void step(std::size_t n = 1)
    {
        detail::task_checkpoint(control);
        if (n > limits.visits - out().visits)
            throw ExportLimitError("Replicated data review work limit exceeded");
        out().visits += n;
    }
    void charge(std::size_t n)
    {
        if (out().retained_bytes > limits.retained_bytes || n > limits.retained_bytes - out().retained_bytes)
            throw ExportLimitError("The replicated data review exceeded its memory limit");
        out().retained_bytes += n;
    }
    void text(std::string_view s)
    {
        need(s.size() <= limits.retained_bytes / 4, "text exceeds review budget");
        charge(4 * s.size() + 64);
    }
    template <class T> const T* row(const ProjectRecords<T>& rows, std::string_view id)
    {
        step();
        if (rows.has_id_index())
            return rows.find_id(id);
        if constexpr (name_indexed_by_id<T>) {
            if (!ids)
                ids = model().fixed_name_index();
            if (ids)
                return find_by_id(ids.get(), rows, id);
        }
        for (const auto& r : rows) {
            step();
            if (r.id == id)
                return &r;
        }
        return nullptr;
    }
    template <class T> const T& get(const ProjectRecords<T>& rows, std::string_view id)
    {
        const auto* r = row(rows, id);
        need(r != nullptr, "missing mapping dependency");
        return *r;
    }
    void issue(std::string code, std::string entity, std::string message, Severity severity = Severity::Error)
    {
        if (++diagnostics > 4096)
            throw ExportLimitError("Replicated data review diagnostic limit exceeded");
        text(code);
        text(entity);
        text(message);
        charge(2 * sizeof(Diagnostic));
        out().diagnostics.push_back({severity, std::move(code), std::move(entity), {}, std::move(message)});
    }
};
bool overlap(std::uint64_t start, std::uint64_t end, std::uint64_t a, std::uint64_t b) { return start < b && a < end; }
struct Span {
    std::uint64_t start, end, max_end = 0;
    std::size_t index = 0;
};
struct Intervals {
    std::vector<Span> rows;
    void add(std::uint64_t start, std::uint64_t size, std::size_t index, Capture& c)
    {
        c.charge(2 * sizeof(Span));
        rows.push_back({start, start + size, 0, index});
    }
    void finish(Capture& c)
    {
        std::size_t levels = 0;
        for (auto n = rows.size(); n > 1; n >>= 1)
            ++levels;
        need(!levels || rows.size() <= c.limits.visits / levels, "interval sorting exceeds review budget");
        c.step(rows.size() * levels);
        std::ranges::sort(rows, {}, &Span::start);
        std::uint64_t high = 0;
        for (auto& r : rows) {
            high = std::max(high, r.end);
            r.max_end = high;
        }
    }
    template <class F> void touching(std::uint64_t begin, std::uint64_t end, Capture& c, F callback) const
    {
        auto it =
            std::lower_bound(rows.begin(), rows.end(), end, [](const auto& r, auto value) { return r.start < value; });
        while (it != rows.begin()) {
            --it;
            c.step();
            if (it->max_end <= begin)
                break;
            if (overlap(begin, end, it->start, it->end))
                callback(*it);
        }
    }
};
std::uint32_t word(std::span<const std::byte> bytes)
{
    std::uint32_t v = 0;
    for (unsigned n = 0; n < 4; ++n)
        v |= std::to_integer<std::uint32_t>(bytes[n]) << (n * 8);
    return v;
}
std::optional<TargetValue> target(Capture& c, const ProjectReference& r)
{
    if (r.target_id.empty())
        return {};
    std::optional<TargetValue> base;
    if (r.target_id.starts_with("anchor:"))
        base = TargetValue(c.get(c.model().contributions(), std::string_view(r.target_id).substr(7)).rva);
    else {
        const auto& s = c.get(c.model().symbols(), r.target_id);
        if (s.absolute_value)
            base = TargetValue(*s.absolute_value, true);
        else if (s.rva)
            base = TargetValue(*s.rva);
    }
    if (!base)
        return {};
    const auto value = std::int64_t(base->value) + r.addend;
    if (value < 0 || value > UINT32_MAX)
        return {};
    base->value = static_cast<std::uint32_t>(value);
    return base;
}
std::optional<TargetValue> observed(Capture& c, const ProjectReference& r, std::uint32_t bits,
                                    std::optional<TargetValue> intended)
{
    if (intended && intended->absolute) {
        if (r.kind != RelocationKind::Dir32)
            return {};
        return TargetValue(bits, true);
    }
    const auto value = r.kind == RelocationKind::Dir32
                           ? std::int64_t(bits) - c.image().image_base()
                           : std::int64_t(r.source.value) + 4 + static_cast<std::int32_t>(bits);
    if (value < 0 || value > UINT32_MAX)
        return {};
    return TargetValue(Rva{static_cast<std::uint32_t>(value)});
}
void frame(std::string& out, std::string_view s, Capture& c)
{
    c.step();
    c.text(s);
    out += std::to_string(s.size());
    out += ':';
    out += s;
}
// Selected data/consumer facts plus global ownership geometry, sorted independently
// of chunking. This component digest is never a full policy proof or save/CAS identity.
std::set<std::string_view> review_only_sources(Capture& c)
{
    std::set<std::string_view> reviews, shared;
    for (const auto& table : c.model().extra_tables()) {
        c.step();
        for (const auto& row : table.rows) {
            c.step();
            if (table.path.starts_with("evidence/") || table.path.starts_with("aliases/")) {
                c.charge(128);
                if (table.path.starts_with("evidence/") && is_replicated_review_evidence_kind(row[1]))
                    reviews.insert(row[3]);
                else
                    shared.insert(row[3]);
            } else if (table.path.starts_with("ranges/")) {
                c.charge(128);
                shared.insert(row[6]);
            }
        }
    }
    if (reviews.empty())
        return {};
    const auto provenance = [&](std::string_view value) {
        const auto colon = value.rfind(':');
        if (colon != value.npos && reviews.contains(value.substr(0, colon))) {
            c.charge(128);
            shared.insert(value.substr(0, colon));
        }
    };
    const auto records = [&](const auto& values) {
        for (const auto& value : values) {
            c.step();
            provenance(value.provenance);
        }
    };
    records(c.model().symbols());
    records(c.model().references());
    records(c.model().contributions());
    records(c.model().fold_groups());
    records(c.model().fold_members());
    records(c.model().fold_emissions());
    records(c.model().fold_choices());
    records(c.model().comparison_units());
    for (auto id : shared) {
        c.step();
        reviews.erase(id);
    }
    return reviews;
}
// Both generations of the digest: {generation 2, generation 1}.
std::pair<std::string, std::string> dependencies(Capture& c)
{
    std::set<StableId> symbols, types, modules, refs, roles, groups, members, emissions;
    const auto policy_sources = review_only_sources(c);
    for (const auto& copy : c.out().copies) {
        symbols.insert(copy.original.symbol);
        modules.insert(copy.original.module);
        roles.insert(copy.original.id);
    }
    roles.insert(c.out().group.id);
    for (const auto& alias : c.out().aliases)
        symbols.insert(alias.symbol.id);
    for (const auto& f : c.out().fields) {
        refs.insert(f.original.id);
        if (!f.original.target_id.empty() && !f.original.target_id.starts_with("anchor:"))
            symbols.insert(f.original.target_id);
    }
    for (const auto& role : c.out().lifecycle) {
        roles.insert(role.id);
        modules.insert(role.module);
        if (role.entity_kind == ReplicatedEntityKind::Symbol)
            symbols.insert(role.entity);
        if (role.entity_kind == ReplicatedEntityKind::Emission)
            emissions.insert(role.entity);
    }
    // The fields' source words, so a function or fold group finds the fields inside it without reading every field.
    Intervals sources;
    for (std::size_t n = 0; n < c.out().fields.size(); ++n)
        sources.add(c.out().fields[n].original.source.value, 4, n, c);
    sources.finish(c);
    const auto holds_field = [&](std::uint64_t begin, std::uint64_t end) {
        bool found = false;
        sources.touching(begin, end, c, [&](const Span&) { found = true; });
        return found;
    };
    for (const auto& s : c.model().symbols()) {
        c.step();
        if (s.kind == SymbolKind::Function && s.rva && s.size) {
            const auto end = *s.size <= std::uint64_t(UINT32_MAX) + 1 - s.rva->value
                                 ? std::uint64_t(s.rva->value) + *s.size
                                 : std::uint64_t(UINT32_MAX) + 1;
            if (holds_field(s.rva->value, end))
                symbols.insert(s.id);
        }
        if (symbols.contains(s.id) && !s.type_id.empty())
            types.insert(s.type_id);
    }
    for (const auto& r : c.model().fold_emissions()) {
        c.step();
        if (emissions.contains(r.id))
            members.insert(r.member_id);
    }
    for (const auto& r : c.model().fold_members()) {
        c.step();
        if (members.contains(r.id))
            groups.insert(r.group_id);
    }
    for (const auto& g : c.model().fold_groups()) {
        c.step();
        if (holds_field(g.start.value, std::uint64_t(g.start.value) + g.size))
            groups.insert(g.id);
    }
    for (const auto& r : c.model().fold_members()) {
        c.step();
        if (groups.contains(r.group_id))
            members.insert(r.id);
    }
    c.charge(256 * (symbols.size() + types.size() + modules.size() + refs.size() + roles.size() + groups.size() +
                    members.size() + emissions.size()));
    c.step(c.model().sections().size() + c.model().modules().size() + c.model().contributions().size() +
           c.model().symbols().size() + c.model().types().size() + c.model().fold_groups().size() +
           c.model().fold_members().size() + c.model().fold_emissions().size() + c.model().fold_choices().size() +
           c.model().comparison_units().size());
    // Generation 2 frames only the allocations that own what the group reads, plus any allocation that overlaps
    // it, so an edit to an unrelated allocation leaves it unchanged. Validation reports overlapping allocations
    // but does not refuse them, so an overlap is framed here, never assumed away.
    std::set<StableId> owners;
    Intervals spans;
    const auto span = [&](std::uint64_t start, std::optional<std::uint64_t> size) {
        const auto room = std::uint64_t(UINT32_MAX) + 1 - std::min<std::uint64_t>(start, UINT32_MAX);
        spans.add(start, size && *size ? std::min(*size, room) : 1, 0, c);
    };
    for (const auto& copy : c.out().copies) {
        owners.insert(copy.original.owner);
        span(copy.original.start.value, copy.size ? copy.size : copy.original.size);
    }
    for (const auto& role : c.out().lifecycle) {
        owners.insert(role.owner);
        span(role.start.value, role.size);
    }
    for (const auto& f : c.out().fields) {
        owners.insert(f.original.contribution_id);
        if (f.original.target_id.starts_with("anchor:"))
            owners.insert(StableId(std::string_view(f.original.target_id).substr(7)));
        span(f.original.source.value, 4);
    }
    for (const auto& s : c.model().symbols())
        if (symbols.contains(s.id)) {
            if (!s.contribution_id.empty())
                owners.insert(s.contribution_id);
            if (s.rva)
                span(s.rva->value, s.size);
        }
    for (const auto& g : c.model().fold_groups())
        if (groups.contains(g.id)) {
            owners.insert(g.contribution_id);
            span(g.start.value, g.size);
        }
    spans.finish(c);
    for (const auto& r : c.model().contributions()) {
        if (owners.contains(r.id))
            continue;
        const auto room = std::uint64_t(UINT32_MAX) + 1 - r.rva.value;
        const auto end = std::uint64_t(r.rva.value) + (r.size ? std::min(r.size, room) : 1);
        bool overlaps = false;
        spans.touching(r.rva.value, end, c, [&](const Span&) { overlaps = true; });
        if (overlaps)
            owners.insert(r.id);
    }
    c.charge(256 * owners.size());
    std::vector<std::string> facts, facts2;
    // The sources.csv rows generation 2 frames: those the framed records and evidence cite.
    std::set<std::string, std::less<>> cited;
    const auto cite = [&](std::string_view provenance) {
        const auto colon = provenance.rfind(':');
        if (colon != provenance.npos && !cited.contains(provenance.substr(0, colon))) {
            c.charge(128);
            cited.emplace(provenance.substr(0, colon));
        }
    };
    const auto add = [&](std::initializer_list<std::string_view> cells) {
        std::string fact;
        for (auto cell : cells)
            frame(fact, cell, c);
        c.charge(2 * sizeof(std::string));
        facts.push_back(std::move(fact));
    };
    const auto add2 = [&](std::initializer_list<std::string_view> cells) {
        std::string fact;
        for (auto cell : cells) {
            fact += std::to_string(cell.size());
            fact += ':';
            fact += cell;
        }
        c.charge(fact.size() + 2 * sizeof(std::string));
        facts2.push_back(std::move(fact));
    };
    const auto both = [&](std::initializer_list<std::string_view> cells) {
        add(cells);
        add2(cells);
    };
    const auto number = [](auto n) { return std::to_string(n); };
    const auto features = detail::comparison_features(c.model());
    const auto schema = detail::comparison_schema(c.model(), features);
    add({"replicated-data-review-v1", c.model().id(), c.model().image().id, c.image().sha256(),
         number(c.image().image_base()), number(c.image().image_size()), c.model().name(),
         number(schema), c.model().toolchain()});
    add2({"replicated-data-review-v2", c.model().id(), c.model().image().id, c.image().sha256(),
          number(c.image().image_base()), number(c.image().image_size()), number(schema),
          c.model().toolchain()});
    if (c.data.compiler)
        both({"compiler-source-v1", c.data.compiler->sha256(),
              detail::compiler_proof_declaration_digest(c.model(), c.control)});
    // Features are derived from records. The replicated level follows from the review records this
    // digest is stored in, so framing it would make every adoption stale itself.
    // Symbol leads are framed per cited symbol below. A project-wide feature frame would make a lead on any
    // unrelated vftable stale every reviewed policy.
    for (const auto& [name, version] : features)
        if (name != "replicated-definitions" && name != symbol_lead_feature) both({"feature", name, number(version)});
    for (const auto& r : c.model().sections()) {
        add({"section", r.id, r.name, number(r.start.value), number(r.end)});
        add2({"section", r.id, number(r.start.value), number(r.end)});
    }
    for (const auto& r : c.model().modules())
        if (modules.contains(r.id)) {
            add({"module", r.id, r.name, r.object_path, r.file});
            add2({"module", r.id});
        }
    for (const auto& r : c.model().contributions()) {
        const auto rva = number(r.rva.value), size = number(r.size), kind = number(static_cast<int>(r.kind)),
                   alignment = r.alignment ? number(*r.alignment) : std::string();
        add({"owner", r.id, r.module_id, r.section_id, rva, size, kind, alignment, r.comdat ? "1" : "0",
             r.provenance});
        if (owners.contains(r.id)) {
            add2({"owner", r.id, r.module_id, r.section_id, rva, size, kind, alignment, r.comdat ? "1" : "0",
                  r.provenance});
            cite(r.provenance);
        }
    }
    for (const auto& r : c.model().symbols())
        if (symbols.contains(r.id)) {
            const auto rva = r.rva ? number(r.rva->value) : std::string(),
                       value = r.absolute_value ? number(*r.absolute_value) : std::string(),
                       binding = number(static_cast<int>(r.binding)), kind = number(static_cast<int>(r.kind)),
                       size = r.size ? number(*r.size) : std::string();
            add({"symbol", r.id, r.name, r.display_name, r.contribution_id, rva, value, binding, kind, size, r.type_id,
                 r.catalog_id, r.provenance});
            add2({"symbol", r.id, r.contribution_id, rva, value, binding, kind, size, r.type_id, r.catalog_id,
                  r.provenance});
            if (r.lead) {
                add({"symbol-lead-v1", r.id, number(r.lead)});
                add2({"symbol-lead-v1", r.id, number(r.lead)});
            }
            cite(r.provenance);
        }
    for (const auto& r : c.out().fields) {
        const auto& original = r.original;
        both({"reference", original.id, original.contribution_id, number(original.source.value),
              number(static_cast<int>(original.kind)), original.target_id, number(original.addend),
              original.observed_target ? number(original.observed_target->value) : "",
              original.observed_absolute_value ? number(*original.observed_absolute_value) : "",
              number(static_cast<int>(original.state)), original.provenance, original.file, number(original.line)});
        cite(original.provenance);
    }
    for (const auto& r : c.model().types())
        if (types.contains(r.id)) {
            const auto size = r.size ? number(*r.size) : std::string(),
                       alignment = r.alignment ? number(*r.alignment) : std::string();
            add({"type", r.id, r.name, size, alignment, r.bundle});
            add2({"type", r.id, size, alignment, r.bundle});
        }
    for (const auto& r : c.model().fold_groups())
        if (groups.contains(r.id)) {
            both({"fold", r.id, r.body_symbol_id, r.contribution_id, number(r.start.value), number(r.size),
                  r.evidence_id, r.provenance, r.verification_digest});
            cite(r.provenance);
        }
    for (const auto& r : c.model().fold_members())
        if (members.contains(r.id)) {
            const auto binding = number(static_cast<int>(r.binding)), size = number(r.size),
                       evidence = number(static_cast<int>(r.name_evidence)),
                       declaration = number(static_cast<int>(r.declaration));
            add({"member", r.id, r.group_id, r.declaration_key, r.name, r.scope, binding, size, evidence, declaration,
                 r.evidence_id, r.provenance});
            add2({"member", r.id, r.group_id, r.declaration_key, r.scope, binding, size, evidence, declaration,
                  r.evidence_id, r.provenance});
            cite(r.provenance);
        }
    for (const auto& r : c.model().fold_emissions())
        if (members.contains(r.member_id)) {
            both({"emission", r.id, r.member_id, r.unit_id, r.source_view, r.enabled ? "1" : "0",
                  r.required ? "1" : "0", r.provenance});
            cite(r.provenance);
        }
    for (const auto& r : c.model().fold_choices())
        if (refs.contains(r.reference_id) || members.contains(r.target_member_id)) {
            both({"choice", r.id, r.reference_id, r.unit_id, number(static_cast<int>(r.context)), r.source_id,
                  r.target_member_id, r.evidence_id, r.provenance});
            cite(r.provenance);
        }
    for (const auto& r : c.model().comparison_units())
        if (modules.contains(r.module_id)) {
            add({"unit", r.id, r.module_id, r.name, r.object_path, r.translation_unit, r.source_view, r.provenance});
            add2({"unit", r.id, r.module_id, r.source_view, r.provenance});
            cite(r.provenance);
        }
    std::vector<const std::vector<std::string>*> source_rows;
    for (const auto& table : c.model().extra_tables()) {
        c.step();
        if (annotation_table(table.path)) continue;
        const auto family = table.path.substr(0, table.path.find('/'));
        for (const auto& r : table.rows) {
            c.step();
            if (family == "sources.csv" && policy_sources.contains(r[0]))
                continue;
            if (family == "evidence" && is_replicated_review_evidence_kind(r[1]))
                continue;
            if (family == "evidence" && r.size() == 6 && !roles.contains(r[0]) && !symbols.contains(r[2]) &&
                !refs.contains(r[2]))
                continue;
            if (family == "aliases" && r.size() == 5 && !symbols.contains(r[1]))
                continue;
            std::string clean;
            const bool cleaned = family == "evidence" && r.size() == 6 && r[0] == c.out().group.id;
            if (cleaned) {
                auto detail = nlohmann::json::parse(r[5]);
                detail["verification_digest"] = "";
                clean = detail.dump();
            }
            std::string fact;
            frame(fact, family, c);
            for (std::size_t i = 0; i < r.size(); ++i)
                frame(fact, cleaned && i == 5 ? std::string_view(clean) : std::string_view(r[i]), c);
            c.charge(2 * sizeof(std::string));
            facts.push_back(std::move(fact));
            // Range rows are historical and decide nothing, and a source row is framed once a framed fact cites it.
            if (family == "ranges")
                continue;
            if (family == "sources.csv") {
                c.charge(sizeof(void*));
                source_rows.push_back(&r);
                continue;
            }
            if ((family == "evidence" || family == "aliases") && r.size() > 3 && !cited.contains(r[3])) {
                c.charge(128);
                cited.emplace(r[3]);
            }
            std::string fact2 = std::to_string(family.size()) + ":" + std::string(family);
            for (std::size_t i = 0; i < r.size(); ++i) {
                if (family == "aliases" && r.size() == 5 && i == 2)
                    continue;
                const std::string_view cell = cleaned && i == 5 ? std::string_view(clean) : std::string_view(r[i]);
                fact2 += std::to_string(cell.size());
                fact2 += ':';
                fact2 += cell;
            }
            c.charge(fact2.size() + 2 * sizeof(std::string));
            facts2.push_back(std::move(fact2));
        }
    }
    for (const auto* r : source_rows)
        if (r->size() == 4 && cited.contains((*r)[0]))
            add2({"sources.csv", (*r)[0], (*r)[2], (*r)[3]});
    // Bound comparison work before sorting; no user callback can run here.
    std::size_t levels = 0;
    for (auto n = facts.size(); n > 1; n >>= 1)
        ++levels;
    need(!levels || facts.size() <= c.limits.visits / levels, "dependency sorting exceeds work budget");
    c.step(facts.size() * levels);
    std::ranges::sort(facts);
    std::string framed;
    for (const auto& fact : facts) {
        frame(framed, fact, c);
    }
    // Generation 2 has no more facts than generation 1, which the steps above already bound.
    std::ranges::sort(facts2);
    std::string framed2;
    for (const auto& fact : facts2) {
        framed2 += std::to_string(fact.size());
        framed2 += ':';
        framed2 += fact;
    }
    c.charge(framed2.size());
    return {sha256(framed2), sha256(framed)};
}
void capture_copies(Capture& c, const ReplicatedDefinitions& records, Intervals& ranges,
                    std::vector<std::vector<std::byte>>& payloads)
{
    std::map<std::string_view, const Contribution*> owners;
    for (const auto& owner : c.model().contributions()) {
        c.step();
        c.charge(128);
        owners.emplace(owner.id, &owner);
    }
    std::vector<const Contribution*> owner_rows;
    Intervals owner_spans;
    for (const auto& [id, owner] : owners) {
        (void)id;
        c.step();
        owner_rows.push_back(owner);
        if (owner->size)
            owner_spans.add(owner->rva.value, owner->size, owner_rows.size() - 1, c);
    }
    owner_spans.finish(c);
    for (const auto& original : records.copies)
        if (original.group == c.out().group.id) {
            c.step();
            need(c.out().copies.size() < c.limits.copies, "copy limit exceeded");
            c.charge(4 * sizeof(ReplicatedDataCopy) + 1024);
            ReplicatedDataCopy copy;
            copy.original = original;
            const auto prior_issues = c.out().diagnostics.size();
            const auto& symbol = c.get(c.model().symbols(), original.symbol);
            const auto& owner = c.get(c.model().contributions(), original.owner);
            copy.size = symbol.size;
            if (copy.size)
                copy.extent = ReplicatedExtentKind::Symbol;
            if (!symbol.type_id.empty()) {
                const auto& type = c.get(c.model().types(), symbol.type_id);
                if (!copy.size && type.size) {
                    copy.size = type.size;
                    copy.extent = ReplicatedExtentKind::Type;
                } else if (copy.size && type.size && copy.size != type.size)
                    c.issue("replica-extent-conflict", original.id, "Stored symbol and native type extents disagree");
            }
            const auto literal = parse_real_literal_name(original.raw_name);
            if (literal.status == RealNameStatus::Unsupported)
                c.issue("replica-value-name", original.id, std::string(literal.problem));
            if (!copy.size && literal.status == RealNameStatus::Value) {
                copy.size = literal.width;
                copy.extent = ReplicatedExtentKind::ValueName;
            }
            std::vector<std::byte> bytes;
            const bool bounded = copy.size && *copy.size <= std::uint64_t(UINT32_MAX) + 1 - original.start.value;
            const auto end = bounded ? std::uint64_t(original.start.value) + *copy.size : 0;
            if (!copy.size || !*copy.size)
                c.issue("replica-extent-unknown", original.id,
                        "Copy needs a confirmed original extent; section tails and NULs are not extents");
            else if (!bounded)
                c.issue("replica-extent-domain", original.id, "Declared extent exceeds the original address domain");
            else if (original.storage != SectionKind::Bss &&
                     (*copy.size > c.limits.member_bytes ||
                      *copy.size > c.limits.payload_bytes - c.out().payload_bytes))
                throw ExportLimitError("Replicated data review payload limit exceeded");
            else if (original.start.value < owner.rva.value || end > std::uint64_t(owner.rva.value) + owner.size ||
                     end > c.image().image_size())
                c.issue("replica-extent-owner", original.id, "Copy extent exceeds its original owner or image");
            else {
                bool unique = true;
                owner_spans.touching(original.start.value, end, c, [&](const Span& span) {
                    if (owner_rows[span.index]->id != owner.id)
                        unique = false;
                });
                copy.unique_owner = unique;
                if (!unique)
                    c.issue("replica-ownership-overlap", original.id, "Copy has competing original ownership");
                if (original.storage == SectionKind::Code)
                    c.issue("replica-executable-data", original.id,
                            "Embedded executable storage needs a separate native storage review");
                else if (original.storage == SectionKind::Bss) {
                    copy.backed = review_detail::loads_zero(*c.backing, c.image(), original.start, *copy.size, c);
                    if (!copy.backed)
                        c.issue("replica-bss-backing", original.id,
                                "BSS geometry does not load as zero: it is unmapped or has non-zero file bytes");
                } else {
                    const auto file = c.file_offset(original.start, *copy.size);
                    copy.backed = file.has_value();
                    if (!file)
                        c.issue("replica-backing", original.id, "Copy lacks complete original file backing");
                    const auto executable = c.backing->executable(original.start, *copy.size, c);
                    if (executable) {
                        copy.backed = false;
                        c.issue("replica-executable-data", original.id,
                                "Original executable section bytes require a separate native storage review");
                    } else if (file) {
                        c.charge(4 * static_cast<std::size_t>(*copy.size));
                        bytes = c.read(original.start, static_cast<std::size_t>(*copy.size));
                        c.out().payload_bytes += bytes.size();
                        copy.payload_sha256 = sha256(bytes);
                        if (bytes.size() <= 32) {
                            static constexpr char digits[] = "0123456789abcdef";
                            c.charge(2 * bytes.size() + 32);
                            for (const auto b : bytes) {
                                copy.payload_hex += digits[std::to_integer<unsigned>(b) >> 4];
                                copy.payload_hex += digits[std::to_integer<unsigned>(b) & 0xf];
                            }
                        }
                    }
                }
                ranges.add(original.start.value, *copy.size, c.out().copies.size(), c);
            }
            if (literal.status == RealNameStatus::Value &&
                (!copy.size || *copy.size != literal.width || original.storage == SectionKind::Bss ||
                 bytes.size() != literal.width ||
                 !std::equal(literal.bytes().begin(), literal.bytes().end(), bytes.begin())))
                c.issue("replica-value-name", original.id,
                        "Compiler value name disagrees with the selected bytes or their width");
            copy.payload_valid = c.out().diagnostics.size() == prior_issues && copy.backed && copy.unique_owner;
            c.out().copies.push_back(std::move(copy));
            payloads.push_back(std::move(bytes));
        }
    ranges.finish(c);
}
bool in_range(const ReplicatedDataCopy& copy, std::uint64_t start, std::uint64_t end)
{
    return copy.size && start >= copy.original.start.value &&
           end <= std::uint64_t(copy.original.start.value) + *copy.size;
}
void aliases(Capture& c, const Intervals& ranges)
{
    std::set<std::string_view> members;
    for (const auto& copy : c.out().copies)
        members.insert(copy.original.symbol);
    for (const auto& s : c.model().symbols()) {
        c.step();
        if (!s.rva || members.contains(s.id))
            continue;
        std::vector<StableId> copies;
        const bool bounded = s.size.value_or(1) <= std::uint64_t(UINT32_MAX) + 1 - s.rva->value;
        const auto end = bounded ? std::uint64_t(s.rva->value) + s.size.value_or(1) : std::uint64_t(UINT32_MAX) + 1;
        ranges.touching(s.extent_start().value, end, c, [&](const auto& span) {
            c.text(c.out().copies[span.index].original.id);
            copies.push_back(c.out().copies[span.index].original.id);
        });
        if (copies.empty())
            continue;
        if (!bounded)
            c.issue("replica-alias-extent", s.id, "An overlapping alias has an invalid original extent");
        need(c.out().aliases.size() < c.limits.aliases, "alias limit exceeded");
        for (auto text : {s.id, s.name, s.display_name, s.contribution_id, s.type_id, s.catalog_id, s.provenance})
            c.text(text);
        c.charge(4 * sizeof(ReplicatedDataAlias));
        c.out().aliases.push_back({s, std::move(copies)});
    }
}
void capture_fields(Capture& c, const Intervals& ranges, std::set<StableId, std::less<>>* weak_fallback_names)
{
    Intervals accepted;
    std::vector<const ProjectReference*> refs;
    std::vector<const Contribution*> owners;
    Intervals owner_ranges;
    for (const auto& owner : c.model().contributions()) {
        c.step();
        c.charge(2 * sizeof(void*));
        owners.push_back(&owner);
        if (owner.size)
            owner_ranges.add(owner.rva.value, owner.size, owners.size() - 1, c);
    }
    owner_ranges.finish(c);
    for (const auto& r : c.model().references()) {
        c.step();
        c.charge(2 * sizeof(void*));
        refs.push_back(&r);
        if (r.state == diffzilla::ReferenceState::Accepted)
            accepted.add(r.source.value, 4, refs.size() - 1, c);
    }
    accepted.finish(c);
    std::set<StableId> contextual;
    if (c.model().required_features().contains("weak-externals")) {
        NativeTaskControl quiet;
        if (c.control)
            quiet.stop_token = c.control->stop_token;
        WeakModelLimits weak_limits;
        weak_limits.visited_records = c.limits.visits - c.out().visits;
        weak_limits.retained_bytes = c.limits.retained_bytes - c.out().retained_bytes;
        // This is a review-only predicate. The captured source grants no
        // emission/policy authority and does not bypass publication gates.
        const auto weak = c.data.compiler
            ? detail::weak_externals_with_bytes(c.model(), c.image(), c.data.compiler, weak_limits,
                weak_limits.retained_bytes + c.data.compiler->retained_bytes(), &quiet)
            : detail::weak_externals_for_context(c.model(), c.image(), weak_limits, weak_limits.retained_bytes, &quiet);
        c.step(weak.visited_records);
        c.charge(weak.retained_bytes);
        if (weak_fallback_names)
            for (const auto& declaration : weak.declarations)
                if (declaration.fallback_kind == WeakFallbackKind::Symbol)
                    weak_fallback_names->insert(declaration.fallback_id);
        for (const auto& projection : weak.projections) {
            c.step();
            c.charge(128);
            contextual.insert(projection.reference_id);
        }
        for (const auto& ordinary : weak.ordinary_overrides) {
            c.step();
            c.charge(128);
            contextual.insert(ordinary.reference_id);
        }
    }
    c.out().original_fields_consistent = true;
    c.out().ordinary_consumers_routable = true;
    // Copies by their symbol, so a field finds the copies it names or holds without reading every copy.
    std::map<std::string_view, std::vector<std::size_t>> by_symbol;
    for (std::size_t n = 0; n < c.out().copies.size(); ++n) {
        c.step();
        by_symbol[c.out().copies[n].original.symbol].push_back(n);
    }
    for (const auto* row : refs) {
        c.step();
        const auto& r = *row;
        std::vector<StableId> sources, targets;
        ranges.touching(r.source.value, std::uint64_t(r.source.value) + 4, c, [&](const auto& span) {
            c.text(c.out().copies[span.index].original.id);
            sources.push_back(c.out().copies[span.index].original.id);
        });
        auto intended = target(c, r);
        const auto at = c.file_offset(r.source, 4);
        const auto bits = at ? std::optional{word(c.image().bytes().subspan(*at, 4))} : std::nullopt;
        const auto actual = bits ? observed(c, r, *bits, intended) : std::nullopt;
        const auto compiler_bits = at && c.data.compiler ? std::optional{word(c.read(r.source, 4))} : bits;
        const auto compiler_actual = compiler_bits ? observed(c, r, *compiler_bits, intended) : std::nullopt;
        // A field belongs to the symbol it names. A copy is its target when it names the copy, or when its intent or
        // an observation lies in the copy. When it names a symbol outside every copy, the name explains an address
        // equal to its intent wherever the addend reaches, as an array's end or the base of array[i-1] can fall on
        // the copy after or before it; an observation that differs from the intent still counts. One naming a
        // symbol inside a copy (an alias) still reads that copy.
        std::set<std::size_t> relevant;
        if (const auto named = by_symbol.find(r.target_id); named != by_symbol.end())
            relevant.insert(named->second.begin(), named->second.end());
        bool named_elsewhere = false;
        if (!r.target_id.empty() && !r.target_id.starts_with("anchor:") && !by_symbol.contains(r.target_id))
            if (const auto* s = c.row(c.model().symbols(), r.target_id); s && s->rva && !s->absolute_value) {
                named_elsewhere = true;
                ranges.touching(s->rva->value, std::uint64_t(s->rva->value) + 1, c,
                                [&](const auto&) { named_elsewhere = false; });
            }
        const auto holds = [&](std::uint32_t value) {
            ranges.touching(value, std::uint64_t(value) + 1, c, [&](const auto& span) { relevant.insert(span.index); });
        };
        const auto explained = [&](std::uint32_t value) {
            return named_elsewhere && intended && !intended->absolute && intended->value == value;
        };
        for (const auto value : {intended, actual, compiler_actual})
            if (value && !value->absolute && !explained(value->value))
                holds(value->value);
        if (r.observed_target && !explained(r.observed_target->value))
            holds(r.observed_target->value);
        for (const auto n : relevant) {
            c.step();
            const auto& copy = c.out().copies[n];
            c.text(copy.original.id);
            targets.push_back(copy.original.id);
        }
        if (sources.empty() && targets.empty())
            continue;
        need(c.out().fields.size() < c.limits.fields, "field limit exceeded");
        for (auto text : {r.id, r.contribution_id, r.target_id, r.provenance, r.file})
            c.text(text);
        c.charge(4 * sizeof(ReplicatedDataField));
        ReplicatedDataField field;
        field.original = r;
        field.source_copies = std::move(sources);
        field.target_copies = std::move(targets);
        field.file_offset = at;
        field.word = bits;
        field.intended = intended;
        field.observed = actual;
        if (c.data.compiler) {
            field.compiler_word = compiler_bits;
            field.compiler_observed = compiler_actual;
        }
        if (!r.target_id.empty()) {
            const auto name =
                r.target_id.starts_with("anchor:") ? r.target_id : c.get(c.model().symbols(), r.target_id).name;
            c.text(name);
            field.target_name = name;
        }
        const auto* owner = c.row(c.model().contributions(), r.contribution_id);
        bool source_ok = owner && owner->kind != SectionKind::Bss && r.source.value >= owner->rva.value &&
                         std::uint64_t(r.source.value) + 4 <= std::uint64_t(owner->rva.value) + owner->size && at;
        owner_ranges.touching(r.source.value, std::uint64_t(r.source.value) + 4, c, [&](const auto& span) {
            if (owners[span.index]->id != r.contribution_id)
                source_ok = false;
        });
        // A different accepted field cannot normalize overlapping bytes.
        accepted.touching(r.source.value, std::uint64_t(r.source.value) + 4, c, [&](const auto& span) {
            if (refs[span.index]->id != r.id)
                source_ok = false;
        });
        if (r.state == diffzilla::ReferenceState::Rejected) {
            field.consumer = ReplicatedConsumerKind::Numeric;
            field.consistent = source_ok;
            field.symbolic = false;
            if (!field.target_copies.empty())
                c.out().ordinary_consumers_routable = false;
        } else if (r.state == diffzilla::ReferenceState::Unresolved) {
            field.consumer = ReplicatedConsumerKind::Unresolved;
            field.consistent = false;
            c.out().ordinary_consumers_routable = false;
            c.issue("replica-unresolved-field", r.id, "A relevant field still lacks an accepted symbolic decision");
        } else {
            field.consistent =
                source_ok && intended && compiler_actual && *intended == *compiler_actual &&
                (!r.observed_target || (actual && !actual->absolute && r.observed_target->value == actual->value)) &&
                (!r.observed_absolute_value || (actual && actual->absolute && *r.observed_absolute_value == actual->value));
            field.symbolic = field.consistent;
            field.consumer = ReplicatedConsumerKind::Direct;
            if (!field.consistent)
                c.issue("replica-field-disagreement", r.id,
                        "Selected bytes, ownership, original observation and accepted intent disagree");
            // Exact symbol IDs only. An anchor or coincident alias is not a copy identity.
            bool direct = false;
            if (const auto named = by_symbol.find(r.target_id); named != by_symbol.end())
                for (const auto n : named->second) {
                    const auto& copy = c.out().copies[n];
                    direct = true;
                    if (!copy.size || r.addend < 0 || std::uint64_t(r.addend) >= *copy.size) {
                        c.out().ordinary_consumers_routable = false;
                        field.consumer = ReplicatedConsumerKind::Alias;
                    } else if (r.addend)
                        field.consumer = ReplicatedConsumerKind::Interior;
                    if (std::ranges::find(field.source_copies, copy.original.id) != field.source_copies.end())
                        field.consumer = ReplicatedConsumerKind::Self;
                }
            if (!field.target_copies.empty() && !direct) {
                field.consumer = ReplicatedConsumerKind::Alias;
                c.out().ordinary_consumers_routable = false;
            }
            if (contextual.contains(r.id)) {
                field.consumer = ReplicatedConsumerKind::Contextual;
                c.out().ordinary_consumers_routable = false;
            }
            for (const auto& fold : c.model().fold_groups()) {
                c.step();
                if (overlap(r.source.value, std::uint64_t(r.source.value) + 4, fold.start.value,
                            std::uint64_t(fold.start.value) + fold.size)) {
                    field.consumer = ReplicatedConsumerKind::Contextual;
                    c.out().ordinary_consumers_routable = false;
                }
            }
            if (!field.target_copies.empty() && owner &&
                std::ranges::any_of(c.model().comparison_units(),
                                    [&](const auto& unit) { return unit.module_id == owner->module_id; })) {
                field.consumer = ReplicatedConsumerKind::Contextual;
                c.out().ordinary_consumers_routable = false;
            }
        }
        for (const auto& id : field.source_copies) {
            const auto at_copy =
                std::ranges::find(c.out().copies, id, [](const auto& copy) { return copy.original.id; });
            need(at_copy != c.out().copies.end(), "The comparison input for this copy is no longer available");
            if (!in_range(*at_copy, r.source.value, std::uint64_t(r.source.value) + 4) ||
                r.contribution_id != at_copy->original.owner) {
                field.consistent = false;
                field.symbolic = false;
                c.issue("replica-crossing-field", r.id,
                        "A relevant field crosses a copy extent or belongs to another owner");
            }
            if (parse_real_literal_name(at_copy->original.raw_name).status == RealNameStatus::Value && field.symbolic) {
                field.consistent = false;
                field.symbolic = false;
                at_copy->payload_valid = false;
                c.issue("replica-value-field", id, "A compiler value constant cannot contain a symbolic field");
            }
        }
        // A later source-copy check can invalidate the field for every copy.
        // Count only its final state, including fields in reserved BSS storage.
        for (const auto& id : field.source_copies) {
            c.step();
            const auto copy =
                std::ranges::find(c.out().copies, id, [](const auto& value) { return value.original.id; });
            need(copy != c.out().copies.end(), "The comparison input for this copy is no longer available");
            if (field.symbolic && field.consistent)
                ++copy->symbolic_fields;
            else
                ++copy->numeric_fields;
            if (!field.consistent)
                copy->payload_valid = false;
        }
        if (!field.consistent) {
            c.out().original_fields_consistent = false;
            c.out().ordinary_consumers_routable = false;
        }
        c.out().fields.push_back(std::move(field));
    }
}
std::string normalized(Capture& c, const ReplicatedDataCopy& copy, const std::vector<std::byte>& payload)
{
    std::string result;
    const std::string_view raw = payload.empty()
                                     ? std::string_view{}
                                     : std::string_view(reinterpret_cast<const char*>(payload.data()), payload.size());
    frame(result, std::to_string(static_cast<int>(copy.original.storage)), c);
    frame(result, copy.size ? std::to_string(*copy.size) : "", c);
    if (copy.original.storage == SectionKind::Bss)
        return result;
    std::vector<const ReplicatedDataField*> fields;
    for (const auto& f : c.out().fields) {
        c.step();
        if (f.symbolic && f.consistent && std::ranges::find(f.source_copies, copy.original.id) != f.source_copies.end())
            fields.push_back(&f);
    }
    std::ranges::sort(fields, {}, [](const auto* field) { return field->original.source.value; });
    std::size_t cursor = 0;
    for (const auto* field : fields) {
        c.step();
        const auto offset = std::size_t(field->original.source.value - copy.original.start.value);
        need(offset >= cursor && offset + 4 <= payload.size(), "normalized symbolic fields overlap or exceed payload");
        frame(result, raw.substr(cursor, offset - cursor), c);
        const auto& r = field->original;
        frame(result, "symbolic-field", c);
        frame(result, std::to_string(static_cast<int>(r.kind)), c);
        const bool self = r.target_id == copy.original.symbol;
        frame(result, self ? "self-copy" : "native-target", c);
        if (!self)
            frame(result, r.target_id, c);
        frame(result, field->intended && field->intended->absolute ? "fixed" : "image", c);
        frame(result, std::to_string(r.addend), c);
        cursor = offset + 4;
    }
    frame(result, raw.substr(cursor), c);
    return result;
}
// Why the copies disagree, one copy at a time against the home: its size, its storage, a payload that is not
// valid, the first byte that differs with both values, or fields that differ in equal bytes.
void differing_copies(Capture& c, const std::vector<std::vector<std::byte>>& payloads,
                      const std::vector<std::string>& forms)
{
    const auto& copies = c.out().copies;
    const auto home = std::ranges::find(copies, c.out().group.home_copy, [](const auto& v) { return v.original.id; });
    if (home == copies.end())
        return;
    const auto h = static_cast<std::size_t>(home - copies.begin());
    const auto byte = [](std::byte b) {
        static constexpr char digits[] = "0123456789abcdef";
        const auto v = std::to_integer<unsigned>(b);
        return std::string{digits[v >> 4], digits[v & 0xfu]};
    };
    std::size_t reported = 0;
    for (std::size_t n = 0; n < copies.size() && reported < 64; ++n) {
        c.step();
        const auto& copy = copies[n];
        std::string module = copy.original.module;
        for (const auto& m : c.model().modules()) {
            c.step();
            if (m.id == copy.original.module)
                module = m.name;
        }
        const auto who = module + "'s copy " +
                         (copy.original.raw_name.empty() ? copy.original.symbol : copy.original.raw_name) + " at " +
                         detail::hex(std::uint64_t(c.image().image_base()) + copy.original.start.value);
        std::string why;
        if (!copy.size || !home->size)
            why = who + " has no confirmed size";
        else if (n != h && *copy.size != *home->size)
            why = who + " is " + std::to_string(*copy.size) + " bytes against the home's " +
                  std::to_string(*home->size);
        else if (n != h && copy.original.storage != home->original.storage)
            why = who + " is in another kind of storage than the home";
        else if (!copy.payload_valid)
            why = who + " has bytes that cannot be compared";
        else if (n != h && forms[n] != forms[h]) {
            const auto& a = payloads[n];
            const auto& b = payloads[h];
            const auto common = std::min(a.size(), b.size());
            std::size_t at = 0;
            while (at < common && a[at] == b[at])
                ++at;
            if (at < common)
                why = who + " differs at " + detail::hex(at) + ", " + byte(a[at]) + " against the home's " + byte(b[at]);
            else
                why = who + " has fields that differ from the home's";
        }
        if (why.empty())
            continue;
        ++reported;
        c.issue("replica-copy-difference", copy.original.id, why);
    }
}
} // namespace
const ReplicatedDataReviewSummary& ReplicatedDataReview::summary() const noexcept { return data_->summary; }
const std::shared_ptr<const PostLinkPatchSet>& ReplicatedDataReview::compiler_bytes() const noexcept
{
    return data_->compiler;
}
bool ReplicatedDataReview::is_current(const ProjectReadView& model, const PeImage& image) const noexcept
{
    return detail::ProjectReadAccess::same_source(model, data_->model) &&
           image.sha256() == data_->summary.image_sha256 && image.image_base() == data_->summary.image_base &&
           image.image_size() == data_->summary.image_size;
}
ReplicatedDataReview review_replicated_data(ProjectReadView model, std::shared_ptr<const PeImage> image,
                                            StableId group_id, ReplicatedDataReviewLimits limits,
                                            const NativeTaskControl* control,
                                            std::set<StableId, std::less<>>* weak_fallback_names)
{
    detail::task_checkpoint(control);
    need(model.structurally_validated() && image, "review needs an immutable validated mapping and original image");
    need(model.image().sha256 == image->sha256() && model.image().image_base == image->image_base() &&
             model.image().image_size == image->image_size(),
         "original image identity differs");
    ReplicatedDataReviewLimits max;
    const auto rows = detail::mapping_rows(detail::ProjectReadFields(model));
    max.visits = detail::scaled_visit_limit(max.visits, max.visits, rows);
    limits.visits = detail::scaled_visit_limit(limits.visits, ReplicatedDataReviewLimits{}.visits, rows);
    max.retained_bytes = detail::scaled_byte_limit(max.retained_bytes, max.retained_bytes, rows);
    limits.retained_bytes = detail::scaled_byte_limit(limits.retained_bytes, ReplicatedDataReviewLimits{}.retained_bytes, rows);
    need(limits.visits <= max.visits && limits.retained_bytes <= max.retained_bytes && limits.copies <= max.copies &&
             limits.fields <= max.fields && limits.aliases <= max.aliases && limits.member_bytes <= max.member_bytes &&
             limits.payload_bytes <= max.payload_bytes,
         "limits may only be lowered");
    auto data = std::make_shared<ReplicatedDataReviewData>();
    data->model = std::move(model);
    data->image = std::move(image);
    Capture c{*data, limits, control};
    c.charge(sizeof(*data));
    NativeTaskControl quiet;
    if (control)
        quiet.stop_token = control->stop_token;
    ReplicatedLimits mapping_limits;
    mapping_limits.visited_records = limits.visits;
    mapping_limits.retained_bytes = limits.retained_bytes - c.out().retained_bytes;
    const auto records = replicated_definitions(data->model, mapping_limits, &quiet);
    c.step(records.visited_records);
    c.charge(records.retained_bytes);
    const auto group = std::ranges::find(records.groups, group_id, &ReplicatedDefinition::id);
    need(group != records.groups.end(), "No replicated group has this ID");
    c.out().group = *group;
    c.out().image_sha256 = c.image().sha256();
    c.out().image_base = c.image().image_base();
    c.out().image_size = c.image().image_size();
    data->compiler = detail::capture_compiler_proof_bytes(data->model, c.image(), &quiet,
        limits.retained_bytes - c.out().retained_bytes);
    if (data->compiler) {
        c.charge(data->compiler->retained_bytes());
        c.out().compiler_patch_set_sha256 = data->compiler->sha256();
    }
    c.backing.emplace(c.image(), c);
    std::vector<std::vector<std::byte>> payloads;
    Intervals ranges;
    capture_copies(c, records, ranges, payloads);
    std::set<std::string_view> selected;
    for (const auto& copy : c.out().copies)
        selected.insert(copy.original.id);
    for (const auto& role : records.roles)
        if (selected.contains(role.copy)) {
            c.step();
            c.charge(4 * sizeof(ReplicatedRole) + 2048);
            c.out().lifecycle.push_back(role);
        }
    aliases(c, ranges);
    capture_fields(c, ranges, weak_fallback_names);
    std::vector<std::string> forms;
    for (std::size_t n = 0; n < c.out().copies.size(); ++n) {
        auto& copy = c.out().copies[n];
        const auto form = normalized(c, copy, payloads[n]);
        copy.normalized_sha256 = sha256(form);
        forms.push_back(form);
    }
    c.out().payload_equivalent = !forms.empty() && std::ranges::all_of(forms, [&](const auto& form) {
        return form == forms.front();
    }) && std::ranges::all_of(c.out().copies, [](const auto& copy) { return copy.size && copy.payload_valid; });
    if (!c.out().payload_equivalent) {
        c.issue("replica-payload-difference", c.out().group.id,
                "Original extents, storage or normalized payloads do not all agree");
        differing_copies(c, payloads, forms);
    }
    std::tie(c.out().dependency_digest, c.out().dependency_digest_v1) = dependencies(c);
    detail::task_progress(control, "replicated-data-ready", 1, 1);
    return ReplicatedDataReview(std::move(data));
}
} // namespace diffzilla::diff
