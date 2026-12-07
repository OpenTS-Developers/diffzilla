#include "diff_replicas.hpp"
#include "data_view.hpp"
#include "diffzilla/diff_generated.hpp"
#include "diffzilla/diff_literals.hpp"
#include <algorithm>
#include <charconv>
#include <map>
#include <set>

namespace diffzilla::diff
{
std::string_view replica_search_status_name(ReplicaSearchStatus s) noexcept
{
    switch (s) {
    case ReplicaSearchStatus::Complete:
        return "complete";
    case ReplicaSearchStatus::EvidenceIncomplete:
        return "evidence-incomplete";
    case ReplicaSearchStatus::WorkLimit:
        return "work-limit";
    case ReplicaSearchStatus::AllocationLimit:
        return "allocation-limit";
    case ReplicaSearchStatus::InvalidContext:
        return "invalid-context";
    }
    return "invalid-context";
}
namespace
{
struct BudgetExceeded {
};
void frame(std::string& out, std::string_view value)
{
    out += std::to_string(value.size());
    out += ':';
    out += value;
}
bool local_data(const ProjectSymbol& symbol)
{
    const auto generated = inspect_generated_symbol(symbol.name, "msvc5");
    const bool numbered_label = symbol.name.starts_with("$L") && symbol.name.size() > 2 &&
                                std::ranges::all_of(std::string_view(symbol.name).substr(2),
                                                    [](unsigned char c) { return c >= '0' && c <= '9'; });
    return !numbered_label && (!generated || generated->kind == GeneratedKind::ValueNamedConstant) &&
           symbol.kind == SymbolKind::Data && symbol.binding == SymbolBinding::Local && symbol.rva &&
           !symbol.contribution_id.empty();
}
struct NameEvidence {
    ReplicaSearchStatus status = ReplicaSearchStatus::Complete;
    std::size_t skipped = 0;
    std::vector<ReplicaCandidate> groups;
};
} // namespace
struct ReplicaIndex::Impl {
    ProjectReadView model;
    const PeImage& image;
    const Listing* listing;
    std::uint64_t listing_generation = 0;
    std::unique_ptr<Listing> owned_listing;
    ReplicaLimits limits;
    std::size_t work = 0, retained = 0, read_bytes = 0;
    bool indexed = false;
    std::map<std::string_view, std::vector<const ProjectSymbol*>, std::less<>> names;
    std::map<std::string, NameEvidence, std::less<>> evidence;
    Impl(const ProjectReadView& m, const PeImage& i, const Listing* l, ReplicaLimits v)
        : model(m), image(i), listing(l), listing_generation(l ? l->generation() : 0), limits(v)
    {
        if (!model.structurally_validated() || model.image().sha256 != image.sha256() ||
            model.image().image_base != image.image_base() || model.image().image_size != image.image_size())
            throw ValidationError("Replica discovery requires the mapping's verified original image");
        const ReplicaLimits maximum;
        if (v.work > maximum.work || v.indexed_symbols > maximum.indexed_symbols ||
            v.cached_names > maximum.cached_names || v.members_per_name > maximum.members_per_name ||
            v.member_bytes > maximum.member_bytes || v.total_bytes > maximum.total_bytes ||
            v.retained_bytes > maximum.retained_bytes || v.triggers > maximum.triggers)
            throw ValidationError("Replica discovery limits exceed supported maxima");
    }
    void step(std::size_t amount, const NativeTaskControl* c)
    {
        detail::task_checkpoint(c);
        if (amount > limits.work - work)
            throw BudgetExceeded{};
        work += amount;
    }
    std::shared_ptr<const ProjectNameIndex> ids = model.fixed_name_index();
    template <class T>
    const T* row(const ProjectRecords<T>& rows, std::string_view id, const NativeTaskControl* control)
    {
        if (rows.has_id_index() || ids) {
            step(1, control);
            return find_by_id(ids.get(), rows, id);
        }
        for (const auto& value : rows) {
            step(1, control);
            if (value.id == id)
                return &value;
        }
        return nullptr;
    }
    std::optional<detail::OrdinaryDataViewLayout> view_layout(std::string_view symbol, const NativeTaskControl* control)
    {
        if (!model.required_features().contains("ordinary-data-view"))
            return {};
        // Charge conservative lookup and descriptor-input work before calling
        // the separately bounded native layout validator.
        step(3 * (model.symbols().has_id_index() ? 1 : model.symbols().size()) +
                 (model.contributions().has_id_index() ? 1 : model.contributions().size()),
             control);
        for (const auto& table : model.extra_tables()) {
            step(1, control);
            if (!table.path.starts_with("evidence/"))
                continue;
            for (const auto& fields : table.rows) {
                step(1, control);
                for (const auto& cell : fields)
                    step(cell.size(), control);
            }
        }
        return detail::ordinary_data_view_layout(model, symbol, control);
    }
    bool context_valid() const
    {
        return model.image().sha256 == image.sha256() && model.image().image_base == image.image_base() &&
               model.image().image_size == image.image_size() &&
               (!listing || listing->generation() == listing_generation);
    }
    const Listing& observations()
    {
        if (!listing) {
            owned_listing = std::make_unique<Listing>(model, &image);
            listing = owned_listing.get();
            listing_generation = listing->generation();
        }
        return *listing;
    }
    void build_index(const NativeTaskControl* c)
    {
        if (indexed)
            return;
        decltype(names) staged;
        std::size_t count = 0, cost = 0;
        for (const auto& symbol : model.symbols()) {
            step(1, c);
            if (!local_data(symbol))
                continue;
            if (++count > limits.indexed_symbols || symbol.name.size() > 4096)
                throw BudgetExceeded{};
            step(symbol.name.size(), c);
            if (160 > limits.retained_bytes - retained - cost)
                throw BudgetExceeded{};
            cost += 160;
            staged[symbol.name].push_back(&symbol);
        }
        names.swap(staged);
        retained += cost;
        indexed = true;
    }
    // The local data symbols of one name, in project order.
    std::vector<const ProjectSymbol*> named(std::string_view name, const NativeTaskControl* c)
    {
        if (!ids) {
            const auto found = names.find(name);
            return found == names.end() ? std::vector<const ProjectSymbol*>{} : found->second;
        }
        std::vector<const ProjectSymbol*> out;
        for (const auto& [unused, symbol] : rows_named(ids->symbols, name)) {
            step(1, c);
            if (local_data(*symbol)) {
                if (out.size() >= limits.members_per_name)
                    throw BudgetExceeded{};
                out.push_back(symbol);
            }
        }
        return out;
    }
    NameEvidence load(std::string_view name, const NativeTaskControl* c)
    {
        NameEvidence out;
        const auto members = named(name, c);
        if (members.empty())
            return out;
        if (members.size() > limits.members_per_name)
            throw BudgetExceeded{};
        struct Group {
            ReplicaCandidate candidate;
            std::vector<std::byte> payload;
        };
        std::vector<Group> groups;
        std::size_t temporary = 0;
        const auto staging = [&](std::size_t bytes) {
            if (bytes > limits.retained_bytes - retained - temporary)
                throw BudgetExceeded{};
            temporary += bytes;
        };
        for (const auto* symbol : members) {
            step(1, c);
            const auto* owner = row(model.contributions(), symbol->contribution_id, c);
            const auto skip = [&] {
                ++out.skipped;
                out.status = ReplicaSearchStatus::EvidenceIncomplete;
            };
            if (!owner || (owner->kind != SectionKind::Data && owner->kind != SectionKind::ReadOnlyData))
                continue;
            // Copy geometry has one start; a lead-bearing definition is not a replica in v1.
            if (symbol->lead) {
                skip();
                continue;
            }
            const auto view = view_layout(symbol->id, c);
            if (view && !view->is_owner)
                continue;
            auto size = symbol->size;
            auto source = ExtentSource::Mapping;
            if (!size && !symbol->type_id.empty()) {
                if (const auto* type = row(model.types(), symbol->type_id, c))
                    size = type->size;
                source = ExtentSource::Mapping; // Size from a native opaque declaration, never a rebuilt type.
            }
            if (!size && view && view->is_owner) {
                size = view->owner_size;
                source = ExtentSource::Mapping;
            }
            const auto literal = parse_real_literal_name(name);
            if (literal.status == RealNameStatus::Unsupported) {
                skip();
                continue;
            }
            if (!size && literal.status == RealNameStatus::Value) {
                size = literal.width;
                source = ExtentSource::ValueName;
            }
            if (!size || !*size || *size > limits.member_bytes) {
                skip();
                continue;
            }
            const auto begin = symbol->rva->value;
            if (begin < owner->rva.value || begin >= std::uint64_t(owner->rva.value) + owner->size ||
                *size > std::uint64_t(owner->rva.value) + owner->size - begin ||
                !image.file_offset(*symbol->rva, *size)) {
                skip();
                continue;
            }
            const auto& listing_ref = observations();
            const auto owners = listing_ref.query_owners(*symbol->rva);
            const auto own = listing_ref.contribution(owner->id);
            if (owners.total() != 1 || !own || own->overlapping_contribution_count) {
                skip();
                continue;
            }
            ReferenceQuery query;
            query.mode = ReferenceQueryMode::SourceFieldsTouching;
            query.begin = *symbol->rva;
            query.end = std::uint64_t(begin) + *size;
            const auto handle = listing_ref.query_references(query);
            if (handle.total() > 4096)
                throw BudgetExceeded{};
            std::size_t symbolic = 0, rejected = 0;
            for (std::size_t at = 0;;) {
                const auto page = listing_ref.reference_page(handle, at, 128);
                for (const auto& field : page.entries) {
                    step(1, c);
                    if (field.reference.state == diffzilla::ReferenceState::Rejected)
                        ++rejected;
                    else
                        ++symbolic;
                }
                if (!page.next_offset)
                    break;
                at = *page.next_offset;
            }
            if (literal.status == RealNameStatus::Value && (*size != literal.width || symbolic)) {
                skip();
                continue;
            }
            if (*size > limits.total_bytes - read_bytes)
                throw BudgetExceeded{};
            read_bytes += static_cast<std::size_t>(*size);
            auto payload = image.read(*symbol->rva, *size);
            if (literal.status == RealNameStatus::Value &&
                !std::equal(literal.bytes().begin(), literal.bytes().end(), payload.begin())) {
                skip();
                continue;
            }
            const auto hash = sha256(payload);
            auto at = std::ranges::find_if(groups, [&](const auto& group) {
                return group.candidate.content_sha256 == hash && group.payload == payload;
            });
            if (at == groups.end()) {
                staging(sizeof(Group) + name.size() + hash.size() + payload.size() + 256);
                ReplicaCandidate candidate;
                candidate.name = name;
                candidate.content_sha256 = hash;
                groups.push_back({std::move(candidate), std::move(payload)});
                at = groups.end() - 1;
            }
            staging(sizeof(ReplicaMember) * 2 + symbol->id.size() + owner->module_id.size() + owner->id.size() +
                    symbol->type_id.size() + 256);
            at->candidate.members.push_back(
                {symbol->id, owner->module_id, owner->id, symbol->type_id, begin, *size, source, symbolic, rejected});
        }
        for (auto& group : groups) {
            std::set<std::string_view> modules;
            std::set<std::uint32_t> addresses;
            for (const auto& member : group.candidate.members) {
                modules.insert(member.module);
                addresses.insert(member.rva);
            }
            if (modules.size() < 2 || addresses.size() < 2)
                continue;
            std::ranges::sort(group.candidate.members, {}, &ReplicaMember::symbol);
            std::string identity;
            frame(identity, model.id());
            frame(identity, name);
            frame(identity, group.candidate.content_sha256);
            for (const auto& member : group.candidate.members) {
                frame(identity, member.symbol);
                frame(identity, member.module);
                frame(identity, std::to_string(member.rva));
                frame(identity, std::to_string(member.size));
            }
            group.candidate.id = "replica-candidate:" + sha256(identity);
            out.groups.push_back(std::move(group.candidate));
        }
        return out;
    }
    ReplicaDiscovery inspect(const SymbolInput& input, const Object* rebuilt, const NativeTaskControl* c)
    {
        ReplicaDiscovery out;
        work = 0;
        if (!context_valid()) {
            out.status = ReplicaSearchStatus::InvalidContext;
            return out;
        }
        if (input.references.size() > 100000)
            throw BudgetExceeded{};
        // No caller-owned field is read after the final progress callback.
        std::map<std::string_view, std::vector<ReplicaTrigger>, std::less<>> seeds;
        std::size_t triggers = 0, transient = 0;
        const auto add = [&](const ProjectSymbol& symbol, ReplicaTrigger trigger) {
            if (!local_data(symbol))
                return;
            const auto* owner = row(model.contributions(), symbol.contribution_id, c);
            if (!owner || (owner->kind != SectionKind::Data && owner->kind != SectionKind::ReadOnlyData))
                return;
            if (++triggers > limits.triggers)
                throw BudgetExceeded{};
            const auto cost =
                sizeof(ReplicaTrigger) * 4 + trigger.member.size() * 2 + trigger.reference.size() * 2 + 160;
            if (cost > limits.retained_bytes - transient)
                throw BudgetExceeded{};
            transient += cost;
            seeds[symbol.name].push_back(std::move(trigger));
        };
        if (const auto* symbol = row(model.symbols(), input.native_symbol, c);
            symbol && symbol->rva && symbol->name == input.name && symbol->contribution_id == input.native_owner &&
            std::uint64_t(image.image_base()) + symbol->rva->value == input.address)
            add(*symbol, {symbol->id, {}, 0, 0, true});
        for (const auto& field : input.references) {
            step(1, c);
            if (field.state != ReferenceState::Accepted || field.native_id.empty() || field.native_id.size() > 4096 ||
                field.native_target.size() > 4096 || field.width != 4)
                continue;
            const auto* symbol = row(model.symbols(), field.native_target, c);
            if (!symbol || !local_data(*symbol))
                continue;
            const auto* native = row(model.references(), field.native_id, c);
            if (!native || native->state != diffzilla::ReferenceState::Accepted || !symbol ||
                native->target_id != symbol->id || native->contribution_id != input.native_owner ||
                field.target_name != symbol->name || native->addend != field.addend ||
                (native->kind == RelocationKind::Dir32 ? 6 : 20) != field.type ||
                input.address > UINT64_MAX - field.offset ||
                std::uint64_t(image.image_base()) + native->source.value != input.address + field.offset)
                continue;
            add(*symbol, {symbol->id, field.native_id, field.offset, field.width, false});
        }
        if (seeds.empty())
            return out;
        // The project's fixed index already finds symbols by name; only a view without one builds its own.
        if (!ids)
            build_index(c);
        struct Declaration {
            std::size_t count = 0, index = 0;
            bool defined = false;
        };
        std::map<std::string_view, Declaration, std::less<>> declarations;
        std::set<std::size_t> external_uses;
        for (const auto& [name, unused] : seeds) {
            (void)unused;
            declarations.emplace(name, Declaration{});
        }
        if (rebuilt)
            for (std::size_t n = 0; n < rebuilt->symbols().size(); ++n) {
                const auto& symbol = rebuilt->symbols()[n];
                step(1 + std::min<std::size_t>(symbol.name.size(), 4096), c);
                const auto at = declarations.find(symbol.name);
                if (at == declarations.end())
                    continue;
                if (symbol.location == Location::Defined || symbol.location == Location::Common ||
                    symbol.location == Location::Absolute || symbol.weak)
                    at->second.defined = true;
                if (symbol.location == Location::Undefined && symbol.storage_class == 2 && !symbol.weak) {
                    ++at->second.count;
                    at->second.index = n;
                }
            }
        std::set<std::size_t> requested_indices;
        for (const auto& [name, declaration] : declarations) {
            (void)name;
            if (declaration.count == 1)
                requested_indices.insert(declaration.index);
        }
        if (rebuilt)
            for (const auto& section : rebuilt->sections()) {
                if (section.storage == Storage::Metadata)
                    continue;
                for (const auto& field : section.relocations) {
                    step(1, c);
                    if (field.executable() && requested_indices.contains(field.target))
                        external_uses.insert(field.target);
                }
            }
        for (const auto& [name, requested] : seeds) {
            step(1, c);
            auto at = evidence.find(name);
            if (at == evidence.end()) {
                if (evidence.size() >= limits.cached_names)
                    throw BudgetExceeded{};
                auto captured = load(name, c);
                std::size_t cost = name.size() + sizeof(NameEvidence) + 128;
                for (const auto& group : captured.groups) {
                    cost += sizeof(ReplicaCandidate) * 2 + group.name.size() + group.id.size() +
                            group.content_sha256.size() + 256;
                    for (const auto& member : group.members)
                        cost += sizeof(ReplicaMember) * 2 + member.symbol.size() + member.module.size() +
                                member.owner.size() + member.type.size() + 128;
                }
                if (cost > limits.retained_bytes - retained)
                    throw BudgetExceeded{};
                at = evidence.emplace(std::string(name), std::move(captured)).first;
                retained += cost;
            }
            out.skipped_members += at->second.skipped;
            if (at->second.status != ReplicaSearchStatus::Complete)
                out.status = at->second.status;
            for (const auto& group : at->second.groups) {
                std::vector<ReplicaTrigger> relevant;
                for (const auto& trigger : requested) {
                    step(1, c);
                    const auto member =
                        std::ranges::lower_bound(group.members, trigger.member, {}, &ReplicaMember::symbol);
                    if (member != group.members.end() && member->symbol == trigger.member)
                        relevant.push_back(trigger);
                }
                if (relevant.empty())
                    continue;
                ReplicaCandidate candidate = group;
                candidate.triggers = std::move(relevant);
                const auto& declaration = declarations.at(name);
                if (declaration.count == 1 && !declaration.defined && external_uses.contains(declaration.index))
                    candidate.external_symbol = declaration.index;
                out.candidates.push_back(std::move(candidate));
            }
        }
        return out;
    }
};
ReplicaIndex::ReplicaIndex(const ProjectReadView& model, const PeImage& image, const Listing* listing,
                           ReplicaLimits limits)
    : impl_(std::make_unique<Impl>(model, image, listing, limits))
{
}
ReplicaIndex::~ReplicaIndex() = default;
ReplicaDiscovery ReplicaIndex::inspect(const SymbolInput& input, const Object* rebuilt,
                                       const NativeTaskControl* control)
{
    ReplicaDiscovery out;
    try {
        NativeTaskControl silent;
        if (control)
            silent.stop_token = control->stop_token;
        out = impl_->inspect(input, rebuilt, &silent);
    } catch (const BudgetExceeded&) {
        out = {ReplicaSearchStatus::WorkLimit, 0, {}};
    } catch (const std::bad_alloc&) {
        out = {ReplicaSearchStatus::AllocationLimit, 0, {}};
    } catch (const ValidationError&) {
        out = {ReplicaSearchStatus::EvidenceIncomplete, 0, {}};
    }
    out.limits = impl_->limits;
    detail::task_progress(control, "replica-discovery", 1, 1);
    return out;
}
ReplicaDiscovery bind_replica_declarations(const ReplicaDiscovery& native, const Object& rebuilt,
                                           const NativeTaskControl* control)
{
    ReplicaDiscovery out = native;
    struct Declaration {
        std::size_t count = 0, index = 0;
        bool defined = false;
    };
    std::map<std::string_view, Declaration, std::less<>> declarations;
    std::set<std::size_t> external_uses;
    for (auto& candidate : out.candidates) {
        candidate.external_symbol.reset();
        declarations.try_emplace(candidate.name);
    }
    for (std::size_t n = 0; n < rebuilt.symbols().size() && !declarations.empty(); ++n) {
        detail::task_checkpoint(control);
        const auto& symbol = rebuilt.symbols()[n];
        const auto found = declarations.find(symbol.name);
        if (found == declarations.end())
            continue;
        auto& value = found->second;
        if (symbol.location == Location::Defined || symbol.location == Location::Common ||
            symbol.location == Location::Absolute || symbol.weak)
            value.defined = true;
        if (symbol.location == Location::Undefined && symbol.storage_class == 2 && !symbol.weak) {
            ++value.count;
            value.index = n;
        }
    }
    std::set<std::size_t> requested_indices;
    for (const auto& [name, declaration] : declarations) {
        (void)name;
        if (declaration.count == 1)
            requested_indices.insert(declaration.index);
    }
    for (const auto& section : rebuilt.sections()) {
        if (section.storage == Storage::Metadata || declarations.empty())
            continue;
        for (const auto& field : section.relocations) {
            detail::task_checkpoint(control);
            if (field.executable() && requested_indices.contains(field.target))
                external_uses.insert(field.target);
        }
    }
    for (auto& candidate : out.candidates) {
        const auto& value = declarations.at(candidate.name);
        if (value.count == 1 && !value.defined && external_uses.contains(value.index))
            candidate.external_symbol = value.index;
    }
    return out;
}
std::vector<std::string> replica_descriptions(const ReplicaDiscovery& discovery, std::optional<MaskSpan> range)
{
    std::vector<std::string> out;
    const auto display = [](std::string_view value, std::size_t limit = 256) {
        std::string text;
        constexpr char digits[] = "0123456789abcdef";
        for (unsigned char c : value.substr(0, limit)) {
            if (c < 32 || c == 127) {
                text += "\\x";
                text += digits[c >> 4];
                text += digits[c & 15];
            } else
                text += static_cast<char>(c);
        }
        if (value.size() > limit)
            text += "...";
        return text;
    };
    std::size_t shown = 0;
    for (const auto& candidate : discovery.candidates) {
        if (range && !std::ranges::any_of(candidate.triggers, [&](const auto& trigger) {
                return trigger.selected_definition ||
                       (trigger.width && range->size &&
                        (trigger.offset >= range->offset ? std::uint64_t(trigger.offset) - range->offset < range->size
                                                         : range->offset - trigger.offset < trigger.width));
            }))
            continue;
        if (shown++ == 32) {
            out.push_back("More replica candidates are available in structured output; explanation limited to 32.");
            break;
        }
        out.push_back("Possible replicated constant " + display(candidate.name) + ": " +
                      std::to_string(candidate.members.size()) +
                      " same-named local data copies have equal initial bytes" +
                      (candidate.external_symbol
                           ? "; rebuilt object requests an external definition. Review a single-definition group."
                           : ". Review whether they belong to one source entity."));
        out.back() += " Members:";
        for (std::size_t n = 0; n < std::min<std::size_t>(8, candidate.members.size()); ++n) {
            const auto& member = candidate.members[n];
            char digits[8];
            const auto end = std::to_chars(digits, digits + sizeof(digits), member.rva, 16).ptr;
            out.back() += " " + display(member.symbol, 96) + " in module " + display(member.module, 96) + " at RVA 0x" +
                          std::string(digits, end) + ";";
        }
        if (candidate.members.size() > 8)
            out.back() += " ... (full membership in structured output)";
        out.push_back("Suggestion only: ownership, relocations, interior references, initializers/destructors and CRT "
                      "slots need review. Scores, names, mapping and export are unchanged.");
    }
    if (!discovery.complete())
        out.push_back("Replica discovery incomplete: " + std::string(replica_search_status_name(discovery.status)));
    return out;
}
} // namespace diffzilla::diff
