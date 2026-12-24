#include "diff_image_object_result.hpp"
#include "sha256.hpp"
#include <algorithm>

namespace diffzilla::diff
{
using Json = nlohmann::json;

std::size_t create_module_symbol_bytes(const std::vector<CreateModuleSymbol>& symbols)
{
    std::size_t bytes = sizeof(symbols) + symbols.capacity() * sizeof(CreateModuleSymbol);
    const auto charge = [&](const std::string& value) { bytes += value.capacity() + 1; };
    for (const auto& symbol : symbols) {
        for(const auto* s:{&symbol.symbol,&symbol.pair,&symbol.name,&symbol.object_name,&symbol.state}) charge(*s);
        bytes+=symbol.fields.capacity()*sizeof(Reference)+symbol.masks.capacity()*sizeof(DiffMask);
        for(const auto& mask:symbol.masks) for(const auto* value:{&mask.id,&mask.image_sha256,&mask.unit,&mask.symbol,&mask.note,&mask.patch}) charge(*value);
        for(const auto& field:symbol.fields) {
            for(const auto* s:{&field.target_name,&field.native_id,&field.native_target,&field.native_ordinary_override}) charge(*s);
            for(const auto* s:{&field.target_value_hash,&field.target_data,&field.target_view_owner}) if(*s) charge(**s);
            if(field.weak_target) charge(field.weak_target->fallback_name);
            if(!field.link_alias_default.empty()) { charge(field.link_alias_default); charge(field.link_alias_module); }
            if(!field.recorded_alias.empty()) charge(field.recorded_alias);
            if(field.other_statics) {
                bytes+=field.other_statics->capacity()*sizeof(StableId);
                for(const auto& id:*field.other_statics) charge(id);
            }
            if(!field.unproved_static.empty()) charge(field.unproved_static);
            bytes+=field.target_data_relocated.capacity()*sizeof(std::pair<std::uint8_t,std::uint8_t>);
        }
        bytes+=symbol.data_fields.capacity()*sizeof(detail::DataFieldEvidence)+symbol.used_by.capacity()*sizeof(std::size_t);
        for(const auto& field:symbol.data_fields)
            for(const auto* s:{&field.your_target,&field.your_target_id,&field.original_target,&field.original_target_id}) charge(*s);
    }
    return bytes;
}

std::size_t ImageObjectResult::bytes() const
{
    auto bytes = sizeof(*this) + key.capacity() + mask_configuration.capacity() + replica_digest.capacity() +
        replica_reads.capacity() * sizeof(ReplicaRouteRead) + rows.capacity() + masks.capacity() + coverage_counts.capacity() +
        coverage.capacity() * sizeof(ImageCoverageSample) + links.capacity() * sizeof(ReferenceLink) +
        module_problem.capacity();
    const auto charge = [&](const std::string& value) { bytes += value.capacity() + 1; };
    for (const auto& read : replica_reads) { charge(read.id); charge(read.unit); }
    for (const auto& sample : coverage) bytes += sample.exclusions.capacity() * sizeof(ReportRange);
    for (const auto& link : links) { charge(link.target); charge(link.source); }
    for (const auto& [name, count] : counts) { charge(name); bytes += 96; }
    if (module_symbols) bytes += create_module_symbol_bytes(*module_symbols);
    bytes += names.groups.capacity() * sizeof(std::vector<NameProposal>) +
        names.ranges.capacity() * sizeof(NameComparisonRange) + names.withheld.capacity() * sizeof(std::string) +
        (names.row_keys.bucket_count() + names.protected_names.bucket_count()) * sizeof(void*);
    for (const auto& group : names.groups) {
        bytes += group.capacity() * sizeof(NameProposal);
        for (const auto& proposal : group) {
            charge(proposal.proposed); charge(proposal.current_name); charge(proposal.conflict); charge(proposal.second_name_of);
            if (proposal.current) charge(*proposal.current);
            bytes += proposal.evidence.capacity() * sizeof(NameEvidence) +
                proposal.objects.capacity() * sizeof(NameProposal::ObjectStamp) +
                proposal.prior_targets.capacity() * sizeof(std::pair<StableId, std::uint32_t>);
            for (const auto& evidence : proposal.evidence) { charge(evidence.function); charge(evidence.instruction); }
            for (const auto& stamp : proposal.objects) { charge(stamp.path); charge(stamp.size); charge(stamp.time); }
            for (const auto& [id, rva] : proposal.prior_targets) charge(id);
            if (proposal.rebinds) {
                bytes += proposal.rebinds->capacity() * sizeof(StableId);
                for (const auto& id : *proposal.rebinds) charge(id);
            }
        }
    }
    for (const auto& range : names.ranges) charge(range.name);
    for (const auto& value : names.withheld) charge(value);
    for (const auto& [rva, value] : names.protected_names) {
        bytes += sizeof(value) + 32;
        charge(value.name); charge(value.object); charge(value.symbol);
    }
    for (const auto& [row_key, values] : names.row_keys) {
        bytes += 96 + values.capacity() * sizeof(std::string);
        charge(row_key);
        for (const auto& value : values) charge(value);
    }
    return bytes;
}

namespace
{
// Cache fragments must round-trip compiler text even when it is not UTF-8.
#define RESULT_FIELDS_IMPL(Type, Qualifier, ...) \
    auto result_fields(Qualifier Type& record_value) { auto& [__VA_ARGS__] = record_value; return std::tie(__VA_ARGS__); }
#define RESULT_FIELDS(Type, ...) \
    RESULT_FIELDS_IMPL(Type, , __VA_ARGS__) \
    RESULT_FIELDS_IMPL(Type, const, __VA_ARGS__)
RESULT_FIELDS(ImageObjectResult, key, mask, replica, reads, full, rows, masks, counts, coverage, links, totals, symbols, problem, names)
RESULT_FIELDS(ImageObjectResult::Names, groups, ranges, withheld, protected_names, keys)
RESULT_FIELDS(ImageObjectResult::Names::Protected, name, object, symbol)
RESULT_FIELDS(ReplicaRouteRead, kind, id, unit)
RESULT_FIELDS(ImageCoverageSample, range, strict, effective, exclusions, omitted)
RESULT_FIELDS(ReportRange, start, size)
RESULT_FIELDS(ReferenceLink, object, target, addend, address, source, offset, definition, unnamed)
RESULT_FIELDS(NameComparisonRange, rva, size, name)
RESULT_FIELDS(NameEvidence, function, instruction, address, row)
RESULT_FIELDS(NamesListObjectStamp, path, size, time)
RESULT_FIELDS(NameProposal, rva, proposed, current_name, kind, current, action, source, conflict, evidence, occurrences, rebinds, objects, targets, ticked, selectable, binding, size, second, at_start)
RESULT_FIELDS(CreateModuleSymbol, id, pair, name, object, state, start, size, lead, extent, storage, code, comdat, complete, captured, ordinary, external, definition, score, references, masks, data, shared, users)
RESULT_FIELDS(CreateModuleScore, percentages, complete, confirmed)
RESULT_FIELDS(DiffMask, id, image, unit, symbol, location, offset, size, side, kind, note, patch, large)
RESULT_FIELDS(detail::DataFieldEvidence, offset, value, target, id, addend, address, absolute, agrees, section, is_address, original, original_id, original_addend)
RESULT_FIELDS(Reference, offset, type, width, name, addend, storage, address, hash, local, state, id, target, absolute, location, own, other, mapped, policy, external, weak, ordinary, data, relocations, view, view_offset, missing, observed, named_start, nearest_name, nearest_start, nearest_size, in_image, mapped_place, section, alias_default, alias_module, assembled_branch, recorded_alias, other_statics, unproved_static)
RESULT_FIELDS(WeakReferenceContract, name, search, type, storage_class, location, storage, value, weak)
RESULT_FIELDS(Rva, value)
#undef RESULT_FIELDS
#undef RESULT_FIELDS_IMPL

template<class T> struct ResultPointer : std::false_type {};
template<class T> struct ResultPointer<std::shared_ptr<const T>> : std::true_type { using Value = T; };
template<class T> Json encode_fragment(const T& value)
{
    if constexpr (std::is_same_v<T, std::string>)
        return Json::binary({value.begin(), value.end()});
    else if constexpr (std::is_same_v<T, std::vector<std::uint8_t>>)
        return Json::binary(value);
    else if constexpr (std::is_arithmetic_v<T> || std::is_enum_v<T>)
        return value;
    else if constexpr (ResultPointer<T>::value || requires { value.has_value(); })
        return value ? encode_fragment(*value) : Json{};
    else if constexpr (requires { result_fields(value); })
        return std::apply([](const auto&... fields) { return Json::array({encode_fragment(fields)...}); },
                          result_fields(value));
    else if constexpr (requires { value.first; value.second; })
        return Json::array({encode_fragment(value.first), encode_fragment(value.second)});
    else {
        auto out = Json::array();
        if constexpr (requires { typename T::mapped_type; value.bucket_count(); }) {
            std::vector<const typename T::value_type*> ordered;
            ordered.reserve(value.size());
            for (const auto& item : value) ordered.push_back(&item);
            std::ranges::sort(ordered, {}, [](const auto* item) -> const auto& { return item->first; });
            for (const auto* item : ordered) out.push_back(encode_fragment(*item));
        } else {
            for (const auto& item : value) out.push_back(encode_fragment(item));
        }
        return out;
    }
}
template<class T> void decode_fragment(const Json& data, T& value)
{
    if constexpr (std::is_same_v<T, std::string> || std::is_same_v<T, std::vector<std::uint8_t>>) {
        const auto& bytes = data.get_binary();
        value.assign(bytes.begin(), bytes.end());
    } else if constexpr (std::is_arithmetic_v<T> || std::is_enum_v<T>) {
        data.get_to(value);
    } else if constexpr (ResultPointer<T>::value) {
        if (!data.is_null()) {
            auto item = std::make_shared<typename ResultPointer<T>::Value>();
            decode_fragment(data, *item);
            value = std::move(item);
        }
    } else if constexpr (requires { value.has_value(); }) {
        if (!data.is_null()) decode_fragment(data, value.emplace());
    } else if constexpr (requires { result_fields(value); }) {
        std::size_t index = 0;
        std::apply([&](auto&... fields) { (decode_fragment(data.at(index++), fields), ...); }, result_fields(value));
    } else if constexpr (requires { value.first; value.second; }) {
        decode_fragment(data.at(0), value.first);
        decode_fragment(data.at(1), value.second);
    } else if constexpr (requires { typename T::mapped_type; }) {
        for (const auto& row : data) {
            std::pair<typename T::key_type, typename T::mapped_type> item;
            decode_fragment(row, item);
            value.emplace(std::move(item));
        }
    } else {
        if constexpr (requires { value.resize(data.size()); }) value.resize(data.size());
        if (!data.is_array() || value.size() != data.size()) throw ValidationError("Invalid saved object fragment");
        std::size_t index = 0;
        for (auto& item : value) decode_fragment(data.at(index++), item);
    }
}

Json definition_fact(const detail::ReplicatedExportDefinition& value)
{
    const auto& [group, symbol, owner, unit, name, start, size] = value;
    return {group, symbol, owner, unit, name, start.value, size};
}
Json alias_fact(const detail::ReplicatedExportAlias& value)
{
    const auto& [group, placement, copy, source, symbol, output, home, owner, unit, name, original, start, size,
                 representative] = value;
    return {group, placement, copy, source, symbol, output, home, owner, unit, name,
            original.value, start.value, size, representative};
}
Json cut_fact(const detail::ReplicatedExportCut& value)
{
    const auto& [group, copy, symbol, owner, unit, start, size] = value;
    return {group, copy, symbol, owner, unit, start.value, size};
}
Json role_fact(const detail::ReplicatedExportRoleCut& value)
{
    const auto& [group, role, copy, entity, owner, unit, kind, entity_kind, start, size] = value;
    return {group, role, copy, entity, owner, unit, static_cast<int>(kind), static_cast<int>(entity_kind), start.value, size};
}
Json weak_fact(const detail::ReplicatedExportWeak& value)
{
    const auto& [group, declaration, fallback, output, unit, kind, name, fallback_name, search, start] = value;
    return {group, declaration, fallback, output, unit, static_cast<int>(kind), name, fallback_name, search, start.value};
}
} // namespace

std::vector<std::uint8_t> pack_image_object_result(const ImageObjectResult& result)
{
    return Json::to_cbor(encode_fragment(result));
}

std::shared_ptr<const ImageObjectResult> unpack_image_object_result(std::span<const std::uint8_t> bytes)
{
    auto result = std::make_shared<ImageObjectResult>();
    decode_fragment(Json::from_cbor(bytes), *result);
    return result;
}

std::string replica_scoring_digest(const ProjectReplicaRoutes& routes)
{
    Json facts = Json::array();
    const auto& [mode, image, definitions, cuts, roles, weak, aliases] = routes.rules;
    facts.push_back({static_cast<int>(mode), image, routes.home_storage});
    if (routes.stale_notes) facts.push_back(*routes.stale_notes);
    for (const auto& [id, value] : definitions) facts.push_back({"definition", id, definition_fact(value)});
    for (const auto& value : cuts) facts.push_back({"cut", cut_fact(value)});
    for (const auto& value : roles) facts.push_back({"role", role_fact(value)});
    for (const auto& [id, value] : weak) facts.push_back({"weak", id, weak_fact(value)});
    for (const auto& [id, value] : aliases) facts.push_back({"alias", id, alias_fact(value)});
    return sha256(facts.dump());
}

std::string_view ImageReplicaScoring::target(std::string_view id)
{
    if (const auto memo = targets_.find(id); memo != targets_.end()) return memo->second;
    const auto* alias = replica_alias(routes_, id);
    const auto* definition = replica_definition(routes_, id);
    if (!alias && !definition) return "-";
    Json facts = Json::array();
    if (alias) facts.push_back({"alias", alias_fact(*alias), routes_.home_storage.at(alias->home_owner)});
    if (definition) facts.push_back({"definition", definition_fact(*definition), routes_.home_storage.at(definition->home_owner)});
    return targets_.emplace(id, sha256(facts.dump())).first->second;
}

std::string_view ImageReplicaScoring::weak(std::string_view id)
{
    if (const auto memo = weak_.find(id); memo != weak_.end()) return memo->second;
    const auto rule = routes_.rules.weak.find(id);
    if (rule == routes_.rules.weak.end()) return "-";
    return weak_.emplace(id, sha256(Json{weak_fact(rule->second), target(rule->second.fallback)}.dump())).first->second;
}

std::string ImageReplicaScoring::digest(std::span<const ReplicaRouteRead> reads)
{
    detail::Sha256 hash;
    for (const auto& read : reads) {
        hash.update(read.kind == ReplicaRouteRead::Kind::Weak ? weak(read.id) : target(read.id));
        if (read.kind == ReplicaRouteRead::Kind::Definition) {
            hash.update(replica_symbol_hidden(routes_, model_, read.unit, read.id) ? "1" : "0");
            std::string note_digest = "-";
            if (routes_.stale_notes)
                if (const auto note = routes_.stale_notes->find(read.id); note != routes_.stale_notes->end())
                    note_digest = sha256(note->second);
            hash.update(note_digest);
        }
    }
    return hash.finish();
}

} // namespace diffzilla::diff
