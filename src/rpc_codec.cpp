#include "rpc_codec.hpp"
#include "portable_path.hpp"

#include <algorithm>
#include <charconv>
#include <limits>
#include <set>
#include <type_traits>

namespace diffzilla::rpc {
namespace {

constexpr std::uint64_t exact_json_integer = 9007199254740991ull;
constexpr std::uint64_t rva_end = std::uint64_t{1} << 32;

[[noreturn]] void fail(std::string message) { throw CodecError(std::move(message)); }

template<class Function> decltype(auto) checked(Function function)
{
    try { return function(); }
    catch (const CodecError&) { throw; }
    catch (const ValidationError& error) { throw CodecError(error.what()); }
    catch (const Json::exception& error) { throw CodecError(error.what()); }
}

std::string text(const Json& value, std::string_view key)
{
    if (!value.is_string()) fail(std::string(key) + " must be a string");
    auto result = value.get<std::string>();
    if (result.size() > text_field_limit) fail(std::string(key) + " exceeds the text limit");
    checked([&] { validate_metadata_text(result); });
    return result;
}

const Json* member(const Json& value, std::string_view key)
{
    const auto found = value.find(std::string(key));
    return found == value.end() ? nullptr : &*found;
}

const Json& required(const Json& value, std::string_view key)
{
    const auto* item = member(value, key);
    if (!item) fail("Missing " + std::string(key));
    return *item;
}

std::string required_text(const Json& value, std::string_view key, bool empty = false)
{
    auto result = text(required(value, key), key);
    if (!empty && result.empty()) fail(std::string(key) + " must be nonempty");
    return result;
}

std::string optional_text(const Json& value, std::string_view key)
{
    const auto* item = member(value, key);
    return item ? text(*item, key) : std::string{};
}

void keys(const Json& value, const std::set<std::string_view>& allowed)
{
    if (!value.is_object()) fail("Expected an object");
    for (auto it = value.begin(); it != value.end(); ++it) {
        const auto key = text(Json(it.key()), "field name");
        if (!allowed.contains(key)) fail("Unknown field: " + key);
    }
}

bool boolean(const Json& value, std::string_view key)
{
    if (!value.is_boolean()) fail(std::string(key) + " must be a boolean");
    return value.get<bool>();
}

bool flag(const Json& value, std::string_view key)
{
    const auto* item = member(value, key);
    return item && boolean(*item, key);
}

std::uint64_t unsigned_number(const Json& value, std::string_view key)
{
    if (value.is_string()) {
        const auto storage = text(value, key);
        std::string_view digits = storage;
        int base = 10;
        if (digits.starts_with("0x") || digits.starts_with("0X")) { digits.remove_prefix(2); base = 16; }
        if (digits.empty()) fail(std::string(key) + " must contain an unsigned quantity");
        std::uint64_t result = 0;
        const auto parsed = std::from_chars(digits.data(), digits.data() + digits.size(), result, base);
        if (parsed.ec != std::errc{} || parsed.ptr != digits.data() + digits.size())
            fail(std::string(key) + " is not an unsigned 64-bit quantity");
        return result;
    }
    if (!value.is_number_integer()) fail(std::string(key) + " must be a quantity string or an integer that JSON can represent without rounding");
    if (!value.is_number_unsigned() && value.get<std::int64_t>() < 0)
        fail(std::string(key) + " must be nonnegative");
    const auto result = value.get<std::uint64_t>();
    if (result > exact_json_integer) fail(std::string(key) + " must use a string above the range of integers JSON can represent without rounding");
    return result;
}

std::uint32_t quantity32(const Json& value, std::string_view key)
{
    const auto result = unsigned_number(value, key);
    if (result > std::numeric_limits<std::uint32_t>::max()) fail(std::string(key) + " exceeds 32 bits");
    return static_cast<std::uint32_t>(result);
}

std::int64_t addend(const Json& value, std::string_view key)
{
    std::int64_t result = 0;
    if (value.is_string()) {
        const auto storage = text(value, key);
        std::string_view digits = storage;
        const bool negative = digits.starts_with('-');
        if (negative) digits.remove_prefix(1);
        if (digits.empty()) fail(std::string(key) + " is not a signed addend");
        const auto magnitude = unsigned_number(Json(std::string(digits)), key);
        const auto maximum = negative ? std::uint64_t{2147483648ull} : std::uint64_t{2147483647ull};
        if (magnitude > maximum) fail(std::string(key) + " exceeds signed 32 bits");
        result = negative ? -static_cast<std::int64_t>(magnitude) : static_cast<std::int64_t>(magnitude);
    } else {
        if (!value.is_number_integer()) fail(std::string(key) + " must be a signed string or integer");
        if (value.is_number_unsigned()) {
            const auto number = value.get<std::uint64_t>();
            if (number > 2147483647ull) fail(std::string(key) + " exceeds signed 32 bits");
            result = static_cast<std::int64_t>(number);
        } else result = value.get<std::int64_t>();
    }
    if (result < std::numeric_limits<std::int32_t>::min() || result > std::numeric_limits<std::int32_t>::max())
        fail(std::string(key) + " exceeds signed 32 bits");
    return result;
}

template<class T> T enumeration(const Json& value, std::string_view key,
                                std::initializer_list<std::pair<std::string_view, T>> choices)
{
    const auto name = text(value, key);
    for (const auto& [label, item] : choices) if (name == label) return item;
    fail("Unsupported " + std::string(key) + ": " + name);
}

template<class T> std::string_view enum_name(T value,
                                           std::initializer_list<std::pair<std::string_view, T>> choices)
{
    for (const auto& [label, item] : choices) if (value == item) return label;
    fail("Cannot encode an unknown enum value");
}

NameEvidence read_NameEvidence(const Json& n, std::string_view key) { return enumeration<NameEvidence>(n,key,{{"documented",NameEvidence::Documented},{"inferred",NameEvidence::Inferred},{"compiler_generated",NameEvidence::CompilerGenerated},{"unknown",NameEvidence::Unknown}}); }
std::string_view fold_name(NameEvidence value) { return enum_name<NameEvidence>(value,{{"documented",NameEvidence::Documented},{"inferred",NameEvidence::Inferred},{"compiler_generated",NameEvidence::CompilerGenerated},{"unknown",NameEvidence::Unknown}}); }
DeclarationStatus read_DeclarationStatus(const Json& n, std::string_view key) { return enumeration<DeclarationStatus>(n,key,{{"provisional",DeclarationStatus::Provisional},{"reviewed",DeclarationStatus::Reviewed},{"verified",DeclarationStatus::Verified}}); }
std::string_view fold_name(DeclarationStatus value) { return enum_name<DeclarationStatus>(value,{{"provisional",DeclarationStatus::Provisional},{"reviewed",DeclarationStatus::Reviewed},{"verified",DeclarationStatus::Verified}}); }
FoldSourceContext read_FoldSourceContext(const Json& n, std::string_view key) { return enumeration<FoldSourceContext>(n,key,{{"canonical",FoldSourceContext::Canonical},{"member",FoldSourceContext::Member},{"emission",FoldSourceContext::Emission}}); }
std::string_view fold_name(FoldSourceContext value) { return enum_name<FoldSourceContext>(value,{{"canonical",FoldSourceContext::Canonical},{"member",FoldSourceContext::Member},{"emission",FoldSourceContext::Emission}}); }

SymbolKind symbol_kind(const Json& value, std::string_view key)
{
    return enumeration<SymbolKind>(value, key, {{"function", SymbolKind::Function}, {"data", SymbolKind::Data}});
}
SymbolBinding binding(const Json& value, std::string_view key)
{
    return enumeration<SymbolBinding>(value, key, {{"local", SymbolBinding::Local}, {"external", SymbolBinding::External}});
}
SectionKind storage_kind(const Json& value, std::string_view key)
{
    return enumeration<SectionKind>(value, key, {{"code", SectionKind::Code}, {"rodata", SectionKind::ReadOnlyData},
        {"data", SectionKind::Data}, {"bss", SectionKind::Bss}});
}
RelocationKind relocation_kind(const Json& value, std::string_view key)
{
    return enumeration<RelocationKind>(value, key, {{"dir32", RelocationKind::Dir32}, {"rel32", RelocationKind::Rel32}});
}
ReferenceState reference_state(const Json& value, std::string_view key)
{
    return enumeration<ReferenceState>(value, key, {{"accepted", ReferenceState::Accepted},
        {"unresolved", ReferenceState::Unresolved}, {"rejected", ReferenceState::Rejected}});
}
ReferenceState decision_state(const Json& value, std::string_view key)
{
    const auto state = reference_state(value, key);
    if (state == ReferenceState::Unresolved) fail("Undecided is no longer a state. Restore the relocation or strike it out.");
    return state;
}
Severity severity(const Json& value, std::string_view key)
{
    return enumeration<Severity>(value, key, {{"warning", Severity::Warning}, {"error", Severity::Error}});
}
CatalogOrder order(const Json& value, std::string_view key)
{
    return enumeration<CatalogOrder>(value, key, {{"id", CatalogOrder::Id}, {"name", CatalogOrder::Name},
        {"address", CatalogOrder::Address}});
}
MetadataKind metadata_family(const Json& value, std::string_view key)
{
    return enumeration<MetadataKind>(value, key, {{"sources", MetadataKind::Source}, {"aliases", MetadataKind::Alias},
        {"evidence", MetadataKind::Evidence}, {"ranges", MetadataKind::Range}});
}

std::string_view name(SymbolKind value) { return enum_name<SymbolKind>(value, {{"function", SymbolKind::Function}, {"data", SymbolKind::Data}}); }
std::string_view name(SymbolBinding value) { return enum_name<SymbolBinding>(value, {{"local", SymbolBinding::Local}, {"external", SymbolBinding::External}}); }
std::string_view name(SectionKind value) { return enum_name<SectionKind>(value, {{"code", SectionKind::Code}, {"rodata", SectionKind::ReadOnlyData}, {"data", SectionKind::Data}, {"bss", SectionKind::Bss}}); }
std::string_view name(RelocationKind value) { return enum_name<RelocationKind>(value, {{"dir32", RelocationKind::Dir32}, {"rel32", RelocationKind::Rel32}}); }
std::string_view name(ReferenceState value) { return enum_name<ReferenceState>(value, {{"accepted", ReferenceState::Accepted}, {"unresolved", ReferenceState::Unresolved}, {"rejected", ReferenceState::Rejected}}); }
std::string_view name(Severity value) { return enum_name<Severity>(value, {{"warning", Severity::Warning}, {"error", Severity::Error}}); }

AddressSpace address_space(const Json& value, AddressSpace fallback)
{
    if (const auto* item = member(value, "address_space"))
        return enumeration<AddressSpace>(*item, "address_space", {{"va", AddressSpace::Va}, {"rva", AddressSpace::Rva}});
    if (fallback != AddressSpace::Va && fallback != AddressSpace::Rva) fail("Unknown default address space");
    return fallback;
}

std::uint64_t address(const Json& value, std::string_view key, const ProjectImage& image, AddressSpace space)
{
    const auto number = unsigned_number(value, key);
    if (space == AddressSpace::Rva) return number;
    if (space != AddressSpace::Va) fail("Unknown address space");
    if (number < image.image_base) fail(std::string(key) + " VA is below the image base");
    return number - image.image_base;
}

Rva rva(const Json& value, std::string_view key, const ProjectImage& image, AddressSpace space)
{
    const auto result = address(value, key, image, space);
    if (result > std::numeric_limits<std::uint32_t>::max()) fail(std::string(key) + " exceeds 32-bit RVA coordinates");
    return Rva{static_cast<std::uint32_t>(result)};
}

EditMode edit_mode(const Json& value)
{
    const auto* add = member(value, "add"), *remove = member(value, "remove");
    if (add && !boolean(*add, "add")) fail("add must be true when present");
    if (remove && !boolean(*remove, "remove")) fail("remove must be true when present");
    if (add && remove) fail("add and remove are mutually exclusive");
    return add ? EditMode::Add : remove ? EditMode::Remove : EditMode::Update;
}

std::string portable_path(const Json& value, std::string_view key, bool bundle = false)
{
    auto result = text(value, key);
    if (bundle && result.empty()) return result;
    const auto error = detail::portable_path_error(result);
    if (!error.empty()) fail(std::string(key) + ": " + std::string(error));
    if (bundle && (!result.starts_with("types/") || !result.ends_with(".toml")))
        fail("bundle must point to a types/*.toml file in the project");
    return result;
}

template<class Op> struct Fields {
    const Json& input;
    Op operation;
    std::set<std::string_view> allowed{"op", "id", "add", "remove", "address_space"};

    explicit Fields(const Json& value) : input(value)
    {
        operation.mode = edit_mode(value);
        constexpr bool derives = std::is_same_v<Op, SymbolOperation> || std::is_same_v<Op, ContributionOperation> || std::is_same_v<Op, FoldGroupOperation> || std::is_same_v<Op, FoldMemberOperation> || std::is_same_v<Op, ComparisonUnitOperation> || std::is_same_v<Op, FoldEmissionOperation> || std::is_same_v<Op, FoldReferenceChoiceOperation>;
        operation.id = operation.mode == EditMode::Add && derives ? optional_text(value, "id") : required_text(value, "id");
        if constexpr (std::is_same_v<Op, ContributionOperation>) {
            allowed.insert("deliberate"); operation.deliberate = flag(value, "deliberate");
        }
    }

    template<class T, class Patch, class Reader>
    void field(std::string_view key, std::optional<T> Patch::* target, Reader reader)
    {
        allowed.insert(key);
        if (const auto* item = member(input, key)) operation.patch.*target = reader(*item, key);
    }

    template<class T, class Patch, class Reader>
    void nullable(std::string_view key, OptionalPatch<T> Patch::* target, Reader reader)
    {
        allowed.insert(key);
        if (const auto* item = member(input, key))
            operation.patch.*target = item->is_null() ? OptionalPatch<T>{ClearField{}} : OptionalPatch<T>{reader(*item, key)};
    }

    Operation finish(std::initializer_list<std::string_view> add_fields = {})
    {
        if (operation.mode == EditMode::Remove) {
            std::set<std::string_view> remove_keys{"op", "id", "remove", "address_space"};
            if constexpr (std::is_same_v<Op, ContributionOperation>) remove_keys.insert("deliberate");
            keys(input, remove_keys);
        } else keys(input, allowed);
        if (operation.mode == EditMode::Add)
            for (const auto key : add_fields) if (!member(input, key)) fail("add requires " + std::string(key));
        return Operation(std::move(operation));
    }
};

std::vector<StableId> reference_ids(const Json& value)
{
    if (value.is_string()) {
        auto id = text(value, "id");
        if (id.empty()) fail("Reference IDs must be nonempty");
        return {std::move(id)};
    }
    if (!value.is_array() || value.empty() || value.size() > reference_id_limit)
        fail("id must be a nonempty relocation ID or array of IDs within the allowed length");
    std::vector<StableId> result;
    for (const auto& item : value) {
        auto id = text(item, "id");
        if (id.empty()) fail("Reference IDs must be nonempty");
        result.push_back(std::move(id));
    }
    return result;
}

Operation decode_operation_impl(const Json& value, const ProjectImage& image, AddressSpace fallback)
{
    if (!value.is_object()) fail("An operation must be an object");
    const auto op = required_text(value, "op");
    const auto space = address_space(value, fallback);
    const auto read_rva = [&](const Json& item, auto key) { return rva(item, key, image, space); };
    const auto read_end = [&](const Json& item, auto key) { return address(item, key, image, space); };
    if (op == "fold-verify") { keys(value, {"op","id","expected_digest","address_space"}); return FoldVerifyOperation{required_text(value,"id"),required_text(value,"expected_digest")}; }
    if (op == "fold-group") {
        Fields<FoldGroupOperation> fields(value);
        fields.field("body", &FoldGroupPatch::body_symbol_id, text);
        fields.field("contribution", &FoldGroupPatch::contribution_id, text);
        fields.field("start", &FoldGroupPatch::start, read_rva);
        fields.field("size", &FoldGroupPatch::size, unsigned_number);
        fields.field("evidence", &FoldGroupPatch::evidence_id, text);
        fields.field("provenance", &FoldGroupPatch::provenance, text);
        return fields.finish({"body","contribution","start","size","evidence","provenance"});
    }
    if (op == "fold-member") {
        Fields<FoldMemberOperation> fields(value);
        fields.field("group", &FoldMemberPatch::group_id, text);
        fields.field("declaration_key", &FoldMemberPatch::declaration_key, text);
        fields.field("name", &FoldMemberPatch::name, text);
        fields.field("scope", &FoldMemberPatch::scope, text);
        fields.field("binding", &FoldMemberPatch::binding, binding);
        fields.field("size", &FoldMemberPatch::size, unsigned_number);
        fields.field("name_evidence", &FoldMemberPatch::name_evidence, read_NameEvidence);
        fields.field("declaration", &FoldMemberPatch::declaration, read_DeclarationStatus);
        fields.field("evidence", &FoldMemberPatch::evidence_id, text);
        fields.field("provenance", &FoldMemberPatch::provenance, text);
        return fields.finish({"group","declaration_key","name","binding","size","name_evidence","declaration","provenance"});
    }
    if (op == "comparison-unit") {
        Fields<ComparisonUnitOperation> fields(value);
        fields.field("module", &ComparisonUnitPatch::module_id, text);
        fields.field("name", &ComparisonUnitPatch::name, text);
        fields.field("object_path", &ComparisonUnitPatch::object_path, text);
        fields.field("translation_unit", &ComparisonUnitPatch::translation_unit, text);
        fields.field("source_view", &ComparisonUnitPatch::source_view, text);
        fields.field("provenance", &ComparisonUnitPatch::provenance, text);
        return fields.finish({"module","name","object_path","provenance"});
    }
    if (op == "fold-emission") {
        Fields<FoldEmissionOperation> fields(value);
        fields.field("member", &FoldEmissionPatch::member_id, text);
        fields.field("unit", &FoldEmissionPatch::unit_id, text);
        fields.field("source_view", &FoldEmissionPatch::source_view, text);
        fields.field("enabled", &FoldEmissionPatch::enabled, boolean);
        fields.field("required", &FoldEmissionPatch::required, boolean);
        fields.field("provenance", &FoldEmissionPatch::provenance, text);
        return fields.finish({"member","unit","provenance"});
    }
    if (op == "fold-choice") {
        Fields<FoldReferenceChoiceOperation> fields(value);
        fields.field("reference", &FoldReferenceChoicePatch::reference_id, text);
        fields.field("unit", &FoldReferenceChoicePatch::unit_id, text);
        fields.field("context", &FoldReferenceChoicePatch::context, read_FoldSourceContext);
        fields.field("source", &FoldReferenceChoicePatch::source_id, text);
        fields.field("target_member", &FoldReferenceChoicePatch::target_member_id, text);
        fields.field("evidence", &FoldReferenceChoicePatch::evidence_id, text);
        fields.field("provenance", &FoldReferenceChoicePatch::provenance, text);
        return fields.finish({"reference","unit","context","target_member","evidence","provenance"});
    }
    if (op == "symbol") {
        Fields<SymbolOperation> fields(value);
        fields.field("name", &SymbolPatch::name, text);
        fields.field("display_name", &SymbolPatch::display_name, text);
        fields.field("contribution", &SymbolPatch::contribution_id, text);
        fields.nullable("address", &SymbolPatch::rva, read_rva);
        fields.nullable("absolute_value", &SymbolPatch::absolute_value, quantity32);
        fields.field("lead", &SymbolPatch::lead, quantity32);
        fields.field("module", &SymbolPatch::absolute_module_id, text);
        fields.field("binding", &SymbolPatch::binding, binding);
        fields.field("kind", &SymbolPatch::kind, symbol_kind);
        fields.nullable("size", &SymbolPatch::size, unsigned_number);
        fields.field("type", &SymbolPatch::type_id, text);
        fields.field("catalog", &SymbolPatch::catalog_id, text);
        fields.field("provenance", &SymbolPatch::provenance, text);
        // The same rules as the edit-request reader: grow is true when present, on an update that sets size alone.
        fields.allowed.insert("grow");
        const auto* grow = member(value, "grow");
        if (grow && !boolean(*grow, "grow")) fail("grow must be true when present");
        auto operation = fields.finish({"name", "binding", "kind"});
        if (!grow) return operation;
        auto symbol = std::get<SymbolOperation>(operation.data());
        if (symbol.mode != EditMode::Update || !std::holds_alternative<std::uint64_t>(symbol.patch.size))
            fail("grow needs a symbol update that sets size");
        if (!std::holds_alternative<std::monostate>(symbol.patch.rva) || symbol.patch.contribution_id || symbol.patch.lead)
            fail("grow cannot be combined with address, contribution or lead");
        symbol.patch.grow = true;
        return symbol;
    }
    if (op == "contribution") {
        Fields<ContributionOperation> fields(value);
        fields.field("module", &ContributionPatch::module_id, text);
        fields.field("section", &ContributionPatch::section_id, text);
        fields.field("address", &ContributionPatch::rva, read_rva);
        fields.field("size", &ContributionPatch::size, unsigned_number);
        fields.field("kind", &ContributionPatch::kind, storage_kind);
        fields.nullable("alignment", &ContributionPatch::alignment, quantity32);
        fields.field("comdat", &ContributionPatch::comdat, boolean);
        fields.field("common", &ContributionPatch::common, boolean);
        fields.field("provenance", &ContributionPatch::provenance, text);
        return fields.finish({"module", "section", "address", "size", "kind"});
    }
    if (op == "section") {
        Fields<SectionOperation> fields(value);
        fields.field("name", &SectionPatch::name, text);
        fields.field("start", &SectionPatch::start, read_rva);
        fields.field("end", &SectionPatch::end, read_end);
        return fields.finish({"name", "start", "end"});
    }
    if (op == "module") {
        Fields<ModuleOperation> fields(value);
        fields.field("name", &ModulePatch::name, text);
        fields.field("object_path", &ModulePatch::object_path, [](const auto& item, auto key) { return portable_path(item, key); });
        fields.field("origin", &ModulePatch::origin, [](const auto& item, auto key) {
            const auto named = parse_module_origin(item.template get<std::string>());
            if (!named) throw ValidationError(std::string(key) + ": unknown module origin");
            return *named;
        });
        return fields.finish({"name", "object_path"});
    }
    if (op == "type") {
        Fields<TypeOperation> fields(value);
        fields.allowed.insert("kind");
        if (const auto* kind = member(value, "kind"); kind && text(*kind, "kind") != "opaque") fail("type kind must be opaque");
        fields.field("name", &TypePatch::name, text);
        fields.nullable("size", &TypePatch::size, unsigned_number);
        fields.nullable("alignment", &TypePatch::alignment, quantity32);
        fields.field("bundle", &TypePatch::bundle, [](const auto& item, auto key) { return portable_path(item, key, true); });
        return fields.finish();
    }
    if (op == "relocation") {
        Fields<RelocationOperation> fields(value);
        fields.field("contribution", &RelocationPatch::contribution_id, text);
        fields.field("source", &RelocationPatch::source, read_rva);
        fields.field("kind", &RelocationPatch::kind, relocation_kind);
        fields.field("target", &RelocationPatch::target_id, text);
        fields.field("addend", &RelocationPatch::addend, addend);
        fields.nullable("observed_target", &RelocationPatch::observed_target, read_rva);
        fields.nullable("observed_absolute_value", &RelocationPatch::observed_absolute_value, quantity32);
        fields.field("state", &RelocationPatch::state, decision_state);
        fields.field("provenance", &RelocationPatch::provenance, text);
        // null clears the alias, as the empty string does.
        fields.field("alias", &RelocationPatch::alias_id, [](const Json& item, std::string_view key) {
            return item.is_null() ? std::string{} : text(item, key);
        });
        return fields.finish({"contribution", "source", "kind", "target", "addend", "state"});
    }
    if (op == "rebind") {
        keys(value, {"op", "id", "to", "address_space"});
        return RebindOperation{required_text(value, "id"), required_text(value, "to")};
    }
    if (op == "decide") {
        keys(value, {"op", "state", "id", "module", "contribution", "target", "kind", "start", "end", "unbound_only", "address_space"});
        DecideOperation result;
        result.state = decision_state(required(value, "state"), "state");
        result.filter.unbound_only = flag(value, "unbound_only");
        if (const auto* ids = member(value, "id")) result.filter.ids = reference_ids(*ids);
        result.filter.module_id = optional_text(value, "module");
        result.filter.contribution_id = optional_text(value, "contribution");
        result.filter.target_id = optional_text(value, "target");
        if (const auto* kind = member(value, "kind")) result.filter.kind = relocation_kind(*kind, "kind");
        const auto* start = member(value, "start"), *end = member(value, "end");
        if ((start != nullptr) != (end != nullptr)) fail("decide by address needs both start and end");
        if (!result.filter.ids.empty() && (start || end)) fail("decide reference IDs cannot contain address bounds");
        if (start) result.filter.begin = read_rva(*start, "start");
        if (end) result.filter.end = read_end(*end, "end");
        const bool scoped = !result.filter.module_id.empty() || !result.filter.contribution_id.empty()
            || !result.filter.target_id.empty() || result.filter.kind || result.filter.begin || result.filter.end != 0;
        if (result.filter.ids.empty() && !result.filter.unbound_only) fail("List relocation IDs, or use unbound_only for relocations without a target.");
        if (!result.filter.ids.empty() && (scoped || result.filter.unbound_only)) fail("decide requires either reference IDs or a filter");
        if (result.filter.begin && (result.filter.end <= result.filter.begin->value || result.filter.end > rva_end))
            fail("decide address range must be nonempty and fit RVA coordinates");
        return result;
    }
    if (op == "split") {
        keys(value, {"op", "id", "at", "tail", "section", "deliberate", "address_space"});
        return SplitOperation{{required_text(value, "id"), read_rva(required(value, "at"), "at"),
            optional_text(value, "tail"), optional_text(value, "section")}, flag(value, "deliberate")};
    }
    if (op == "split-section") {
        keys(value, {"op", "id", "at", "tail", "name", "deliberate", "address_space"});
        return SectionSplitOperation{{required_text(value, "id"), read_rva(required(value, "at"), "at"),
            optional_text(value, "tail"), optional_text(value, "name")}, flag(value, "deliberate")};
    }
    if (op == "merge") {
        keys(value, {"op", "id", "with", "address_space"});
        return MergeOperation{required_text(value, "id"), required_text(value, "with")};
    }
    if (op == "resize") {
        keys(value, {"op", "id", "start", "end", "deliberate", "address_space"});
        ResizeOperation result; result.id = required_text(value, "id");
        if (const auto* start = member(value, "start")) result.start = read_rva(*start, "start");
        if (const auto* end = member(value, "end")) result.end = read_end(*end, "end");
        if (!result.start && !result.end) fail("resize requires start or end");
        result.deliberate = flag(value, "deliberate");
        return result;
    }
    if (op == "diagnostic") {
        keys(value, {"op", "remove", "code", "entity", "address_space"});
        if (!flag(value, "remove")) fail("diagnostic supports only remove=true");
        return RemoveDiagnosticOperation{required_text(value, "code"), required_text(value, "entity", true)};
    }
    if (op == "claim" || op == "claim-group") {
        const auto id = required_text(value, "id");
        const auto mode = edit_mode(value);
        const auto optional = [&](std::string_view key, auto convert) -> std::optional<decltype(convert(required(value, key), key))> {
            if (const auto* field = member(value, key)) return convert(*field, key);
            return {};
        };
        if (mode == EditMode::Remove) keys(value, {"op", "id", "remove", "address_space"});
        if (op == "claim") {
            keys(value, {"op", "id", "add", "remove", "address_space", "section", "start", "end",
                "owner", "candidate_owner", "content", "reason", "replica_group", "replica_slot"});
            ClaimPatch patch;
            patch.section = optional("section", text);
            patch.start = optional("start", read_rva);
            patch.end = optional("end", read_end);
            patch.owner = optional("owner", text);
            patch.candidate_owner = optional("candidate_owner", text);
            patch.reason = optional("reason", text);
            patch.replica_group = optional("replica_group", text);
            patch.replica_slot = optional("replica_slot", text);
            patch.content = optional("content", [](const auto& field, auto key) { return parse_claim_content(text(field, key)); });
            if (mode == EditMode::Add && (!patch.section || !patch.start || !patch.end || !patch.content || !patch.reason))
                fail("Adding a claim requires section, start, end, content and reason");
            return ClaimOperation{id, mode, std::move(patch)};
        }
        keys(value, {"op", "id", "add", "remove", "address_space", "label", "expected_copies", "former_group"});
        ClaimGroupPatch patch;
        patch.label = optional("label", text);
        patch.expected_copies = optional("expected_copies", unsigned_number);
        patch.former_group = optional("former_group", text);
        if (mode == EditMode::Add && (!patch.label || !patch.expected_copies))
            fail("Adding a claim group requires label and expected_copies");
        return ClaimGroupOperation{id, mode, std::move(patch)};
    }
    if (op == "grade") {
        const auto clear = flag(value, "clear");
        keys(value, clear ? std::set<std::string_view>{"op", "subject_kind", "subject", "axis", "clear", "address_space"}
            : std::set<std::string_view>{"op", "subject_kind", "subject", "axis", "set", "grade", "basis",
                "asserted_owner", "asserted_name", "start", "end", "witness_kind", "witness_key", "address_space"});
        GradeOperation result;
        result.subject_kind = parse_grade_subject(required_text(value, "subject_kind"));
        result.subject = required_text(value, "subject");
        result.axis = parse_grade_axis(required_text(value, "axis"));
        if (!clear) {
            if (member(value, "set") && !flag(value, "set")) fail("set must be true when present");
            result.grade = parse_evidence_grade(required_text(value, "grade"));
            result.basis = required_text(value, "basis");
            if (member(value, "asserted_owner")) result.asserted_owner = optional_text(value, "asserted_owner");
            if (member(value, "asserted_name")) result.asserted_name = optional_text(value, "asserted_name");
            if (const auto* start = member(value, "start")) result.start = read_rva(*start, "start").value;
            if (const auto* end = member(value, "end")) result.end = read_end(*end, "end");
            result.witness_kind = optional_text(value, "witness_kind");
            result.witness_key = optional_text(value, "witness_key");
        }
        return result;
    }
    if (op == "split-claim") {
        keys(value, {"op", "id", "ranges", "residual_ids", "address_space"});
        SplitClaimOperation result;
        result.id = required_text(value, "id");
        const auto& ranges = required(value, "ranges");
        if (!ranges.is_array() || ranges.empty() || ranges.size() > reference_id_limit)
            fail("split-claim ranges must be a nonempty array within the batch limit");
        for (const auto& range : ranges) {
            keys(range, {"start", "end", "symbol"});
            result.ranges.push_back({read_rva(required(range, "start"), "start"),
                read_end(required(range, "end"), "end"), required_text(range, "symbol")});
        }
        if (const auto* ids = member(value, "residual_ids")) {
            if (!ids->is_array() || ids->size() > ranges.size() + 1) fail("Invalid residual ID list");
            for (const auto& id : *ids) result.residual_ids.push_back(text(id, "residual ID"));
        }
        return result;
    }
    if (op == "metadata") {
        keys(value, {"op", "family", "id", "add", "remove", "fields", "address_space"});
        MetadataOperation result;
        result.kind = metadata_family(required(value, "family"), "family");
        result.id = required_text(value, "id"); result.mode = edit_mode(value);
        if (const auto* fields = member(value, "fields")) {
            if (!fields->is_object()) fail("metadata fields must be an object");
            const auto& schema = metadata_schema(result.kind);
            for (auto it = fields->begin(); it != fields->end(); ++it) {
                const auto key = text(Json(it.key()), "metadata field");
                if (key == "id" || std::ranges::find(schema.header, key) == schema.header.end())
                    fail("Unknown metadata field: " + key);
                result.fields.emplace(key, text(it.value(), key));
            }
        }
        // A removal may only name the record kind it expects, as natively.
        if (result.mode == EditMode::Remove &&
            (result.fields.size() > 1 || (result.fields.size() == 1 && !result.fields.contains("kind"))))
            fail("metadata remove cannot set fields");
        return result;
    }
    fail("Unsupported operation: " + op);
}

Json packed(const std::string& value) { return value; }
Json packed(Rva value) { return hex_quantity(value.value); }
Json packed(std::uint32_t value) { return hex_quantity(value); }
Json packed(std::uint64_t value) { return hex_quantity(value); }
Json packed(std::int64_t value) { return std::to_string(value); }
Json packed(bool value) { return value; }
Json packed(SymbolKind value) { return name(value); }
Json packed(SymbolBinding value) { return name(value); }
Json packed(SectionKind value) { return name(value); }
Json packed(RelocationKind value) { return name(value); }
Json packed(ReferenceState value) { return name(value); }
Json packed(NameEvidence value) { return fold_name(value); }
Json packed(DeclarationStatus value) { return fold_name(value); }
Json packed(FoldSourceContext value) { return fold_name(value); }


template<class T> void put(Json& value, std::string_view key, const std::optional<T>& patch)
{
    if (patch) value[std::string(key)] = packed(*patch);
}
template<class T> void put(Json& value, std::string_view key, const OptionalPatch<T>& patch)
{
    if (const auto* item = std::get_if<T>(&patch)) value[std::string(key)] = packed(*item);
    else if (std::holds_alternative<ClearField>(patch)) value[std::string(key)] = nullptr;
}

Json patch_json(const SymbolPatch& p)
{
    Json value = Json::object();
    put(value, "name", p.name); put(value, "display_name", p.display_name); put(value, "contribution", p.contribution_id);
    put(value, "address", p.rva); put(value, "binding", p.binding); put(value, "kind", p.kind); put(value, "size", p.size);
    put(value, "lead", p.lead); put(value, "module", p.absolute_module_id);
    put(value, "absolute_value", p.absolute_value); put(value, "type", p.type_id); put(value, "catalog", p.catalog_id); put(value, "provenance", p.provenance);
    if (p.grow) value["grow"] = true;
    return value;
}
Json patch_json(const ContributionPatch& p)
{
    Json value = Json::object();
    put(value, "module", p.module_id); put(value, "section", p.section_id); put(value, "address", p.rva);
    put(value, "size", p.size); put(value, "kind", p.kind); put(value, "alignment", p.alignment);
    put(value, "comdat", p.comdat); put(value, "common", p.common); put(value, "provenance", p.provenance);
    return value;
}
Json patch_json(const SectionPatch& p)
{
    Json value = Json::object(); put(value, "name", p.name); put(value, "start", p.start); put(value, "end", p.end);
    return value;
}
Json patch_json(const ModulePatch& p)
{
    Json value = Json::object(); put(value, "name", p.name); put(value, "object_path", p.object_path);
    if (p.origin) value["origin"] = module_origin_name(*p.origin);
    return value;
}
Json patch_json(const TypePatch& p)
{
    Json value = Json::object(); put(value, "name", p.name); put(value, "size", p.size);
    put(value, "alignment", p.alignment); put(value, "bundle", p.bundle);
    return value;
}
Json patch_json(const RelocationPatch& p)
{
    Json value = Json::object(); put(value, "contribution", p.contribution_id); put(value, "source", p.source);
    put(value, "kind", p.kind); put(value, "target", p.target_id); put(value, "addend", p.addend);
    put(value, "observed_target", p.observed_target); put(value, "observed_absolute_value", p.observed_absolute_value); put(value, "state", p.state); put(value, "provenance", p.provenance);
    put(value, "alias", p.alias_id);
    return value;
}

Json patch_json(const FoldGroupPatch& p) {
    Json value = Json::object();
    put(value, "body", p.body_symbol_id);
    put(value, "contribution", p.contribution_id);
    put(value, "start", p.start);
    put(value, "size", p.size);
    put(value, "evidence", p.evidence_id);
    put(value, "provenance", p.provenance);
    return value;
}
Json patch_json(const FoldMemberPatch& p) {
    Json value = Json::object();
    put(value, "group", p.group_id);
    put(value, "declaration_key", p.declaration_key);
    put(value, "name", p.name);
    put(value, "scope", p.scope);
    put(value, "binding", p.binding);
    put(value, "size", p.size);
    put(value, "name_evidence", p.name_evidence);
    put(value, "declaration", p.declaration);
    put(value, "evidence", p.evidence_id);
    put(value, "provenance", p.provenance);
    return value;
}
Json patch_json(const ComparisonUnitPatch& p) {
    Json value = Json::object();
    put(value, "module", p.module_id);
    put(value, "name", p.name);
    put(value, "object_path", p.object_path);
    put(value, "translation_unit", p.translation_unit);
    put(value, "source_view", p.source_view);
    put(value, "provenance", p.provenance);
    return value;
}
Json patch_json(const FoldEmissionPatch& p) {
    Json value = Json::object();
    put(value, "member", p.member_id);
    put(value, "unit", p.unit_id);
    put(value, "source_view", p.source_view);
    put(value, "enabled", p.enabled);
    put(value, "required", p.required);
    put(value, "provenance", p.provenance);
    return value;
}
Json patch_json(const FoldReferenceChoicePatch& p) {
    Json value = Json::object();
    put(value, "reference", p.reference_id);
    put(value, "unit", p.unit_id);
    put(value, "context", p.context);
    put(value, "source", p.source_id);
    put(value, "target_member", p.target_member_id);
    put(value, "evidence", p.evidence_id);
    put(value, "provenance", p.provenance);
    return value;
}

void put_mode(Json& value, EditMode mode)
{
    switch (mode) {
    case EditMode::Update: break;
    case EditMode::Add: value["add"] = true; break;
    case EditMode::Remove: value["remove"] = true; break;
    default: fail("Cannot encode an unknown edit mode");
    }
}

template<class Op> Json record_json(const Op& operation, std::string_view op)
{
    Json value = patch_json(operation.patch);
    value["op"] = op; value["address_space"] = "rva";
    if (!operation.id.empty()) value["id"] = operation.id;
    put_mode(value, operation.mode);
    if constexpr (std::is_same_v<Op, ContributionOperation>)
        if (operation.deliberate) value["deliberate"] = true;
    return value;
}

Json operation_json(const Operation& operation)
{
    return std::visit([](const auto& op) -> Json {
        using T = std::decay_t<decltype(op)>;
        if constexpr (std::is_same_v<T, SymbolOperation>) return record_json(op, "symbol");
        else if constexpr (std::is_same_v<T, ContributionOperation>) return record_json(op, "contribution");
        else if constexpr (std::is_same_v<T, SectionOperation>) return record_json(op, "section");
        else if constexpr (std::is_same_v<T, ModuleOperation>) return record_json(op, "module");
        else if constexpr (std::is_same_v<T, TypeOperation>) return record_json(op, "type");
        else if constexpr (std::is_same_v<T, RelocationOperation>) return record_json(op, "relocation");
        else if constexpr (std::is_same_v<T, FoldGroupOperation>) return record_json(op, "fold-group");
        else if constexpr (std::is_same_v<T, FoldMemberOperation>) return record_json(op, "fold-member");
        else if constexpr (std::is_same_v<T, ComparisonUnitOperation>) return record_json(op, "comparison-unit");
        else if constexpr (std::is_same_v<T, FoldEmissionOperation>) return record_json(op, "fold-emission");
        else if constexpr (std::is_same_v<T, FoldReferenceChoiceOperation>) return record_json(op, "fold-choice");
        else if constexpr (std::is_same_v<T, FoldVerifyOperation>) return Json{{"op","fold-verify"},{"id",op.id},{"expected_digest",op.expected_digest},{"address_space","rva"}};
        else {
            Json value = {{"address_space", "rva"}};
            if constexpr (std::is_same_v<T, RebindOperation>) {
                value["op"] = "rebind"; value["id"] = op.id; value["to"] = op.to;
            } else if constexpr (std::is_same_v<T, DecideOperation>) {
                value["op"] = "decide"; value["state"] = name(op.state);
                const auto& filter = op.filter;
                if (!filter.ids.empty()) value["id"] = filter.ids;
                if (!filter.module_id.empty()) value["module"] = filter.module_id;
                if (!filter.contribution_id.empty()) value["contribution"] = filter.contribution_id;
                if (!filter.target_id.empty()) value["target"] = filter.target_id;
                put(value, "kind", filter.kind); put(value, "start", filter.begin);
                if (filter.end) value["end"] = hex_quantity(filter.end);
                if (filter.unbound_only) value["unbound_only"] = true;
            } else if constexpr (std::is_same_v<T, SplitOperation>) {
                value["op"] = "split"; value["id"] = op.request.contribution_id; value["at"] = encode(op.request.at);
                if (!op.request.tail_id.empty()) value["tail"] = op.request.tail_id;
                if (!op.request.section_id.empty()) value["section"] = op.request.section_id;
                if (op.deliberate) value["deliberate"] = true;
            } else if constexpr (std::is_same_v<T, SectionSplitOperation>) {
                value["op"] = "split-section"; value["id"] = op.request.section_id; value["at"] = encode(op.request.at);
                if (!op.request.tail_id.empty()) value["tail"] = op.request.tail_id;
                if (!op.request.name.empty()) value["name"] = op.request.name;
                if (op.deliberate) value["deliberate"] = true;
            } else if constexpr (std::is_same_v<T, MergeOperation>) {
                value["op"] = "merge"; value["id"] = op.id; value["with"] = op.next_id;
            } else if constexpr (std::is_same_v<T, ResizeOperation>) {
                value["op"] = "resize"; value["id"] = op.id; put(value, "start", op.start); put(value, "end", op.end);
                if (op.deliberate) value["deliberate"] = true;
            } else if constexpr (std::is_same_v<T, RemoveDiagnosticOperation>) {
                value["op"] = "diagnostic"; value["remove"] = true; value["code"] = op.code; value["entity"] = op.entity_id;
            } else if constexpr (std::is_same_v<T, ClaimOperation>) {
                value["op"] = "claim"; value["id"] = op.id; put_mode(value, op.mode);
                put(value, "section", op.patch.section); put(value, "start", op.patch.start); put(value, "end", op.patch.end);
                put(value, "owner", op.patch.owner); put(value, "candidate_owner", op.patch.candidate_owner);
                if (op.patch.content) value["content"] = claim_content_name(*op.patch.content);
                put(value, "reason", op.patch.reason); put(value, "replica_group", op.patch.replica_group);
                put(value, "replica_slot", op.patch.replica_slot);
            } else if constexpr (std::is_same_v<T, ClaimGroupOperation>) {
                value["op"] = "claim-group"; value["id"] = op.id; put_mode(value, op.mode);
                put(value, "label", op.patch.label); put(value, "expected_copies", op.patch.expected_copies);
                put(value, "former_group", op.patch.former_group);
            } else if constexpr (std::is_same_v<T, GradeOperation>) {
                value["op"] = "grade"; value["subject_kind"] = grade_subject_name(op.subject_kind);
                value["subject"] = op.subject; value["axis"] = grade_axis_name(op.axis);
                if (op.grade) {
                    value["grade"] = evidence_grade_name(*op.grade); value["basis"] = op.basis;
                    put(value, "asserted_owner", op.asserted_owner); put(value, "asserted_name", op.asserted_name);
                    put(value, "start", op.start); put(value, "end", op.end);
                    if (!op.witness_kind.empty()) value["witness_kind"] = op.witness_kind;
                    if (!op.witness_key.empty()) value["witness_key"] = op.witness_key;
                } else value["clear"] = true;
            } else if constexpr (std::is_same_v<T, SplitClaimOperation>) {
                value["op"] = "split-claim"; value["id"] = op.id;
                value["ranges"] = Json::array();
                for (const auto& range : op.ranges)
                    value["ranges"].push_back({{"start", packed(range.start)}, {"end", packed(range.end)}, {"symbol", range.symbol}});
                if (!op.residual_ids.empty()) value["residual_ids"] = op.residual_ids;
            } else if constexpr (std::is_same_v<T, MetadataOperation>) {
                value["op"] = "metadata"; value["family"] = metadata_schema(op.kind).family; value["id"] = op.id;
                put_mode(value, op.mode);
                if (!op.fields.empty()) value["fields"] = op.fields;
            }
            return value;
        }
    }, operation.data());
}

void context_values(const Json& value, std::size_t depth = 0)
{
    if (depth > 64) fail("Base context exceeds the nesting limit");
    if (value.is_string()) { (void)text(value, "base context"); return; }
    if (value.is_number_float() || value.is_binary() || value.is_discarded()) fail("Unsupported base context value");
    if (value.is_structured()) {
        if (value.size() > reference_id_limit) fail("Base context exceeds the container limit");
        for (auto it = value.begin(); it != value.end(); ++it) {
            if (value.is_object()) (void)text(Json(it.key()), "base context field");
            context_values(it.value(), depth + 1);
        }
    }
}

} // namespace

CodecError::CodecError(std::string message) : ValidationError("RPC codec: " + std::move(message)) {}

std::string hex_quantity(std::uint64_t value)
{
    char buffer[32];
    const auto result = std::to_chars(std::begin(buffer), std::end(buffer), value, 16);
    return "0x" + std::string(buffer, result.ptr);
}

std::uint64_t decode_quantity(const Json& value, std::uint64_t maximum)
{
    return checked([&] {
        const auto result = unsigned_number(value, "quantity");
        if (result > maximum) fail("Quantity exceeds the allowed maximum");
        return result;
    });
}

AddressSpace decode_address_space(const Json& value, AddressSpace fallback)
{
    return checked([&] {
        if (value.is_object()) {
            keys(value, {"address_space"});
            return address_space(value, fallback);
        }
        return enumeration<AddressSpace>(value, "address_space", {{"va", AddressSpace::Va}, {"rva", AddressSpace::Rva}});
    });
}

Rva decode_address(const Json& value, const ProjectImage& image, AddressSpace default_space)
{
    return checked([&] {
        if (value.is_object()) {
            keys(value, {"address", "address_space"});
            return rva(required(value, "address"), "address", image, address_space(value, default_space));
        }
        return rva(value, "address", image, default_space);
    });
}

Operation decode_operation(const Json& value, const ProjectImage& image, AddressSpace default_space)
{
    return checked([&] { return decode_operation_impl(value, image, default_space); });
}

std::vector<Operation> decode_operation_batch(const Json& value, const ProjectImage& image, AddressSpace default_space)
{
    if (!value.is_array() || value.empty() || value.size() > operation_batch_limit)
        fail("Operations must be a nonempty array of at most 1024 entries");
    std::vector<Operation> result;
    result.reserve(value.size());
    for (const auto& item : value) result.push_back(decode_operation(item, image, default_space));
    return result;
}

Json encode_operation(const Operation& operation)
{
    return checked([&] {
        auto result = operation_json(operation);
        (void)decode_operation_impl(result, ProjectImage{}, AddressSpace::Rva);
        return result;
    });
}

Json encode_operations(std::span<const Operation> operations)
{
    if (operations.empty() || operations.size() > operation_batch_limit)
        fail("Operations must contain between 1 and 1024 entries");
    Json result = Json::array();
    for (const auto& operation : operations) result.push_back(encode_operation(operation));
    return result;
}

std::string canonical_operation_payload(std::span<const Operation> operations, std::string_view label,
                                        const Json& base_context)
{
    return checked([&] {
        if (!base_context.is_object()) fail("Base context must be an object");
        context_values(base_context);
        const auto description = text(Json(std::string(label)), "label");
        if (description.empty()) fail("label must be nonempty");
        const Json result = {{"operations", encode_operations(operations)}, {"label", description},
                             {"base_context", base_context}};
        return result.dump();
    });
}

namespace {

AddressFilter query_address(const Json& value, const ProjectImage& image, AddressSpace space)
{
    AddressFilter result;
    const auto* filter = member(value, "address");
    if (!filter) return result;
    keys(*filter, {"known", "begin", "end"});
    if (const auto* known = member(*filter, "known")) result.known = boolean(*known, "known");
    if (const auto* begin = member(*filter, "begin")) result.begin = rva(*begin, "begin", image, space);
    if (const auto* end = member(*filter, "end")) result.end = address(*end, "end", image, space);
    if (result.known == false && (result.begin || result.end)) fail("Unknown addresses cannot have an address range");
    if (result.end && *result.end > rva_end) fail("Query end exceeds RVA coordinates");
    if (result.end.value_or(rva_end) <= (result.begin ? result.begin->value : 0)) fail("Query address range must be nonempty");
    return result;
}

void query_order(CatalogOrder& target, const Json& value, bool names, bool addresses)
{
    if (const auto* item = member(value, "order")) target = order(*item, "order");
    if ((target == CatalogOrder::Name && !names) || (target == CatalogOrder::Address && !addresses))
        fail("Order is not supported for this catalog");
}

ReferenceQuery relation_query(const Json& value, const ProjectImage& image, AddressSpace space)
{
    keys(value, {"mode", "id", "begin", "end", "state", "source_module"});
    ReferenceQuery result;
    result.mode = enumeration<ReferenceQueryMode>(required(value, "mode"), "mode", {
        {"target-identity", ReferenceQueryMode::TargetIdentity}, {"target-contribution", ReferenceQueryMode::TargetContribution},
        {"target-address", ReferenceQueryMode::TargetAddress}, {"target-range", ReferenceQueryMode::TargetRange},
        {"source-owner", ReferenceQueryMode::SourceOwner}, {"source-fields-touching", ReferenceQueryMode::SourceFieldsTouching}});
    result.source_module_id = optional_text(value, "source_module");
    if (const auto* state = member(value, "state")) result.state = reference_state(*state, "state");
    const bool identity = result.mode == ReferenceQueryMode::TargetIdentity
        || result.mode == ReferenceQueryMode::TargetContribution || result.mode == ReferenceQueryMode::SourceOwner;
    if (identity) {
        result.id = required_text(value, "id");
        if (member(value, "begin") || member(value, "end")) fail("Identity relation cannot contain an address range");
    } else {
        if (member(value, "id")) fail("Address relation cannot contain an identity");
        result.begin = rva(required(value, "begin"), "begin", image, space);
        if (result.mode == ReferenceQueryMode::TargetAddress) {
            if (member(value, "end")) fail("Target address relation cannot contain end");
        } else {
            result.end = address(required(value, "end"), "end", image, space);
            if (result.end > rva_end || result.end <= result.begin.value) fail("Relation range must be nonempty and fit RVA coordinates");
        }
    }
    return result;
}

} // namespace

PageRequest decode_page_request(const Json& value)
{
    return checked([&] {
        keys(value, {"offset", "limit"});
        PageRequest result;
        if (const auto* offset = member(value, "offset")) {
            const auto number = unsigned_number(*offset, "offset");
            if (number > std::numeric_limits<std::size_t>::max()) fail("offset exceeds the host size range");
            result.offset = static_cast<std::size_t>(number);
        }
        if (const auto* limit = member(value, "limit")) {
            const auto number = unsigned_number(*limit, "limit");
            if (!number || number > catalog_page_limit) fail("limit must be between 1 and 256");
            result.limit = static_cast<std::size_t>(number);
        }
        return result;
    });
}

ModuleQuery decode_module_query(const Json& value, const ProjectImage& image, AddressSpace default_space)
{
    return checked([&] {
        keys(value, {"id", "name", "order", "address", "address_space"});
        ModuleQuery result;
        result.id = optional_text(value, "id"); result.name = optional_text(value, "name");
        query_order(result.order, value, true, true);
        result.address = query_address(value, image, address_space(value, default_space));
        return result;
    });
}
SectionQuery decode_section_query(const Json& value, const ProjectImage& image, AddressSpace default_space)
{
    return checked([&] {
        keys(value, {"id", "name", "order", "address", "address_space"});
        SectionQuery result;
        result.id = optional_text(value, "id"); result.name = optional_text(value, "name");
        query_order(result.order, value, true, true);
        result.address = query_address(value, image, address_space(value, default_space));
        return result;
    });
}
ContributionQuery decode_contribution_query(const Json& value, const ProjectImage& image, AddressSpace default_space)
{
    return checked([&] {
        keys(value, {"id", "module", "section", "kind", "order", "address", "address_space"});
        ContributionQuery result;
        result.id = optional_text(value, "id"); result.module_id = optional_text(value, "module");
        result.section_id = optional_text(value, "section");
        if (const auto* kind = member(value, "kind")) result.kind = storage_kind(*kind, "kind");
        query_order(result.order, value, false, true);
        result.address = query_address(value, image, address_space(value, default_space));
        return result;
    });
}
SymbolQuery decode_symbol_query(const Json& value, const ProjectImage& image, AddressSpace default_space)
{
    return checked([&] {
        keys(value, {"id", "module", "section", "contribution", "type", "name", "kind", "binding", "unassigned", "order", "address", "address_space"});
        SymbolQuery result;
        result.id = optional_text(value, "id"); result.module_id = optional_text(value, "module");
        result.section_id = optional_text(value, "section"); result.contribution_id = optional_text(value, "contribution");
        result.type_id = optional_text(value, "type"); result.name = optional_text(value, "name");
        if (const auto* kind = member(value, "kind")) result.kind = symbol_kind(*kind, "kind");
        if (const auto* item = member(value, "binding")) result.binding = binding(*item, "binding");
        if (const auto* item = member(value, "unassigned")) result.unassigned = boolean(*item, "unassigned");
        query_order(result.order, value, true, true);
        result.address = query_address(value, image, address_space(value, default_space));
        return result;
    });
}
TypeQuery decode_type_query(const Json& value)
{
    return checked([&] {
        keys(value, {"id", "name", "bundle", "order"});
        TypeQuery result;
        result.id = optional_text(value, "id"); result.name = optional_text(value, "name");
        if (const auto* bundle = member(value, "bundle")) result.bundle = portable_path(*bundle, "bundle", true);
        query_order(result.order, value, true, false);
        return result;
    });
}
ReferenceCatalogQuery decode_reference_query(const Json& value, const ProjectImage& image, AddressSpace default_space)
{
    return checked([&] {
        keys(value, {"id", "module", "section", "contribution", "target", "name", "state", "kind", "address", "relation", "address_space"});
        ReferenceCatalogQuery result;
        result.id = optional_text(value, "id"); result.module_id = optional_text(value, "module");
        result.section_id = optional_text(value, "section"); result.contribution_id = optional_text(value, "contribution");
        result.target_id = optional_text(value, "target"); result.name = optional_text(value, "name");
        if (const auto* state = member(value, "state")) result.state = reference_state(*state, "state");
        if (const auto* kind = member(value, "kind")) result.kind = relocation_kind(*kind, "kind");
        const auto space = address_space(value, default_space);
        result.address = query_address(value, image, space);
        if (const auto* relation = member(value, "relation")) result.relation = relation_query(*relation, image, space);
        return result;
    });
}
DiagnosticQuery decode_diagnostic_query(const Json& value)
{
    return checked([&] {
        keys(value, {"entity", "module", "code", "message", "severity"});
        DiagnosticQuery result;
        result.entity_id = optional_text(value, "entity"); result.module_id = optional_text(value, "module");
        result.code = optional_text(value, "code"); result.message = optional_text(value, "message");
        if (const auto* item = member(value, "severity")) result.severity = severity(*item, "severity");
        return result;
    });
}
MetadataQuery decode_metadata_query(const Json& value, const ProjectImage& image, AddressSpace default_space)
{
    return checked([&] {
        keys(value, {"family", "id", "name", "source", "entity", "module", "section", "address", "address_space"});
        MetadataQuery result;
        result.kind = metadata_family(required(value, "family"), "family");
        result.id = optional_text(value, "id"); result.name = optional_text(value, "name");
        result.source_id = optional_text(value, "source"); result.entity_id = optional_text(value, "entity");
        result.module_id = optional_text(value, "module"); result.section_id = optional_text(value, "section");
        if (member(value, "source") && result.kind == MetadataKind::Source) fail("Source metadata has no source field");
        if (member(value, "entity") && result.kind != MetadataKind::Alias && result.kind != MetadataKind::Evidence)
            fail("Only aliases and evidence have an entity filter");
        if ((member(value, "module") || member(value, "section") || member(value, "address") || member(value, "address_space"))
            && result.kind != MetadataKind::Range) fail("Only ranges have module, section and address filters");
        result.address = query_address(value, image, address_space(value, default_space));
        return result;
    });
}
DefineDescriptor decode_definition(const Json& value, const ProjectImage& image, AddressSpace default_space)
{
    return checked([&] {
        keys(value, {"kind", "binding", "start", "end", "module", "section", "name", "storage", "size", "deliberate", "address_space"});
        const auto space = address_space(value, default_space);
        DefineDescriptor result;
        result.kind = symbol_kind(required(value, "kind"), "kind");
        result.binding = binding(required(value, "binding"), "binding");
        result.start = rva(required(value, "start"), "start", image, space);
        result.end = address(required(value, "end"), "end", image, space);
        result.module_id = required_text(value, "module"); result.section_id = required_text(value, "section");
        result.name = required_text(value, "name"); result.storage = storage_kind(required(value, "storage"), "storage");
        if (const auto* size = member(value, "size"); size && !size->is_null()) result.size = unsigned_number(*size, "size");
        result.deliberate = flag(value, "deliberate");
        return result;
    });
}

DiscoveryLimits decode_discovery_limits(const Json& value)
{
    return checked([&] {
        keys(value, {"bytes", "instructions", "blocks", "edges", "queue", "table_entries", "tables", "results", "proof_steps"});
        DiscoveryLimits result;
        const auto read = [&](std::string_view key, std::size_t& target) {
            if (const auto* item = member(value, key)) {
                const auto number = unsigned_number(*item, key);
                if (!number || number > target) fail(std::string(key) + " must be positive and not exceed its service ceiling");
                target = static_cast<std::size_t>(number);
            }
        };
        read("bytes", result.bytes); read("instructions", result.instructions); read("blocks", result.blocks);
        read("edges", result.edges); read("queue", result.queue); read("table_entries", result.table_entries);
        read("tables", result.tables); read("results", result.results); read("proof_steps", result.proof_steps);
        return result;
    });
}

FunctionCollection decode_function_collection(const Json& value)
{
    return checked([&] {
        return enumeration<FunctionCollection>(value, "collection", {
            {"executable", FunctionCollection::Executable}, {"alignment", FunctionCollection::Alignment},
            {"tables", FunctionCollection::Tables}, {"table_destinations", FunctionCollection::TableDestinations},
            {"edges", FunctionCollection::Edges}, {"exits", FunctionCollection::Exits},
            {"detached", FunctionCollection::Detached}, {"reused", FunctionCollection::Reused},
            {"frontier", FunctionCollection::Frontier}, {"diagnostics", FunctionCollection::Diagnostics}});
    });
}

FunctionReview decode_function_review(const Json& value, const ProjectImage& image, AddressSpace default_space)
{
    return checked([&] {
        keys(value, {"name", "module", "section", "binding", "end", "size", "review_uncertainty", "detached_roots", "address_space"});
        FunctionReview result;
        result.name = required_text(value, "name"); result.module_id = required_text(value, "module");
        result.section_id = required_text(value, "section"); result.binding = binding(required(value, "binding"), "binding");
        const auto space = address_space(value, default_space);
        if (const auto* end = member(value, "end")) {
            result.end = address(*end, "end", image, space);
            if (*result.end > rva_end) fail("Reviewed end exceeds RVA coordinates");
        }
        if (const auto* size = member(value, "size"); size && !size->is_null()) result.size = unsigned_number(*size, "size");
        result.review_uncertainty = flag(value, "review_uncertainty");
        if (const auto* roots = member(value, "detached_roots")) {
            if (!roots->is_array() || roots->size() > 8) fail("detached_roots must be an array of at most eight addresses");
            std::set<std::uint32_t> seen;
            for (const auto& root : *roots) {
                const auto target = rva(root, "detached root", image, space);
                if (!seen.insert(target.value).second) fail("detached_roots must not contain duplicate addresses");
                result.detached_roots.push_back(target);
            }
        }
        return result;
    });
}

namespace {

std::string_view name(DiscoveryEdgeKind value)
{
    return enum_name<DiscoveryEdgeKind>(value, {{"fallthrough", DiscoveryEdgeKind::Fallthrough},
        {"branch", DiscoveryEdgeKind::Branch}, {"call", DiscoveryEdgeKind::Call}, {"table", DiscoveryEdgeKind::Table}});
}
std::string_view name(DiscoveryExitKind value)
{
    return enum_name<DiscoveryExitKind>(value, {{"return", DiscoveryExitKind::Return}, {"trap", DiscoveryExitKind::Trap},
        {"indirect", DiscoveryExitKind::Indirect}, {"far", DiscoveryExitKind::Far}, {"invalid", DiscoveryExitKind::Invalid},
        {"backing", DiscoveryExitKind::Backing}, {"boundary", DiscoveryExitKind::Boundary},
        {"known_function", DiscoveryExitKind::KnownFunction}, {"shared_code", DiscoveryExitKind::SharedCode},
        {"detached", DiscoveryExitKind::Detached}, {"conflict", DiscoveryExitKind::Conflict}, {"limit", DiscoveryExitKind::Limit}});
}

template<class T> Json optional_record(const std::optional<T>& value)
{
    return value ? encode(*value) : Json(nullptr);
}
template<class T> Json optional_quantity(const std::optional<T>& value)
{
    return value ? Json(hex_quantity(*value)) : Json(nullptr);
}
template<class T> Json records(const std::vector<T>& values)
{
    Json result = Json::array();
    for (const auto& value : values) result.push_back(encode(value));
    return result;
}

std::string_view name(ListingRowKind value)
{
    return enum_name<ListingRowKind>(value, {{"instruction", ListingRowKind::Instruction}, {"bytes", ListingRowKind::Bytes},
        {"bss", ListingRowKind::Bss}, {"gap", ListingRowKind::Gap}, {"overlap", ListingRowKind::Overlap}, {"metadata", ListingRowKind::Metadata}});
}
std::string_view name(ListingBacking value)
{
    return enum_name<ListingBacking>(value, {{"file-bytes", ListingBacking::FileBytes}, {"virtual-zero-fill", ListingBacking::VirtualZeroFill},
        {"unbacked", ListingBacking::Unbacked}, {"no-image", ListingBacking::NoImage}});
}
std::string_view name(SweepEnd value)
{
    return enum_name<SweepEnd>(value, {{"transfer", SweepEnd::Transfer}, {"padding", SweepEnd::Padding}, {"invalid", SweepEnd::Invalid},
        {"backing", SweepEnd::Backing}, {"boundary", SweepEnd::Boundary}, {"budget", SweepEnd::Budget}, {"table", SweepEnd::Table}});
}

std::string byte_string(std::span<const std::byte> bytes)
{
    constexpr char digits[] = "0123456789abcdef";
    std::string result = "0x";
    if (bytes.size() > (result.max_size() - 2) / 2) fail("Byte output exceeds the string limit");
    result.reserve(2 + bytes.size() * 2);
    for (const auto byte : bytes) {
        const auto value = std::to_integer<unsigned>(byte);
        result.push_back(digits[value >> 4]); result.push_back(digits[value & 15]);
    }
    return result;
}

} // namespace

NamesListRows decode_names_list_rows(const Json& value)
{
    return enumeration<NamesListRows>(value, "rows", {
        {"skipped", NamesListRows::Skipped}, {"changes", NamesListRows::Changes}, {"all", NamesListRows::All}});
}
Json encode(const CreateModulesPreview& value)
{
    auto counts=Json::parse(value.counts_json);for(auto& number:counts) number=hex_quantity(number.get<std::uint64_t>());
    Json entries=Json::array();for(const auto& row:value.rows.entries) entries.push_back(Json::parse(row));
    return {{"draft",{{"draft",value.draft.handle.value},{"project_id",value.draft.project_id},{"base_digest",value.draft.base_digest},
        {"generation",hex_quantity(value.draft.generation)},{"dirty",value.draft.dirty},{"undo",value.draft.undo},{"redo",value.draft.redo}}},
        {"digest",value.digest},{"address_space","rva"},{"counts",std::move(counts)},
        {"rows",{{"total",hex_quantity(value.rows.total)},{"offset",hex_quantity(value.rows.offset)},{"entries",std::move(entries)},
        {"next_offset",value.rows.next_offset?Json(hex_quantity(*value.rows.next_offset)):Json(nullptr)}}}};
}
Json encode(const CreateModulesApplyResult& value)
{
    auto result=encode(CreateModulesPreview{value.draft,{},value.counts_json,{}});
    result.erase("digest");result.erase("address_space");result.erase("rows");result["changed"]=value.operation.changed;
    Json rows=Json::array();for(const auto& row:value.left_alone)rows.push_back(Json::parse(row));
    result["left_alone"]={{"total",hex_quantity(value.left_alone_count)},{"entries",std::move(rows)}};
    return result;
}

Json encode(const NamesListPreview& value)
{
    // Addresses are the virtual addresses the list holds; address_rva is the same place in original RVAs.
    const auto encode_row = [&](const NamesListEntry& e) {
        auto grades = Json::array();
        for (const auto& grade : e.grades) grades.push_back(encode(grade));
        const bool inside = e.address && *e.address >= value.image_base && *e.address - value.image_base <= 0xffffffffu;
        return Json{{"line", hex_quantity(e.line)},
            {"address", e.address ? Json(hex_quantity(*e.address)) : Json(nullptr)},
            {"address_rva", inside ? Json(hex_quantity(*e.address - value.image_base)) : Json(nullptr)},
            {"name", e.name},
            {"kind", e.kind ? Json(*e.kind == SymbolKind::Function ? "function" : "data") : Json(nullptr)},
            {"size", e.size ? Json(hex_quantity(*e.size)) : Json(nullptr)},
            {"binding", e.binding ? Json(*e.binding == SymbolBinding::Local ? "local" : "external") : Json(nullptr)},
            {"second_name_of", e.second_name_of},
            {"outcome", std::string(names_list_outcome_name(e.outcome))},
            {"reason", e.reason}, {"symbol", e.symbol}, {"current_name", e.current_name},
            {"replacement_available", e.replacement_available}, {"names_truncated", e.names_truncated}, {"grades", std::move(grades)}};
    };
    Json entries = Json::array();
    for (const auto& e : value.rows.entries) entries.push_back(encode_row(e));
    Json selected = Json::array();
    for (const auto& e : value.selected_replacements) selected.push_back(encode_row(e));
    const auto& c = value.counts;
    Json result{{"draft", {{"draft", value.draft.handle.value}, {"project_id", value.draft.project_id},
                       {"base_digest", value.draft.base_digest}, {"generation", hex_quantity(value.draft.generation)},
                       {"dirty", value.draft.dirty}, {"undo", value.draft.undo}, {"redo", value.draft.redo}}},
            {"schema_version", 4}, {"file", value.label}, {"file_sha256", value.file_sha256}, {"digest", value.digest},
            {"selected_replacements", std::move(selected)},
            {"address_space", "va"}, {"image_base", hex_quantity(value.image_base)},
            {"needs_confirmation", value.needs_confirmation}, {"warnings", value.warnings},
            {"counts", {{"rows", hex_quantity(c.rows)}, {"added", hex_quantity(c.added)}, {"unchanged", hex_quantity(c.unchanged)},
                        {"sizes_added", hex_quantity(c.sizes_added)}, {"renamed", hex_quantity(c.renamed)}, {"rebound", hex_quantity(c.rebound)}, {"skipped", hex_quantity(c.skipped)},
                        {"function_sizes_ignored", hex_quantity(c.function_sizes_ignored)}, {"grades_changed", hex_quantity(c.grades_changed)}, {"bindings_changed", hex_quantity(c.bindings_changed)}}},
            {"rows", {{"total", hex_quantity(value.rows.total)}, {"offset", hex_quantity(value.rows.offset)},
                      {"entries", std::move(entries)},
                      {"next_offset", value.rows.next_offset ? Json(hex_quantity(*value.rows.next_offset)) : Json(nullptr)}}}};
    if (c.leads) result["counts"]["leads"] = hex_quantity(c.leads);
    return result;
}
std::vector<SwitchStorageReproofSelection> decode_switch_storage_reproof_roots(const Json& value)
{
    if (!value.is_array() || value.empty() || value.size() > switch_reproof_selection_limit)
        fail("Switch reproof roots must be an array of 1 to 64 selections");
    std::vector<SwitchStorageReproofSelection> result;
    result.reserve(value.size());
    for (const auto& root : value) {
        keys(root, {"owner_id", "evidence_id", "detail"});
        result.push_back({required_text(root, "owner_id"), required_text(root, "evidence_id"), required_text(root, "detail")});
    }
    return result;
}

Json encode(const SwitchStorageReproofSelection& value)
{
    return {{"owner_id", value.owner_id}, {"evidence_id", value.evidence_id}, {"detail", value.detail}};
}

Json encode(const SwitchStorageReproofPreview& value)
{
    Json updates = Json::array();
    for (const auto& root : value.updates) {
        auto update = encode(root);
        update["byte_basis"] = root.compiler_basis ? "compiler-preimage-v1" : "raw-image";
        update["post_link_patch_set_sha256"] =
            root.compiler_patch_set_sha256.empty() ? Json(nullptr) : Json(root.compiler_patch_set_sha256);
        updates.push_back(std::move(update));
    }
    return {{"ready", value.ready},
            {"project_id", value.project_id},
            {"source_handle", value.source_handle},
            {"generation", hex_quantity(value.generation)},
            {"base_digest", value.base_digest},
            {"input_digest", value.input_digest},
            {"image_sha256", value.image_sha256},
            {"candidate_digest", value.candidate_digest},
            {"prerequisite_effects", records(value.prerequisite_effects)},
            {"updates", std::move(updates)},
            {"affected_evidence_ids", value.affected_evidence_ids},
            {"refusals", value.refusals}};
}

Json encode(const SwitchStoragePreview& value)
{
    return {{"project_id", value.project_id},
            {"owner_id", value.owner_id},
            {"source_handle", value.source_handle},
            {"base_digest", value.base_digest},
            {"input_digest", value.input_digest},
            {"image_sha256", value.image_sha256},
            {"generation", hex_quantity(value.generation)},
            {"ready", value.ready},
            {"detail", value.detail},
            {"dependency_digest", value.dependency_digest},
            {"refusals", value.refusals},
            {"byte_basis", value.compiler_basis ? "compiler-preimage-v1" : "raw-image"},
            {"post_link_patch_set_sha256",
             value.compiler_patch_set_sha256.empty() ? Json(nullptr) : Json(value.compiler_patch_set_sha256)}};
}

Json encode(const DataViewPreview& value) { return encode(static_cast<const SwitchStoragePreview&>(value)); }

Json encode(const Claim& claim)
{
    return {{"id", claim.id}, {"section", claim.section}, {"start", encode(claim.start)}, {"end", hex_quantity(claim.end)},
        {"owner", claim.owner}, {"candidate_owner", claim.candidate_owner}, {"content", claim_content_name(claim.content)},
        {"reason", claim.reason}, {"replica_group", claim.replica_group}, {"replica_slot", claim.replica_slot}};
}

Json encode(const ClaimOrigin& origin)
{
    return {{"id", origin.id}, {"symbol", origin.symbol}, {"former_claim", origin.former_claim},
        {"start", encode(origin.start)}, {"end", hex_quantity(origin.end)}, {"reason", origin.reason},
        {"replica_group", origin.replica_group}, {"replica_slot", origin.replica_slot}};
}

Json encode(const Grade& grade)
{
    return {{"id", grade.id}, {"subject_kind", grade_subject_name(grade.subject_kind)}, {"subject", grade.subject},
        {"axis", grade_axis_name(grade.axis)}, {"grade", evidence_grade_name(grade.value)}, {"basis", grade.basis},
        {"asserted_owner", grade.asserted_owner}, {"asserted_name", grade.asserted_name},
        {"start", grade.start ? Json(hex_quantity(*grade.start)) : Json(nullptr)},
        {"end", grade.end ? Json(hex_quantity(*grade.end)) : Json(nullptr)},
        {"witness_kind", grade.witness_kind}, {"witness_key", grade.witness_key}};
}

Json encode(const NamesListGradeChange& change)
{
    auto result = encode(change.assertion);
    if (change.clear) {
        result["grade"] = nullptr;
        result["clear"] = true;
    }
    return result;
}

Json annotation_grades(const Project& project, GradeSubject kind, std::string_view id, const PeImage* image)
{
    Json result{{"identity", nullptr}, {"extent", nullptr}};
    for (const auto& grade : project_grades(project)) {
        if (grade.subject_kind != kind || grade.subject != id) continue;
        auto row = encode(grade);
        const auto hint = detail::grade_witness_hint(project, grade, image);
        if (hint != WitnessHint::None) row["hint"] = witness_hint_name(hint);
        result[grade_axis_name(grade.axis)] = std::move(row);
    }
    return result;
}

Json encode(const DiscoveryLimits& value)
{
    return {{"bytes", hex_quantity(value.bytes)}, {"instructions", hex_quantity(value.instructions)},
            {"blocks", hex_quantity(value.blocks)}, {"edges", hex_quantity(value.edges)}, {"queue", hex_quantity(value.queue)},
            {"table_entries", hex_quantity(value.table_entries)}, {"tables", hex_quantity(value.tables)},
            {"results", hex_quantity(value.results)}, {"proof_steps", hex_quantity(value.proof_steps)}};
}
Json encode(const DiscoverySpan& value)
{
    return {{"start_rva", encode(value.start)}, {"end_rva", hex_quantity(value.end)}};
}
Json encode(FunctionCollection value)
{
    return enum_name<FunctionCollection>(value, {
        {"executable", FunctionCollection::Executable}, {"alignment", FunctionCollection::Alignment},
        {"tables", FunctionCollection::Tables}, {"table_destinations", FunctionCollection::TableDestinations},
        {"edges", FunctionCollection::Edges}, {"exits", FunctionCollection::Exits},
        {"detached", FunctionCollection::Detached}, {"reused", FunctionCollection::Reused},
        {"frontier", FunctionCollection::Frontier}, {"diagnostics", FunctionCollection::Diagnostics}});
}
Json encode(const FunctionProposalInfo& value)
{
    const auto source = enum_name<FunctionSource>(value.source, {{"saved_view", FunctionSource::SavedView}, {"draft", FunctionSource::Draft}});
    return {{"proposal", value.handle.value}, {"source", source}, {"project_id", value.project_id},
            {"source_handle", value.source_handle}, {"source_generation", hex_quantity(value.source_generation)},
            {"base_digest", value.base_digest}, {"input_digest", value.input_digest}, {"image_sha256", value.image_sha256},
            {"entry_rva", encode(value.entry)}, {"primary", encode(value.primary)}, {"existing_owner", value.existing_owner},
            {"limits", encode(value.limits)}, {"complete", value.complete}, {"safe_layout", value.safe_layout},
            {"membership_ambiguous", value.membership_ambiguous}, {"limited", value.limited},
            {"analyzed_bytes", hex_quantity(value.analyzed_bytes)}, {"blocks", hex_quantity(value.blocks)},
            {"counts", {{"executable", hex_quantity(value.executable)}, {"alignment", hex_quantity(value.alignment)},
                        {"tables", hex_quantity(value.tables)}, {"table_destinations", hex_quantity(value.table_destinations)},
                        {"edges", hex_quantity(value.edges)}, {"exits", hex_quantity(value.exits)},
                        {"detached", hex_quantity(value.detached)}, {"reused", hex_quantity(value.reused)},
                        {"frontier", hex_quantity(value.frontier)}, {"diagnostics", hex_quantity(value.diagnostics)}}}};
}
Json encode(const FunctionEvidenceRow& row)
{
    return std::visit([](const auto& value) -> Json {
        using T = std::decay_t<decltype(value)>;
        if constexpr (std::is_same_v<T, DiscoverySpan>) return encode(value);
        else if constexpr (std::is_same_v<T, FunctionTableRow>) {
            return {{"index", hex_quantity(value.index)}, {"start_rva", encode(value.span.start)},
                    {"end_rva", hex_quantity(value.span.end)}, {"dispatch_rva", encode(value.dispatch)},
                    {"destination_count", hex_quantity(value.destinations)}, {"confirmed", value.confirmed}};
        } else if constexpr (std::is_same_v<T, FunctionTableDestinationRow>) {
            return {{"table_index", hex_quantity(value.table_index)}, {"destination_index", hex_quantity(value.destination_index)},
                    {"target_rva", encode(value.target)}};
        } else if constexpr (std::is_same_v<T, DiscoveryEdge>) {
            return {{"source_rva", encode(value.source)}, {"target_rva", encode(value.target)}, {"kind", name(value.kind)}};
        } else if constexpr (std::is_same_v<T, DiscoveryExit>) {
            return {{"source_rva", encode(value.source)}, {"target_rva", optional_record(value.target)}, {"kind", name(value.kind)}};
        } else if constexpr (std::is_same_v<T, FunctionRootRow>) return {{"target_rva", encode(value.target)}};
        else return {{"message", text(Json(value.message), "diagnostic")}};
    }, row);
}
Json encode(const FunctionEvidencePage& value)
{
    return codec_detail::page(value.total, value.offset, std::span<const FunctionEvidenceRow>{value.entries}, value.next_offset);
}

ExportOptions decode_export_options(const Json& value) {
    keys(value,{"mode","comparison_units","emissions","object_bytes","staging_bytes"});
    ExportOptions options;
    if(auto mode=optional_text(value,"mode");!mode.empty()) {
        if(mode=="physical") options.mode=ExportMode::Physical;
        else if(mode!="unfolded") fail("Export mode must be physical or unfolded");
    }
    const auto ids=[&](const char* key,std::vector<StableId>& result) {
        if(const auto* rows=member(value,key)) {
            if(!rows->is_array() || rows->size()>256) fail("Export selection must contain at most 256 IDs");
            std::set<StableId> seen;
            for(const auto& row:*rows) {
                auto id=text(row,key);
                if(id.empty() || !seen.insert(id).second) fail("Empty or duplicate export selector");
                result.push_back(std::move(id));
            }
        }
    };
    ids("comparison_units",options.comparison_units);ids("emissions",options.emissions);
    if(const auto* bytes=member(value,"object_bytes")) options.object_bytes=decode_quantity(*bytes,ExportOptions::object_ceiling);
    if(const auto* bytes=member(value,"staging_bytes")) options.staging_bytes=decode_quantity(*bytes,ExportOptions::staging_ceiling);
    if(!options.object_bytes || !options.staging_bytes) fail("Export limits must be positive");
    return options;
}
Json encode(const ExportOptions& options) {
    return {{"mode",options.mode==ExportMode::Physical?"physical":"unfolded"},
        {"comparison_units",options.comparison_units},{"emissions",options.emissions},
        {"object_bytes",hex_quantity(options.object_bytes)},{"staging_bytes",hex_quantity(options.staging_bytes)}};
}

FoldQuery decode_fold_query(const Json& value) {
    keys(value,{"id","group","member","unit","reference","text","status"});
    return {optional_text(value,"id"),optional_text(value,"group"),optional_text(value,"member"),
        optional_text(value,"unit"),optional_text(value,"reference"),optional_text(value,"text"),optional_text(value,"status")};
}
Json encode(const FoldRecord& value) {
    return std::visit([](const auto& record){return encode(record);},value);
}

Json encode(Rva value) { return hex_quantity(value.value); }
Json encode(const FoldGroup& v) {
    Json result = {{"id",v.id}};
    result["body"] = packed(v.body_symbol_id);
    result["contribution"] = packed(v.contribution_id);
    result["start"] = packed(v.start);
    result["size"] = packed(v.size);
    result["evidence"] = packed(v.evidence_id);
    result["provenance"] = packed(v.provenance);
    result["verification_digest"] = v.verification_digest;
    return result;
}
Json encode(const FoldMember& v) {
    Json result = {{"id",v.id}};
    result["group"] = packed(v.group_id);
    result["declaration_key"] = packed(v.declaration_key);
    result["name"] = packed(v.name);
    result["scope"] = packed(v.scope);
    result["binding"] = packed(v.binding);
    result["size"] = packed(v.size);
    result["name_evidence"] = packed(v.name_evidence);
    result["declaration"] = packed(v.declaration);
    result["evidence"] = packed(v.evidence_id);
    result["provenance"] = packed(v.provenance);
    return result;
}
Json encode(const ComparisonUnit& v) {
    Json result = {{"id",v.id}};
    result["module"] = packed(v.module_id);
    result["name"] = packed(v.name);
    result["object_path"] = packed(v.object_path);
    result["translation_unit"] = packed(v.translation_unit);
    result["source_view"] = packed(v.source_view);
    result["provenance"] = packed(v.provenance);
    return result;
}
Json encode(const FoldEmission& v) {
    Json result = {{"id",v.id}};
    result["member"] = packed(v.member_id);
    result["unit"] = packed(v.unit_id);
    result["source_view"] = packed(v.source_view);
    result["enabled"] = packed(v.enabled);
    result["required"] = packed(v.required);
    result["provenance"] = packed(v.provenance);
    return result;
}
Json encode(const FoldReferenceChoice& v) {
    Json result = {{"id",v.id}};
    result["reference"] = packed(v.reference_id);
    result["unit"] = packed(v.unit_id);
    result["context"] = packed(v.context);
    result["source"] = packed(v.source_id);
    result["target_member"] = packed(v.target_member_id);
    result["evidence"] = packed(v.evidence_id);
    result["provenance"] = packed(v.provenance);
    return result;
}

Json encode(const ProjectImage& value)
{
    return {{"id", value.id}, {"name", value.name}, {"sha256", value.sha256},
            {"image_base", hex_quantity(value.image_base)}, {"image_size", hex_quantity(value.image_size)}};
}
Json encode(const Module& value)
{
    Json out{{"id", value.id}, {"name", value.name}, {"object_path", value.object_path}, {"file", value.file}};
    if (value.origin != ModuleOrigin::Object) out["origin"] = module_origin_name(value.origin);
    return out;
}
Json encode(const ModuleSummary& value)
{
    return {{"id", value.id}, {"name", value.name}, {"object_path", value.object_path}, {"file", value.file},
            {"allocation_count", hex_quantity(value.allocation_count)}, {"allocated_bytes", hex_quantity(value.allocated_bytes)},
            {"allocated_bytes_overflow", value.allocated_bytes_overflow}, {"first_address", optional_record(value.first_address)},
            {"address_space", "rva"}};
}
Json encode(const LogicalSection& value)
{
    return {{"id", value.id}, {"name", value.name}, {"start", encode(value.start)},
            {"end", hex_quantity(value.end)}, {"address_space", "rva"}};
}
Json encode(const Contribution& value)
{
    Json result{{"id", value.id}, {"module", value.module_id}, {"section", value.section_id}, {"rva", encode(value.rva)},
            {"size", hex_quantity(value.size)}, {"kind", name(value.kind)}, {"alignment", optional_quantity(value.alignment)},
            {"comdat", value.comdat}, {"provenance", value.provenance}, {"address_space", "rva"}};
    // Few allocations are COMMON; the others leave the key out.
    if (value.common) result["common"] = true;
    return result;
}
Json encode(const ProjectSymbol& value)
{
    Json result{{"id", value.id}, {"name", value.name}, {"display_name", value.display_name}, {"contribution", value.contribution_id},
            {"rva", optional_record(value.rva)}, {"lead", value.lead}, {"absolute_value", optional_quantity(value.absolute_value)}, {"binding", name(value.binding)}, {"kind", name(value.kind)},
            {"size", optional_quantity(value.size)}, {"type", value.type_id}, {"catalog", value.catalog_id},
            {"provenance", value.provenance}, {"address_space", "rva"}};
    // Only an absolute symbol can have a defining module; other symbols leave the key out.
    if (!value.absolute_module_id.empty()) result["module"] = value.absolute_module_id;
    return result;
}
Json encode(const OpaqueType& value)
{
    return {{"id", value.id}, {"name", value.name}, {"size", optional_quantity(value.size)},
            {"alignment", optional_quantity(value.alignment)}, {"bundle", value.bundle}, {"kind", "opaque"}};
}
Json encode(const ProjectReference& value)
{
    Json result{{"id", value.id}, {"contribution", value.contribution_id}, {"source", encode(value.source)},
            {"kind", name(value.kind)}, {"target", value.target_id}, {"addend", std::to_string(value.addend)},
            {"observed_target", optional_record(value.observed_target)}, {"observed_absolute_value", optional_quantity(value.observed_absolute_value)}, {"state", name(value.state)},
            {"provenance", value.provenance}, {"file", value.file}, {"line", hex_quantity(value.line)}, {"address_space", "rva"}};
    if (!value.alias_id.empty()) result["alias"] = value.alias_id;
    return result;
}
Json encode(const Diagnostic& value)
{
    return {{"severity", name(value.severity)}, {"code", value.code}, {"entity", value.entity_id},
            {"module", value.module_id}, {"message", value.message}};
}
Json encode(const MetadataRecord& value)
{
    return checked([&] {
        const auto& schema = metadata_schema(value.kind);
        for (const auto& [key, cell] : value.fields) {
            if (std::ranges::find(schema.header, key) == schema.header.end()) fail("Cannot encode an unknown metadata field");
            validate_metadata_text(cell);
        }
        return Json{{"family", schema.family}, {"id", value.id}, {"fields", value.fields},
                    {"path", value.path}, {"row", hex_quantity(value.row)}};
    });
}
Json encode(const ListingReferenceInfo& value)
{
    return {{"reference", encode(value.reference)}, {"target_name", value.target_name},
            {"intended_target", optional_record(value.intended_target)}, {"target_overflow", value.target_overflow},
            {"anchor", optional_record(value.anchor)}, {"absolute_anchor", optional_quantity(value.absolute_anchor)},
            {"absolute_intended", optional_quantity(value.absolute_intended)}, {"target_outside_image", value.target_outside_image},
            {"source_module", value.source_module_id}, {"target_contribution", value.target_contribution_id},
            {"target_module", value.target_module_id}, {"source_owner_missing", value.source_owner_missing},
            {"source_field_outside_owner", value.source_field_outside_owner}, {"source_ownership_overlap", value.source_ownership_overlap}};
}
Json encode(const ListingReferenceCounts& value)
{
    return {{"relocations", hex_quantity(value.relocations)}, {"no_target", hex_quantity(value.no_target)},
            {"struck_out", hex_quantity(value.struck_out)}, {"undecided", hex_quantity(value.undecided)}};
}
Json encode(const ListingContributionInfo& value)
{
    return {{"contribution", encode(value.contribution)}, {"module", encode(value.module)}, {"section", encode(value.section)},
            {"end", hex_quantity(value.end)}, {"symbol_count", hex_quantity(value.symbol_count)},
            {"overlapping_contribution_count", hex_quantity(value.overlapping_contribution_count)},
            {"incoming", encode(value.incoming)}, {"outgoing", encode(value.outgoing)}, {"touching", encode(value.touching)},
            {"image_attached", value.image_attached}, {"file_offset", optional_quantity(value.file_offset)},
            {"file_backed_bytes", hex_quantity(value.file_backed_bytes)}, {"virtual_zero_fill_bytes", hex_quantity(value.virtual_zero_fill_bytes)},
            {"unbacked_bytes", hex_quantity(value.unbacked_bytes)}, {"outside_image_bytes", hex_quantity(value.outside_image_bytes)}};
}
Json encode(const ReferenceInspection& value)
{
    return {{"facts", encode(value.facts)}, {"original_field", optional_quantity(value.original_field)},
            {"image_target", optional_record(value.image_target)}, {"absolute_image_target", optional_quantity(value.absolute_image_target)},
            {"source_offset", value.source_offset ? Json(std::to_string(*value.source_offset)) : Json(nullptr)},
            {"source_label", value.source_label}, {"provenance_label", value.provenance_label}, {"rebind_problem", value.rebind_problem}};
}
Json encode(const SymbolInspection& value)
{
    return {{"symbol", encode(value.symbol)}, {"owner", optional_record(value.owner)}, {"type", optional_record(value.type)},
            {"bound_references", hex_quantity(value.bound_references)},
            {"foreign_accepted_references", hex_quantity(value.foreign_accepted_references)}};
}
Json encode(const ContributionInspection& value)
{
    return {{"facts", encode(value.facts)}, {"next", optional_record(value.next)}, {"mergeable", value.mergeable}};
}
Json encode(const OperationEffect& value)
{
    return {{"created_ids", value.created_ids}, {"decided_references", hex_quantity(value.decided_references)}};
}
Json encode(const OperationResult& value)
{
    return {{"changed", value.changed}, {"effects", records(value.effects)}};
}
Json encode(const DefineDescriptor& value)
{
    Json result = {{"kind", name(value.kind)}, {"binding", name(value.binding)}, {"start", encode(value.start)},
                   {"end", hex_quantity(value.end)}, {"module", value.module_id}, {"section", value.section_id},
                   {"name", value.name}, {"storage", name(value.storage)}, {"size", optional_quantity(value.size)},
                   {"deliberate", value.deliberate}, {"address_space", "rva"}};
    (void)decode_definition(result, ProjectImage{}, AddressSpace::Rva);
    return result;
}
Json encode(const DefineResult& value)
{
    return {{"changed", value.changed}, {"contribution_id", value.contribution_id}, {"symbol_id", value.symbol_id}};
}
Json encode(const ListingLabel& value)
{
    return {{"id", value.id}, {"name", value.name}, {"rva", encode(value.rva)}};
}
Json encode(const ListingInstructionTarget& value)
{
    return {{"va", hex_quantity(value.va)}, {"rva", optional_record(value.rva)},
            {"operand_index", hex_quantity(value.operand_index)}, {"field_offset", optional_quantity(value.field_offset)},
            {"field_size", hex_quantity(value.field_size)}, {"relative", value.relative}};
}
Json encode(const ListingRow& value)
{
    return {{"start", encode(value.start)}, {"end", hex_quantity(value.end)}, {"kind", name(value.kind)},
            {"backing", name(value.backing)}, {"file_offset", optional_quantity(value.file_offset)},
            {"bytes", byte_string(value.bytes)}, {"text", value.text}, {"preview", value.preview}, {"labels", records(value.labels)},
            {"owner_ids", value.owner_ids}, {"reference_ids", value.reference_ids},
            {"instruction_targets", records(value.instruction_targets)}, {"notes", value.notes},
            {"label_count", hex_quantity(value.label_count)}, {"owner_count", hex_quantity(value.owner_count)},
            {"reference_count", hex_quantity(value.reference_count)}, {"annotations_truncated", value.annotations_truncated},
            {"relocation_field", value.relocation_field}, {"tentative", value.tentative}, {"address_space", "rva"}};
}
Json encode(const ListingSweep& value)
{
    return {{"start", encode(value.start)}, {"end", hex_quantity(value.end)},
            {"instructions", hex_quantity(value.instructions)}, {"reason", name(value.reason)}, {"address_space", "rva"}};
}
Json encode(const ListingPage& value, std::optional<std::string_view> continuation_id)
{
    if (value.rows.size() > catalog_page_limit) fail("Listing output exceeds the page limit");
    Json continuation = nullptr;
    if (continuation_id) {
        if (!value.continuation) fail("A continuation ID requires a continuation from the service");
        const auto id = text(Json(std::string(*continuation_id)), "continuation ID");
        if (id.empty()) fail("Continuation ID must be nonempty");
        continuation = id;
    }
    return {{"requested", encode(value.requested)}, {"generation", hex_quantity(value.generation)},
            {"rows", records(value.rows)}, {"continuation", continuation}, {"has_continuation", value.continuation.has_value()},
            {"previous", optional_record(value.previous)}, {"pending", value.pending}, {"at_end", value.at_end},
            {"decoded_bytes", hex_quantity(value.decoded_bytes)}, {"address_space", "rva"}};
}

} // namespace diffzilla::rpc
