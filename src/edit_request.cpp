#include "diffzilla/edit.hpp"
#include "diffzilla/operations.hpp"
#include "diffzilla/relocation_conversion.hpp"

#include "json.hpp"
#include "toml.hpp"

#include <fstream>
#include <limits>
#include <map>
#include <set>
#include <unordered_set>

namespace diffzilla {
namespace {

[[noreturn]] void fail(std::string_view message)
{
    throw ValidationError("edit request: " + std::string(message));
}

bool legacy_strike_outs(const Project& project, std::span<const Operation> operations)
{
    std::unordered_set<std::string_view> requested;
    for (const auto& operation : operations) {
        const auto* decision = std::get_if<DecideOperation>(&operation.data());
        if (!decision || decision->state != ReferenceState::Rejected) return false;
        const auto& filter = decision->filter;
        if (filter.ids.empty() || filter.unbound_only || !filter.module_id.empty()
            || !filter.contribution_id.empty() || !filter.target_id.empty() || filter.kind
            || filter.begin || filter.end) return false;
        for (const auto& id : filter.ids) requested.insert(id);
    }
    for (const auto& reference : project.references) {
        if (!requested.contains(reference.id)) continue;
        if (reference.state != ReferenceState::Unresolved) return false;
        requested.erase(reference.id);
    }
    return requested.empty();
}

std::string text_value(const toml::node& node, std::string_view key)
{
    const auto* value = node.as_string();
    if (!value) fail(std::string(key) + " must be a string");
    const auto& text = value->get();
    if (text.find_first_of("\r\n\0", 0, 3) != text.npos || text.find("\xef\xbb\xbf") != text.npos)
        fail(std::string(key) + " must be single-line UTF-8 text without NUL or BOM");
    return text;
}

std::string required_text(const toml::table& table, std::string_view key, bool allow_empty = false)
{
    const auto* node = table.get(key);
    if (!node) fail("missing " + std::string(key));
    auto value = text_value(*node, key);
    if (!allow_empty && value.empty()) fail(std::string(key) + " must be nonempty");
    return value;
}

const toml::node& required_node(const toml::table& table, std::string_view key)
{
    const auto* node = table.get(key);
    if (!node) fail("missing " + std::string(key));
    return *node;
}

std::string optional_text(const toml::table& table, std::string_view key)
{
    const auto* node = table.get(key);
    return node ? text_value(*node, key) : std::string{};
}

std::int64_t integer_value(const toml::node& node, std::string_view key)
{
    const auto* value = node.as_integer();
    if (!value) fail(std::string(key) + " must be a TOML integer");
    return value->get();
}

std::uint64_t unsigned_value(const toml::node& node, std::string_view key)
{
    const auto value = integer_value(node, key);
    if (value < 0) fail(std::string(key) + " must be nonnegative");
    return static_cast<std::uint64_t>(value);
}

std::uint32_t value32(const toml::node& node, std::string_view key)
{
    const auto value = unsigned_value(node, key);
    if (value > std::numeric_limits<std::uint32_t>::max()) fail(std::string(key) + " exceeds 32 bits");
    return static_cast<std::uint32_t>(value);
}

Rva rva_value(const toml::node& node, std::string_view key) { return Rva{value32(node, key)}; }

std::int64_t addend_value(const toml::node& node, std::string_view key)
{
    const auto value = integer_value(node, key);
    if (value < std::numeric_limits<std::int32_t>::min() || value > std::numeric_limits<std::int32_t>::max())
        fail("addend exceeds signed 32 bits");
    return value;
}

bool boolean_value(const toml::node& node, std::string_view key)
{
    const auto* value = node.as_boolean();
    if (!value) fail(std::string(key) + " must be a boolean");
    return value->get();
}

bool true_flag(const toml::table& table, std::string_view key)
{
    const auto* node = table.get(key);
    if (!node) return false;
    if (!boolean_value(*node, key)) fail(std::string(key) + " must be true when present");
    return true;
}

template<class T>
T enum_value(const toml::node& node, std::string_view key,
             std::initializer_list<std::pair<std::string_view, T>> choices)
{
    const auto value = text_value(node, key);
    for (const auto& [name, result] : choices) if (value == name) return result;
    fail("unsupported " + std::string(key) + ": " + value);
}

NameEvidence read_NameEvidence(const toml::node& n, std::string_view key) { return enum_value<NameEvidence>(n, key, {{"documented",NameEvidence::Documented},{"inferred",NameEvidence::Inferred},{"compiler_generated",NameEvidence::CompilerGenerated},{"unknown",NameEvidence::Unknown}}); }
DeclarationStatus read_DeclarationStatus(const toml::node& n, std::string_view key) { return enum_value<DeclarationStatus>(n, key, {{"provisional",DeclarationStatus::Provisional},{"reviewed",DeclarationStatus::Reviewed},{"verified",DeclarationStatus::Verified}}); }
FoldSourceContext read_FoldSourceContext(const toml::node& n, std::string_view key) { return enum_value<FoldSourceContext>(n, key, {{"canonical",FoldSourceContext::Canonical},{"member",FoldSourceContext::Member},{"emission",FoldSourceContext::Emission}}); }

void keys(const toml::table& table, const std::set<std::string>& allowed)
{
    for (const auto& [key, node] : table) {
        (void)node;
        if (!allowed.contains(std::string(key.str()))) fail("unknown field: " + std::string(key.str()));
    }
}

void required_fields(const toml::table& table, std::initializer_list<std::string_view> fields)
{
    if (!table.contains("add")) return;
    for (auto field : fields) if (!table.contains(field)) fail("add requires " + std::string(field));
}

template<class Patch> struct Fields {
    const toml::table& table;
    Patch patch;
    std::set<std::string> allowed{"op", "id", "add", "remove", "clear"};
    std::set<std::string> clearable;

    explicit Fields(const toml::table& input) : table(input) {}

    template<class Value, class Reader>
    void field(std::string_view key, std::optional<Value> Patch::* member, Reader reader)
    {
        allowed.emplace(key);
        if (const auto* node = table.get(key)) patch.*member = reader(*node, key);
    }

    template<class Value, class Reader>
    void optional(std::string_view key, OptionalPatch<Value> Patch::* member, Reader reader)
    {
        allowed.emplace(key);
        clearable.emplace(key);
        if (const auto* node = table.get(key)) patch.*member = reader(*node, key);
        if (const auto* node = table.get("clear")) {
            if (const auto* values = node->as_array()) {
                for (const auto& value : *values)
                    if (text_value(value, "clear item") == key) patch.*member = ClearField{};
            }
        }
    }

    template<class Op> Operation finish()
    {
        Op operation;
        if constexpr (std::is_same_v<Op, FoldGroupOperation> || std::is_same_v<Op, FoldMemberOperation> || std::is_same_v<Op, ComparisonUnitOperation> || std::is_same_v<Op, FoldEmissionOperation> || std::is_same_v<Op, FoldReferenceChoiceOperation>) operation.id = optional_text(table, "id");
        else operation.id = required_text(table, "id");
        const bool add = true_flag(table, "add"), remove = true_flag(table, "remove");
        if (add && remove) fail("add and remove are mutually exclusive");
        keys(table, remove ? std::set<std::string>{"op", "id", "remove"} : allowed);
        operation.mode = add ? EditMode::Add : remove ? EditMode::Remove : EditMode::Update;
        if constexpr (std::is_same_v<Op, ContributionOperation>) operation.deliberate = true_flag(table, "deliberate");
        if (const auto* node = table.get("clear")) {
            const auto* values = node->as_array();
            if (!values) fail("clear must be an array of field names");
            std::set<std::string> seen;
            for (const auto& value : *values) {
                const auto key = text_value(value, "clear item");
                if (!clearable.contains(key)) fail("field cannot be cleared: " + key);
                if (!seen.insert(key).second) fail("duplicate clear field: " + key);
                if (table.contains(key)) fail("field is both set and cleared: " + key);
            }
        }
        operation.patch = std::move(patch);
        return operation;
    }
};

Operation rebind_operation(const toml::table& table)
{
    keys(table, {"op", "id", "to"});
    return RebindOperation{required_text(table, "id"), required_text(table, "to")};
}

Operation decide_operation(const toml::table& table)
{
    keys(table, {"op", "state", "id", "module", "contribution", "kind", "target", "start", "end", "unbound_only"});
    if (optional_text(table, "state") == "unresolved") fail("Undecided is no longer a state. Restore the relocation or strike it out.");
    const auto state = enum_value<ReferenceState>(required_node(table, "state"), "state",
        {{"accepted", ReferenceState::Accepted}, {"unresolved", ReferenceState::Unresolved},
         {"rejected", ReferenceState::Rejected}});
    ReferenceFilter filter;
    filter.unbound_only = true_flag(table, "unbound_only");
    if (const auto* node = table.get("id")) {
        if (const auto* values = node->as_array()) {
            for (const auto& value : *values) filter.ids.push_back(text_value(value, "id"));
            if (filter.ids.empty()) fail("id must identify at least one relocation");
        } else filter.ids.push_back(text_value(*node, "id"));
    }
    filter.module_id = optional_text(table, "module");
    filter.contribution_id = optional_text(table, "contribution");
    filter.target_id = optional_text(table, "target");
    if (const auto* node = table.get("kind")) {
        filter.kind = enum_value<RelocationKind>(*node, "kind",
            {{"dir32", RelocationKind::Dir32}, {"rel32", RelocationKind::Rel32}});
    }
    if (const auto* node = table.get("start")) filter.begin = rva_value(*node, "start");
    if (const auto* node = table.get("end")) filter.end = unsigned_value(*node, "end");
    const bool selected = !filter.module_id.empty() || !filter.contribution_id.empty()
        || !filter.target_id.empty() || filter.kind || filter.begin || filter.end != 0;
    if (filter.ids.empty() && !filter.unbound_only) fail("List relocation IDs, or use unbound_only for relocations without a target.");
    if (!filter.ids.empty() && (selected || filter.unbound_only)) fail("decide takes either an id or a filter");
    if (filter.begin.has_value() != (filter.end != 0)) fail("decide by address needs both start and end");
    return DecideOperation{std::move(filter), state};
}

Operation split_operation(const toml::table& table)
{
    keys(table, {"op", "id", "at", "tail", "section", "deliberate"});
    SplitRequest request;
    request.contribution_id = required_text(table, "id");
    request.at = rva_value(required_node(table, "at"), "at");
    request.tail_id = optional_text(table, "tail");
    request.section_id = optional_text(table, "section");
    return SplitOperation{std::move(request), true_flag(table, "deliberate")};
}

Operation section_split_operation(const toml::table& table)
{
    keys(table, {"op", "id", "at", "tail", "name", "deliberate"});
    SectionSplitRequest request;
    request.section_id = required_text(table, "id");
    request.at = rva_value(required_node(table, "at"), "at");
    request.tail_id = optional_text(table, "tail");
    request.name = optional_text(table, "name");
    return SectionSplitOperation{std::move(request), true_flag(table, "deliberate")};
}

Operation merge_operation(const toml::table& table)
{
    keys(table, {"op", "id", "with"});
    return MergeOperation{required_text(table, "id"), required_text(table, "with")};
}

Operation resize_operation(const toml::table& table)
{
    keys(table, {"op", "id", "start", "end", "deliberate"});
    ResizeOperation operation;
    operation.id = required_text(table, "id");
    if (const auto* node = table.get("start")) operation.start = rva_value(*node, "start");
    if (const auto* node = table.get("end")) operation.end = unsigned_value(*node, "end");
    if (!operation.start && !operation.end) fail("resize requires start or end");
    operation.deliberate = true_flag(table, "deliberate");
    return operation;
}

Operation parse_operation(const toml::table& table)
{
    const auto op = required_text(table, "op");
    if (op == "claim") {
        Fields<ClaimPatch> fields(table);
        fields.field("section", &ClaimPatch::section, text_value);
        fields.field("start", &ClaimPatch::start, rva_value);
        fields.field("end", &ClaimPatch::end, unsigned_value);
        fields.field("owner", &ClaimPatch::owner, text_value);
        fields.field("candidate_owner", &ClaimPatch::candidate_owner, text_value);
        fields.field("content", &ClaimPatch::content, [](const auto& n, auto key) {
            return parse_claim_content(text_value(n, key));
        });
        fields.field("reason", &ClaimPatch::reason, text_value);
        fields.field("replica_group", &ClaimPatch::replica_group, text_value);
        fields.field("replica_slot", &ClaimPatch::replica_slot, text_value);
        required_fields(table, {"section", "start", "end", "content", "reason"});
        return fields.finish<ClaimOperation>();
    }
    if (op == "claim-group") {
        Fields<ClaimGroupPatch> fields(table);
        fields.field("label", &ClaimGroupPatch::label, text_value);
        fields.field("expected_copies", &ClaimGroupPatch::expected_copies, unsigned_value);
        fields.field("former_group", &ClaimGroupPatch::former_group, text_value);
        required_fields(table, {"label", "expected_copies"});
        return fields.finish<ClaimGroupOperation>();
    }
    if (op == "grade") {
        const bool clear = true_flag(table, "clear");
        keys(table, clear ? std::set<std::string>{"op", "subject_kind", "subject", "axis", "clear"}
            : std::set<std::string>{"op", "subject_kind", "subject", "axis", "set", "grade", "basis",
                "asserted_owner", "asserted_name", "start", "end", "witness_kind", "witness_key"});
        GradeOperation result;
        result.subject_kind = parse_grade_subject(required_text(table, "subject_kind"));
        result.subject = required_text(table, "subject");
        result.axis = parse_grade_axis(required_text(table, "axis"));
        if (!clear) {
            (void)true_flag(table, "set");
            result.grade = parse_evidence_grade(required_text(table, "grade"));
            result.basis = required_text(table, "basis");
            if (table.contains("asserted_owner")) result.asserted_owner = optional_text(table, "asserted_owner");
            if (table.contains("asserted_name")) result.asserted_name = optional_text(table, "asserted_name");
            if (const auto* start = table.get("start")) result.start = value32(*start, "start");
            if (const auto* end = table.get("end")) result.end = unsigned_value(*end, "end");
            result.witness_kind = optional_text(table, "witness_kind");
            result.witness_key = optional_text(table, "witness_key");
        }
        return result;
    }
    if (op == "split-claim") {
        keys(table, {"op", "id", "ranges", "residual_ids"});
        SplitClaimOperation result;
        result.id = required_text(table, "id");
        const auto* ranges = required_node(table, "ranges").as_array();
        if (!ranges || ranges->empty()) fail("split-claim ranges must be a nonempty array of tables");
        for (const auto& item : *ranges) {
            const auto* range = item.as_table();
            if (!range) fail("split-claim range must be a table");
            keys(*range, {"start", "end", "symbol"});
            result.ranges.push_back({rva_value(required_node(*range, "start"), "start"),
                unsigned_value(required_node(*range, "end"), "end"), required_text(*range, "symbol")});
        }
        if (const auto* node = table.get("residual_ids")) {
            const auto* list = node->as_array();
            if (!list) fail("residual_ids must be an array of IDs");
            for (const auto& id : *list) result.residual_ids.push_back(text_value(id, "residual ID"));
        }
        return result;
    }
    if (op == "fold-verify") { keys(table, {"op","id","expected_digest"}); return FoldVerifyOperation{required_text(table,"id"),required_text(table,"expected_digest")}; }
    if (op == "fold-group") {
        required_fields(table, {"body","contribution","start","size","evidence","provenance"});
        Fields<FoldGroupPatch> fields(table);
        fields.field("body", &FoldGroupPatch::body_symbol_id, text_value);
        fields.field("contribution", &FoldGroupPatch::contribution_id, text_value);
        fields.field("start", &FoldGroupPatch::start, rva_value);
        fields.field("size", &FoldGroupPatch::size, unsigned_value);
        fields.field("evidence", &FoldGroupPatch::evidence_id, text_value);
        fields.field("provenance", &FoldGroupPatch::provenance, text_value);
        return fields.finish<FoldGroupOperation>();
    }
    if (op == "fold-member") {
        required_fields(table, {"group","declaration_key","name","binding","size","name_evidence","declaration","provenance"});
        Fields<FoldMemberPatch> fields(table);
        fields.field("group", &FoldMemberPatch::group_id, text_value);
        fields.field("declaration_key", &FoldMemberPatch::declaration_key, text_value);
        fields.field("name", &FoldMemberPatch::name, text_value);
        fields.field("scope", &FoldMemberPatch::scope, text_value);
        fields.field("binding", &FoldMemberPatch::binding, [](const auto& n, auto k) { return enum_value<SymbolBinding>(n,k,{{"local",SymbolBinding::Local},{"external",SymbolBinding::External}}); });
        fields.field("size", &FoldMemberPatch::size, unsigned_value);
        fields.field("name_evidence", &FoldMemberPatch::name_evidence, read_NameEvidence);
        fields.field("declaration", &FoldMemberPatch::declaration, read_DeclarationStatus);
        fields.field("evidence", &FoldMemberPatch::evidence_id, text_value);
        fields.field("provenance", &FoldMemberPatch::provenance, text_value);
        return fields.finish<FoldMemberOperation>();
    }
    if (op == "comparison-unit") {
        required_fields(table, {"module","name","object_path","provenance"});
        Fields<ComparisonUnitPatch> fields(table);
        fields.field("module", &ComparisonUnitPatch::module_id, text_value);
        fields.field("name", &ComparisonUnitPatch::name, text_value);
        fields.field("object_path", &ComparisonUnitPatch::object_path, text_value);
        fields.field("translation_unit", &ComparisonUnitPatch::translation_unit, text_value);
        fields.field("source_view", &ComparisonUnitPatch::source_view, text_value);
        fields.field("provenance", &ComparisonUnitPatch::provenance, text_value);
        return fields.finish<ComparisonUnitOperation>();
    }
    if (op == "fold-emission") {
        required_fields(table, {"member","unit","provenance"});
        Fields<FoldEmissionPatch> fields(table);
        fields.field("member", &FoldEmissionPatch::member_id, text_value);
        fields.field("unit", &FoldEmissionPatch::unit_id, text_value);
        fields.field("source_view", &FoldEmissionPatch::source_view, text_value);
        fields.field("enabled", &FoldEmissionPatch::enabled, boolean_value);
        fields.field("required", &FoldEmissionPatch::required, boolean_value);
        fields.field("provenance", &FoldEmissionPatch::provenance, text_value);
        return fields.finish<FoldEmissionOperation>();
    }
    if (op == "fold-choice") {
        required_fields(table, {"reference","unit","context","target_member","evidence","provenance"});
        Fields<FoldReferenceChoicePatch> fields(table);
        fields.field("reference", &FoldReferenceChoicePatch::reference_id, text_value);
        fields.field("unit", &FoldReferenceChoicePatch::unit_id, text_value);
        fields.field("context", &FoldReferenceChoicePatch::context, read_FoldSourceContext);
        fields.field("source", &FoldReferenceChoicePatch::source_id, text_value);
        fields.field("target_member", &FoldReferenceChoicePatch::target_member_id, text_value);
        fields.field("evidence", &FoldReferenceChoicePatch::evidence_id, text_value);
        fields.field("provenance", &FoldReferenceChoicePatch::provenance, text_value);
        return fields.finish<FoldReferenceChoiceOperation>();
    }
    if (op == "library-module") {
        // One reviewed evidence record; change it by removing and adding.
        const auto id = required_text(table, "id");
        if (true_flag(table, "remove")) {
            keys(table, {"op", "id", "remove"});
            return MetadataOperation{MetadataKind::Evidence, id, EditMode::Remove, {{"kind", "library-module-v1"}}};
        }
        keys(table, {"op", "id", "add", "module", "archive", "member", "provenance"});
        if (!true_flag(table, "add")) fail("library-module requires add = true or remove = true");
        const auto provenance = required_text(table, "provenance");
        const auto split = provenance.rfind(':');
        if (split == provenance.npos || split == 0 || split + 1 == provenance.size())
            fail("provenance must be SOURCE_ID:RECORD");
        nlohmann::json detail{{"version", 1},
                              {"archive", required_text(table, "archive")},
                              {"member", table.contains("member") ? required_text(table, "member") : std::string{}}};
        return MetadataOperation{MetadataKind::Evidence, id, EditMode::Add,
                                 {{"kind", "library-module-v1"},
                                  {"entity", required_text(table, "module")},
                                  {"source", provenance.substr(0, split)},
                                  {"record", provenance.substr(split + 1)},
                                  {"detail", detail.dump()}}};
    }
    if (op == "generated-role") {
        // One reviewed evidence record; change a role by removing and adding.
        const auto id = required_text(table, "id");
        if (true_flag(table, "remove")) {
            keys(table, {"op", "id", "remove"});
            return MetadataOperation{MetadataKind::Evidence, id, EditMode::Remove, {{"kind", "generated-role-v1"}}};
        }
        keys(table, {"op", "id", "add", "symbol", "role", "owner", "provenance"});
        if (!true_flag(table, "add")) fail("generated-role requires add = true or remove = true");
        const auto provenance = required_text(table, "provenance");
        const auto split = provenance.rfind(':');
        if (split == provenance.npos || split == 0 || split + 1 == provenance.size())
            fail("provenance must be SOURCE_ID:RECORD");
        nlohmann::json detail{{"version", 1},
                              {"role", required_text(table, "role")},
                              {"owner", table.contains("owner") ? required_text(table, "owner") : std::string{}}};
        return MetadataOperation{MetadataKind::Evidence, id, EditMode::Add,
                                 {{"kind", "generated-role-v1"},
                                  {"entity", required_text(table, "symbol")},
                                  {"source", provenance.substr(0, split)},
                                  {"record", provenance.substr(split + 1)},
                                  {"detail", detail.dump()}}};
    }
    if (op == "grouped-section") {
        // One reviewed evidence record; change a name by removing and adding.
        const auto id = required_text(table, "id");
        if (true_flag(table, "remove")) {
            keys(table, {"op", "id", "remove"});
            return MetadataOperation{MetadataKind::Evidence, id, EditMode::Remove, {{"kind", "grouped-section-v1"}}};
        }
        keys(table, {"op", "id", "add", "contribution", "name", "provenance"});
        if (!true_flag(table, "add")) fail("grouped-section requires add = true or remove = true");
        const auto provenance = required_text(table, "provenance");
        const auto split = provenance.rfind(':');
        if (split == provenance.npos || split == 0 || split + 1 == provenance.size())
            fail("provenance must be SOURCE_ID:RECORD");
        nlohmann::json detail{{"version", 1}, {"name", required_text(table, "name")}};
        return MetadataOperation{MetadataKind::Evidence, id, EditMode::Add,
                                 {{"kind", "grouped-section-v1"},
                                  {"entity", required_text(table, "contribution")},
                                  {"source", provenance.substr(0, split)},
                                  {"record", provenance.substr(split + 1)},
                                  {"detail", detail.dump()}}};
    }
    if (op == "range") {
        // A historical range row: retire it or give it to another module. The rows are history, so no add and no split.
        const auto id = required_text(table, "id");
        keys(table, {"op", "id", "remove", "module"});
        const bool remove = true_flag(table, "remove");
        const auto* module = table.get("module");
        if (remove == (module != nullptr)) fail("range " + id + " needs exactly one of remove = true or module = \"MODULE_ID\"");
        if (remove) return MetadataOperation{MetadataKind::Range, id, EditMode::Remove, {}};
        auto target = text_value(*module, "module");
        if (target.empty()) fail("range " + id + ": module must be nonempty");
        return MetadataOperation{MetadataKind::Range, id, EditMode::Update, {{"module", std::move(target)}}};
    }
    if (op == "source") {
        // A provenance source that later records in the same request can cite.
        const auto id = required_text(table, "id");
        if (true_flag(table, "remove")) {
            keys(table, {"op", "id", "remove"});
            return MetadataOperation{MetadataKind::Source, id, EditMode::Remove, {}};
        }
        keys(table, {"op", "id", "add", "label", "sha256", "records"});
        if (!true_flag(table, "add")) fail("source requires add = true or remove = true");
        const auto* records = table.get("records");
        if (!records) fail("source requires records");
        return MetadataOperation{MetadataKind::Source, id, EditMode::Add,
                                 {{"label", required_text(table, "label")},
                                  {"sha256", required_text(table, "sha256")},
                                  {"records", std::to_string(unsigned_value(*records, "records"))}}};
    }
    if (op == "replicated-group" || op == "replicated-copy" || op == "replicated-role") {
        // Replicated mapping records: one group per definition, one copy per unit, and the roles that fill a copy.
        // They record how the image was combined; review and adoption stay separate steps.
        const auto kind = op == "replicated-group"  ? std::string("replicated-definition-v1")
                          : op == "replicated-copy" ? std::string("replicated-copy-v1")
                                                    : std::string("replicated-role-v1");
        const auto id = required_text(table, "id");
        if (true_flag(table, "remove")) {
            keys(table, {"op", "id", "remove"});
            return MetadataOperation{MetadataKind::Evidence, id, EditMode::Remove, {{"kind", kind}}};
        }
        std::string entity;
        nlohmann::json detail{{"version", 1}};
        if (op == "replicated-group") {
            keys(table, {"op", "id", "add", "home_symbol", "home", "linkage", "policy", "provenance"});
            entity = required_text(table, "home_symbol");
            detail["linkage"] = required_text(table, "linkage");
            detail["home"] = required_text(table, "home");
            detail["policy"] = required_text(table, "policy");
            detail["verification_digest"] = "";
        } else if (op == "replicated-copy") {
            keys(table, {"op", "id", "add", "group", "symbol", "unit_kind", "unit", "provenance"});
            entity = required_text(table, "symbol");
            detail["group"] = required_text(table, "group");
            detail["unit_kind"] = required_text(table, "unit_kind");
            detail["unit"] = required_text(table, "unit");
        } else {
            keys(table, {"op", "id", "add", "copy", "role", "entity", "entity_kind", "unit_kind", "unit", "parent",
                         "provenance"});
            entity = required_text(table, "entity");
            detail["copy"] = required_text(table, "copy");
            detail["role"] = required_text(table, "role");
            detail["entity_kind"] = required_text(table, "entity_kind");
            detail["unit_kind"] = required_text(table, "unit_kind");
            detail["unit"] = required_text(table, "unit");
            detail["parent"] = table.contains("parent") ? required_text(table, "parent", true) : std::string{};
        }
        if (!true_flag(table, "add")) fail(op + " requires add = true or remove = true");
        const auto provenance = required_text(table, "provenance");
        const auto split = provenance.rfind(':');
        if (split == provenance.npos || split == 0 || split + 1 == provenance.size())
            fail("provenance must be SOURCE_ID:RECORD");
        return MetadataOperation{MetadataKind::Evidence, id, EditMode::Add,
                                 {{"kind", kind},
                                  {"entity", entity},
                                  {"source", provenance.substr(0, split)},
                                  {"record", provenance.substr(split + 1)},
                                  {"detail", detail.dump()}}};
    }
    if (op == "weak-declaration" || op == "weak-reference") {
        // A unit's weak external with its default, and a reference that names it, as the compiler's object has them.
        // The canonical target and addend stay as they are; validation checks they reach the same address.
        const auto kind = op == "weak-declaration" ? std::string("weak-external-v1") : std::string("weak-reference-v1");
        const auto id = required_text(table, "id");
        if (true_flag(table, "remove")) {
            keys(table, {"op", "id", "remove"});
            return MetadataOperation{MetadataKind::Evidence, id, EditMode::Remove, {{"kind", kind}}};
        }
        std::string entity;
        nlohmann::json detail{{"version", 1}};
        if (op == "weak-declaration") {
            keys(table, {"op", "id", "add", "unit_kind", "unit", "name", "fallback", "fallback_kind", "search", "provenance"});
            entity = required_text(table, "fallback");
            detail["unit_kind"] = required_text(table, "unit_kind");
            detail["unit"] = required_text(table, "unit");
            detail["name"] = required_text(table, "name");
            detail["fallback_kind"] = required_text(table, "fallback_kind");
            detail["search"] = unsigned_value(required_node(table, "search"), "search");
        } else {
            keys(table, {"op", "id", "add", "reference", "declaration", "context", "source", "addend", "provenance"});
            entity = required_text(table, "reference");
            detail["declaration"] = required_text(table, "declaration");
            detail["context"] = required_text(table, "context");
            detail["source"] = optional_text(table, "source");
            detail["addend"] = addend_value(required_node(table, "addend"), "addend");
        }
        if (!true_flag(table, "add")) fail(op + " requires add = true or remove = true");
        const auto provenance = required_text(table, "provenance");
        const auto split = provenance.rfind(':');
        if (split == provenance.npos || split == 0 || split + 1 == provenance.size())
            fail("provenance must be SOURCE_ID:RECORD");
        return MetadataOperation{MetadataKind::Evidence, id, EditMode::Add,
                                 {{"kind", kind},
                                  {"entity", entity},
                                  {"source", provenance.substr(0, split)},
                                  {"record", provenance.substr(split + 1)},
                                  {"detail", detail.dump()}}};
    }
    if (op == "rebind") return rebind_operation(table);
    if (op == "decide") return decide_operation(table);
    if (op == "split") return split_operation(table);
    if (op == "split-section") return section_split_operation(table);
    if (op == "merge") return merge_operation(table);
    if (op == "resize") return resize_operation(table);
    if (op == "diagnostic") {
        keys(table, {"op", "remove", "code", "entity"});
        if (!true_flag(table, "remove")) fail("diagnostic supports only remove=true");
        return RemoveDiagnosticOperation{required_text(table, "code"), required_text(table, "entity", true)};
    }
    if (op == "symbol") {
        required_fields(table, {"name", "binding", "kind"});
        Fields<SymbolPatch> fields(table);
        fields.field("name", &SymbolPatch::name, text_value);
        fields.field("display_name", &SymbolPatch::display_name, text_value);
        fields.field("contribution", &SymbolPatch::contribution_id, text_value);
        fields.optional("rva", &SymbolPatch::rva, rva_value);
        fields.optional("absolute_value", &SymbolPatch::absolute_value, value32);
        fields.field("lead", &SymbolPatch::lead, value32);
        fields.field("module", &SymbolPatch::absolute_module_id, text_value);
        fields.field("binding", &SymbolPatch::binding, [](const auto& node, auto key) {
            return enum_value<SymbolBinding>(node, key, {{"local", SymbolBinding::Local}, {"external", SymbolBinding::External}});
        });
        fields.field("kind", &SymbolPatch::kind, [](const auto& node, auto key) {
            return enum_value<SymbolKind>(node, key, {{"function", SymbolKind::Function}, {"data", SymbolKind::Data}});
        });
        fields.optional("size", &SymbolPatch::size, unsigned_value);
        fields.field("type", &SymbolPatch::type_id, text_value);
        fields.field("catalog", &SymbolPatch::catalog_id, text_value);
        fields.field("provenance", &SymbolPatch::provenance, text_value);
        fields.allowed.emplace("grow");
        const bool grow = true_flag(table, "grow");
        auto operation = fields.finish<SymbolOperation>();
        if (!grow) return operation;
        auto symbol = std::get<SymbolOperation>(operation.data());
        if (symbol.mode != EditMode::Update || !std::holds_alternative<std::uint64_t>(symbol.patch.size))
            fail("grow needs a symbol update that sets size");
        if (!std::holds_alternative<std::monostate>(symbol.patch.rva) || symbol.patch.contribution_id || symbol.patch.lead)
            fail("grow cannot be combined with rva, contribution or lead");
        symbol.patch.grow = true;
        return symbol;
    }
    if (op == "contribution") {
        required_fields(table, {"module", "section", "rva", "size", "kind"});
        Fields<ContributionPatch> fields(table);
        fields.allowed.emplace("deliberate");
        fields.field("module", &ContributionPatch::module_id, text_value);
        fields.field("section", &ContributionPatch::section_id, text_value);
        fields.field("rva", &ContributionPatch::rva, rva_value);
        fields.field("size", &ContributionPatch::size, unsigned_value);
        fields.field("kind", &ContributionPatch::kind, [](const auto& node, auto key) {
            return enum_value<SectionKind>(node, key, {{"code", SectionKind::Code}, {"rodata", SectionKind::ReadOnlyData},
                {"data", SectionKind::Data}, {"bss", SectionKind::Bss}});
        });
        fields.optional("alignment", &ContributionPatch::alignment, value32);
        fields.field("comdat", &ContributionPatch::comdat, boolean_value);
        fields.field("common", &ContributionPatch::common, boolean_value);
        fields.field("provenance", &ContributionPatch::provenance, text_value);
        return fields.finish<ContributionOperation>();
    }
    if (op == "section") {
        required_fields(table, {"name", "start", "end"});
        Fields<SectionPatch> fields(table);
        fields.field("name", &SectionPatch::name, text_value);
        fields.field("start", &SectionPatch::start, rva_value);
        fields.field("end", &SectionPatch::end, unsigned_value);
        return fields.finish<SectionOperation>();
    }
    if (op == "module") {
        required_fields(table, {"name", "object_path"});
        Fields<ModulePatch> fields(table);
        fields.field("name", &ModulePatch::name, text_value);
        fields.field("object_path", &ModulePatch::object_path, text_value);
        fields.field("origin", &ModulePatch::origin, [](const toml::node& node, std::string_view key) {
            const auto named = parse_module_origin(text_value(node, key));
            if (!named) fail("unknown module origin");
            return *named;
        });
        return fields.finish<ModuleOperation>();
    }
    if (op == "type") {
        Fields<TypePatch> fields(table);
        fields.allowed.emplace("kind");
        if (const auto* node = table.get("kind"); node && text_value(*node, "kind") != "opaque")
            fail("type kind must be opaque");
        fields.field("name", &TypePatch::name, text_value);
        fields.optional("size", &TypePatch::size, unsigned_value);
        fields.optional("alignment", &TypePatch::alignment, value32);
        fields.field("bundle", &TypePatch::bundle, text_value);
        return fields.finish<TypeOperation>();
    }
    if (op == "relocation") {
        required_fields(table, {"contribution", "source", "kind", "target", "addend", "state"});
        Fields<RelocationPatch> fields(table);
        fields.field("contribution", &RelocationPatch::contribution_id, text_value);
        fields.field("source", &RelocationPatch::source, rva_value);
        fields.field("kind", &RelocationPatch::kind, [](const auto& node, auto key) {
            return enum_value<RelocationKind>(node, key, {{"dir32", RelocationKind::Dir32}, {"rel32", RelocationKind::Rel32}});
        });
        fields.field("target", &RelocationPatch::target_id, text_value);
        fields.field("addend", &RelocationPatch::addend, addend_value);
        fields.optional("observed_target", &RelocationPatch::observed_target, rva_value);
        fields.optional("observed_absolute_value", &RelocationPatch::observed_absolute_value, value32);
        fields.field("state", &RelocationPatch::state, [](const auto& node, auto key) {
            if (text_value(node, key) == "unresolved") fail("Undecided is no longer a state. Restore the relocation or strike it out.");
            return enum_value<ReferenceState>(node, key, {{"accepted", ReferenceState::Accepted},
                {"unresolved", ReferenceState::Unresolved}, {"rejected", ReferenceState::Rejected}});
        });
        fields.field("provenance", &RelocationPatch::provenance, text_value);
        fields.field("alias", &RelocationPatch::alias_id, text_value);
        return fields.finish<RelocationOperation>();
    }
    fail("unsupported operation: " + op);
}

std::string request_text(const std::filesystem::path& path)
{
    // A request grows with the edits in it, so its size is only a memory guard; a line stays a damaged-file guard.
    constexpr std::size_t file_limit = 256 * 1024 * 1024, line_limit = 64 * 1024;
    std::ifstream stream(path, std::ios::binary | std::ios::ate);
    if (!stream) fail("cannot open request file");
    const auto end = stream.tellg();
    if (end < 0) fail("cannot read request file");
    if (static_cast<std::uint64_t>(end) > file_limit) fail("file exceeds 256 MiB");
    stream.seekg(0);
    std::string text(static_cast<std::size_t>(end), '\0');
    stream.read(text.data(), static_cast<std::streamsize>(text.size()));
    if (stream.bad() || (stream.fail() && !stream.eof())) fail("cannot read request file");
    text.resize(static_cast<std::size_t>(stream.gcount()));
    if (text.find_first_of("\r\0", 0, 2) != text.npos || text.find("\xef\xbb\xbf") != text.npos)
        fail("request must use UTF-8 and LF without NUL or BOM");
    std::size_t start = 0;
    for (std::size_t index = 0; index <= text.size(); ++index) if (index == text.size() || text[index] == '\n') {
        if (index - start > line_limit) fail("line exceeds 64 KiB");
        start = index + 1;
    }
    return text;
}

// Range operations, checked in request order against the draft: the ID must be a range row that is still there,
// and a new module must exist at that point (or be added earlier in the request) and differ from the current one.
void check_range_operations(const Project& project, std::span<const Operation> operations)
{
    const auto is_range = [](const Operation& operation) {
        const auto* metadata = std::get_if<MetadataOperation>(&operation.data());
        return metadata && metadata->kind == MetadataKind::Range;
    };
    if (std::ranges::none_of(operations, is_range)) return;
    std::map<std::string, std::string, std::less<>> ranges;
    for (const auto& table : project.extra_tables) {
        if (metadata_kind(table.path) != MetadataKind::Range) continue;
        for (const auto& row : table.rows) if (row.size() > 1) ranges.emplace(row[0], row[1]);
    }
    std::set<std::string, std::less<>> modules;
    for (const auto& module : project.modules) modules.insert(module.id);
    for (const auto& operation : operations) {
        if (const auto* module = std::get_if<ModuleOperation>(&operation.data())) {
            if (module->mode == EditMode::Add) modules.insert(module->id);
            else if (module->mode == EditMode::Remove) modules.erase(module->id);
            continue;
        }
        if (!is_range(operation)) continue;
        const auto& range = std::get<MetadataOperation>(operation.data());
        const auto found = ranges.find(range.id);
        if (found == ranges.end()) fail("no historical range record has the ID " + range.id);
        if (range.mode == EditMode::Remove) { ranges.erase(found); continue; }
        const auto& target = range.fields.at("module");
        if (!modules.contains(target)) fail("range " + range.id + ": no module has the identity " + target);
        if (found->second == target) fail("range " + range.id + " already refers to module " + target + "; nothing to change");
        found->second = target;
    }
}

} // namespace

std::string apply_edit_request(ProjectEditor& editor, const std::filesystem::path& path,
                                const PeImage* image, const NativeTaskControl* control)
{
    const auto text = request_text(path);
    try {
        const auto table = toml::parse(text);
        keys(table, {"schema_version", "description", "base_digest", "edit"});
        const auto* version = table.get("schema_version");
        if (!version || integer_value(*version, "schema_version") != 1) fail("unsupported or missing schema_version");
        const auto description = required_text(table, "description");
        const auto base_digest = required_text(table, "base_digest");
        if (base_digest != editor.base().project().digest) fail("stale base_digest does not match the loaded snapshot");
        const auto* edits = table.get_as<toml::array>("edit");
        if (!edits || edits->empty()) fail("edit must be a nonempty array of tables");
        std::vector<Operation> operations;
        operations.reserve(edits->size());
        for (const auto& node : *edits) {
            const auto* operation = node.as_table();
            if (!operation) fail("edit entries must be tables");
            operations.push_back(parse_operation(*operation));
        }
        // An explicit strike-out can repair a legacy record that conversion
        // cannot make into a relocation because no allocation owns its field.
        if (!legacy_strike_outs(editor.draft(), operations)) require_converted_relocations(editor.draft());
        check_range_operations(editor.draft(), operations);
        (void)apply_operations(editor, operations, description, base_digest, image, control);
        return description;
    } catch (const toml::parse_error& error) {
        fail("invalid TOML or UTF-8: " + std::string(error.description()));
    }
}

} // namespace diffzilla
