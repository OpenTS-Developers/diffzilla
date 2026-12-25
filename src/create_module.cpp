#include "diffzilla/diff_object_settings.hpp"
#include "create_module.hpp"
#include "create_module_constants.hpp"
#include "compiler_fill.hpp"
#include "diffzilla/allocation.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/operations.hpp"
#include "diffzilla/replicated.hpp"
#include "diffzilla/query.hpp"
#include "diff_project.hpp"
#include "diff_scoring_settings.hpp"
#include "diff_image_store.hpp"
#include "code_layout.hpp"
#include "image_table_leads.hpp"
#include "project_read_access.hpp"
#include "diffzilla/relocation_conversion.hpp"
#include "sha256.hpp"
#include "name_mapping_guard.hpp"
#include "named_index.hpp"
#include "startup_name.hpp"
#include "diff_numbered_links.hpp"
#include "diffzilla/diff_literals.hpp"
#include <algorithm>
#include <array>
#include <cstdio>
#include <limits>
#include <numeric>
#include <atomic>
#include "portable_path.hpp"
#include "text_format.hpp"
#include <map>
#include <set>
#include <deque>
#include <unordered_map>
#include <unordered_set>

namespace diffzilla::diff {
namespace { thread_local std::uint64_t move_validation_work = 0; }
std::uint64_t owner_move_validation_work() noexcept { return move_validation_work; }
using Json = nlohmann::json;
namespace { std::atomic<std::size_t> live_plan_bytes{0}; thread_local std::optional<std::size_t> layout_rounds_for_testing; }
void set_create_module_layout_rounds_for_testing(std::optional<std::size_t> rounds) noexcept { layout_rounds_for_testing=rounds; }
std::size_t create_module_live_plan_bytes() noexcept { return live_plan_bytes.load(std::memory_order_relaxed); }
namespace {
// The live records, independent of the saved files, settings, and project path.
std::string records_digest(const ProjectReadView& p, const NativeTaskControl* control = nullptr,
                           detail::MappingRecordDigests* capture = nullptr,
                           const detail::MappingRecordDigests* previous = nullptr)
{
    detail::Sha256 digest;
    digest.update(detail::mapping_row_digest({p.id(),p.name(),p.image().id,p.image().name,p.image().sha256,p.image().image_base,p.image().image_size,p.toolchain(),p.schema_version(),p.required_features()}));
    detail::append_mapping_record_digests(digest, p, control, capture, previous);
    return digest.finish();
}
// records is records_digest(p), computed once by a caller that needs both.
std::string state_digest(const ProjectReadView& p, const std::string& records)
{
    // Loaded digests describe the saved base, including in an edited draft.
    // Hash the live records so any edit between preview and apply is fenced.
    const auto root=p.root().generic_u8string();
    return sha256(Json{records,p.digest(),p.diff_configuration().digest(),
        std::string(reinterpret_cast<const char*>(root.data()),root.size())}.dump(-1,' ',false,Json::error_handler_t::replace));
}
std::string state_digest(const ProjectReadView& p) { return state_digest(p, records_digest(p)); }
std::string id(std::string_view kind, std::string_view basis) { return "create-" + std::string(kind) + "-" + sha256(basis).substr(0,32); }
std::string path_text(const std::filesystem::path& path) { const auto s=path.generic_u8string(); return {reinterpret_cast<const char*>(s.data()),s.size()}; }
[[noreturn]] void refuse(const CreateModuleInput& object, std::string_view symbol, std::string_view why, std::string_view next)
{
    throw ValidationError(object.path + ": " + std::string(symbol) + " " + std::string(why) + ". " + std::string(next) + ".");
}
// A pointer in data that Create module does not store as a relocation: what the original's bytes are, what your
// object has there, and why.
struct NumberLeft {
    std::uint32_t offset = 0, source = 0, original_value = 0;
    // listed: the mapper's Possible pointers panel lists the place once the plan is applied (a 4-byte word aligned
    // from the start of its allocation, with no other relocation within 3 bytes).
    bool original_is_address = false, listed = false;
    std::string original_target, your_target, code, reason;
    std::int64_t original_addend = 0, your_addend = 0;
    // For a static or a folded function: what the pointer points to, as in "_count, a static that module b owns",
    // and the static's name.
    std::string about, static_name;
    // The same for the original's own target, when it is a static that this module does not own. A relocation to it
    // stops Export module, or can stop it if no module owns the static yet: another module can refer to it too.
    // unowned: that static, while no module owns it.
    std::string original_about;
    StableId unowned;
    std::string required_static;
    // For a pointer to a static of this object that is not ticked: the static's symbol, so a review can follow its tick.
    StableId static_symbol;
    // For the same pointer in a one-symbol review, which does not list the static: the Object page action that stores
    // the pointer with its static ("Create module" or "Add to module"); empty when the static's row can be ticked.
    std::string store_with;
};
// A stored pointer to a static this object defines. It stays a relocation only while that static is added too.
struct StaticField {
    StableId field, target;
    std::string target_name;
    NumberLeft number;
};
struct AddedSymbol {
    CreateModuleSymbol input;
    Contribution allocation;
    std::vector<ProjectReference> fields;
    std::set<StableId> existing_fields;
    std::optional<Rva> fallthrough;
    StableId successor, installed_owner;
    // An allocation of the object's module that already covers the function. Then the symbol gets no allocation of its own.
    StableId existing_owner;
    std::string successor_name;
    std::uint64_t installed_size = 0;
    bool has_jump_table = false;
    std::vector<NumberLeft> numbers;
    std::vector<StaticField> statics;
    std::vector<std::string> notes;
};
std::string offset_text(std::uint64_t offset)
{
    char text[24];
    std::snprintf(text, sizeof text, "+%llx", static_cast<unsigned long long>(offset));
    return text;
}
std::string value_text(std::uint64_t value)
{
    char text[24];
    std::snprintf(text, sizeof text, "0x%08llx", static_cast<unsigned long long>(value));
    return text;
}
std::string target_text(std::string_view name, std::int64_t addend)
{
    std::string text(name.empty() ? std::string_view("(no name)") : name);
    if (addend > 0) text += offset_text(static_cast<std::uint64_t>(addend));
    else if (addend < 0) text += "-" + offset_text(static_cast<std::uint64_t>(-addend)).substr(1);
    return text;
}
// At most five offsets, then how many more.
std::string places_text(const std::vector<const NumberLeft*>& numbers)
{
    std::string places;
    for (std::size_t n = 0; n < numbers.size() && n < 5; ++n) places += (n ? ", " : "") + offset_text(numbers[n]->offset);
    if (numbers.size() > 5) places += " and " + std::to_string(numbers.size() - 5) + " more";
    return places;
}
// Make relocation in the Possible pointers panel stores what the original has, and Check accepts it, only for these
// codes, only where the panel lists the place, and never for a static that this module does not own.
bool has_make_code(const NumberLeft& number)
{
    static constexpr std::array<std::string_view, 7> codes{"disagrees", "no-symbol", "name-not-unique", "numbered",
                                                            "own-section", "overlap", "addend"};
    return std::ranges::find(codes, number.code) != codes.end();
}
bool make_relocation_fits(const NumberLeft& number)
{
    return number.listed && number.original_is_address && number.original_about.empty() && has_make_code(number);
}
// The Possible pointers panel's rule for one place, as the mapping will be after Apply: a 4-byte word aligned from
// the allocation's start, inside it, file-backed, with no relocation of any state within 3 bytes. A pointer left as
// a number writes no record, and your other pointers are never within 3 bytes of it unless both are numbers.
bool panel_lists(const PeImage& image, const std::map<std::uint32_t, std::vector<const ProjectReference*>>& records,
                 std::uint64_t allocation_start, std::uint64_t allocation_end, std::uint32_t source)
{
    if (source < allocation_start || (source - allocation_start) % 4 || std::uint64_t(source) + 4 > allocation_end ||
        !image.file_offset(Rva{source}, 4))
        return false;
    const auto closest = records.lower_bound(source < 3 ? 0u : source - 3);
    return closest == records.end() || closest->first > std::uint64_t(source) + 3;
}
// The note on a symbol's review row for its pointers left as numbers: how many, then what the user can do, or why
// nothing stores them.
std::string numbers_note(std::string_view symbol, const std::vector<NumberLeft>& numbers)
{
    if (numbers.empty()) return {};
    const bool one = numbers.size() == 1;
    std::vector<const NumberLeft*> all, make, original_outside, struck, outside, not_ticked, folded;
    std::map<std::string, std::vector<const NumberLeft*>> conditional;
    for (const auto& number : numbers) {
        all.push_back(&number);
        if (make_relocation_fits(number)) {
            if (number.required_static.empty()) make.push_back(&number);
            else conditional[number.required_static].push_back(&number);
        }
        else if (!number.original_about.empty() && has_make_code(number)) original_outside.push_back(&number);
        else if (number.code == "struck-out") struck.push_back(&number);
        else if (number.code == "static-elsewhere" || number.code == "static-unowned") outside.push_back(&number);
        else if (number.code == "static-not-ticked") not_ticked.push_back(&number);
        else if (number.code == "folded") folded.push_back(&number);
    }
    std::string note = one ? "1 pointer in " + std::string(symbol) + " is left as a number."
                           : std::to_string(numbers.size()) + " pointers in " + std::string(symbol) +
                                 " are left as numbers: " + places_text(all) + ".";
    // "It" when the note covers one pointer, else the places of the group.
    const auto subject = [&](const std::vector<const NumberLeft*>& group) {
        return one ? std::string("It") : (group.size() == 1 ? "The pointer at " : "The pointers at ") + places_text(group);
    };
    if (!make.empty()) {
        if (make.size() == numbers.size())
            note += one ? " You can store it later with Make relocation in the mapper's Possible pointers panel."
                        : " You can store them later with Make or restore shown relocations in the mapper's Possible pointers panel.";
        else
            note += std::string(make.size() == 1 ? " You can store the pointer at " : " You can store the pointers at ") +
                    places_text(make) + " later with Make relocation in the mapper's Possible pointers panel.";
    }
    for (const auto& [name, group] : conditional) {
        note += " You can store " + (one ? std::string("it") :
            (group.size() == 1 ? "the pointer at " : "the pointers at ") + places_text(group))
            + " later with Make relocation in the mapper's Possible pointers panel once this module has " + name + ".";
    }
    if (original_outside.size() == 1)
        note += " In the original, " + (one ? std::string("it") : "the pointer at " + places_text(original_outside)) + " points to " +
                original_outside[0]->original_about + ", and a relocation to it " + (original_outside[0]->unowned.empty() ? "would" : "can") + " stop Export module.";
    else if (!original_outside.empty())
        note += " In the original, the pointers at " + places_text(original_outside) +
                " point to statics that this module does not own, and relocations to them can stop Export module.";
    if (!struck.empty()) {
        if (one) note += " You struck out the relocation there. Restore relocation in the mapper's Possible pointers panel stores it again.";
        else if (struck.size() == 1)
            note += " You struck out the relocation at " + places_text(struck) +
                    ". Restore relocation in the mapper's Possible pointers panel stores it again.";
        else
            note += " You struck out the relocations at " + places_text(struck) +
                    ". Restore relocation in the mapper's Possible pointers panel stores each one again.";
    }
    if (outside.size() == 1)
        note += " " + subject(outside) + " points to " + outside[0]->about + ", and a relocation to it " + (outside[0]->code == "static-unowned" ? "can" : "would") + " stop Export module.";
    else if (!outside.empty())
        note += " " + subject(outside) + " point to statics that this module does not own, and relocations to them can stop Export module.";
    if (not_ticked.size() == 1)
        note += " " + subject(not_ticked) + " points to " + not_ticked[0]->about + ". " +
                (not_ticked[0]->store_with.empty() ? "Tick " + not_ticked[0]->static_name + " too to store it."
                                                   : "Use " + not_ticked[0]->store_with + " on the Object page to store it with " +
                                                         not_ticked[0]->static_name + ".");
    else if (!not_ticked.empty())
        note += " " + subject(not_ticked) +
                (not_ticked[0]->store_with.empty()
                     ? std::string(" point to statics in this object that are not ticked. Tick them too to store the pointers.")
                     : " point to statics this object adds. Use " + not_ticked[0]->store_with +
                           " on the Object page to store the pointers with them.");
    if (folded.size() == 1)
        note += " " + subject(folded) + " points to " + folded[0]->about + ", and a relocation to it cannot be stored yet.";
    else if (!folded.empty())
        note += " " + subject(folded) + " point to folded functions, and relocations to them cannot be stored yet.";
    return note;
}
nlohmann::json number_json(const NumberLeft& number)
{
    nlohmann::json result = {{"offset", number.offset}, {"source", number.source}, {"original_value", number.original_value},
            {"original_target", number.original_is_address ? (number.original_target.empty() ? "(no name)" : number.original_target) : ""},
            {"original_addend", number.original_addend}, {"your_target", number.your_target},
            {"your_addend", number.your_addend}, {"code", number.code}, {"reason", number.reason}};
    if (!number.static_symbol.empty()) result["static"] = number.static_symbol;
    return result;
}
// What the data field check read at one of your pointers, as a pointer left as a number. Its code is set later.
NumberLeft number_at(const diffzilla::detail::DataFieldEvidence& e, std::uint32_t source)
{
    NumberLeft left;
    left.offset = e.offset; left.source = source;
    left.your_target = e.your_target; left.your_addend = e.your_addend;
    left.original_value = e.original_value; left.original_is_address = e.original_is_address;
    if (e.agrees) {
        // The original's value is your target plus your addend.
        left.original_target = e.your_target; left.original_addend = e.your_addend;
    } else if (!e.original_target_id.starts_with("anchor:")) {
        // An allocation with no symbol at the place has no name to show; its address is shown.
        left.original_target = e.original_target; left.original_addend = e.original_addend;
    }
    return left;
}
std::string no_name_reason(std::string_view place)
{
    return "The pointer at " + std::string(place) + " has no target name in your object, so it is left as a number.";
}
std::string own_section_reason(std::string_view place, std::string_view section)
{
    return "The pointer at " + std::string(place) + " points into your object's " + std::string(section) +
           " section, not to a symbol, so it is left as a number.";
}
// Why a pointer that does not agree with the original is left as a number. named: how many symbols in the mapping
// have your target's name.
void disagreeing_number(NumberLeft& left, const diffzilla::detail::DataFieldEvidence& e, std::size_t named)
{
    const auto p = offset_text(e.offset);
    const auto yours = target_text(left.your_target, left.your_addend);
    const auto in_original = left.original_target.empty() ? value_text(e.original_value) + " (no name)"
                                                        : target_text(left.original_target, left.original_addend);
    if (!e.original_is_address) {
        left.code = "not-an-address";
        left.reason = "The original's bytes at " + p + ", " + value_text(e.original_value) +
                      ", are not an address in the original, so the pointer is left as a number.";
    } else if (e.own_section) {
        left.code = "own-section";
        left.reason = own_section_reason(p, e.your_target);
    } else if (bare_numbered_name(e.your_target)) {
        left.code = "numbered";
        left.reason = "The pointer at " + p + " points to " + e.your_target + ", a numbered name, so it is left as a number.";
    } else if (e.your_target_address || e.your_absolute_value || (named == 1 && !e.your_target.empty())) {
        left.code = "disagrees";
        left.reason = "The pointer at " + p + " points to " + in_original + " in the original and to " + yours +
                      " in your object, so it is left as a number.";
    } else if (e.your_target.empty()) {
        left.code = "no-symbol";
        left.reason = no_name_reason(p);
    } else if (named == 0) {
        left.code = "no-symbol";
        left.reason = "The pointer at " + p + " points to " + yours + " in your object, and the mapping has no symbol called " +
                      e.your_target + ", so it is left as a number.";
    } else {
        left.code = "name-not-unique";
        left.reason = "The pointer at " + p + " points to " + yours + " in your object, and the mapping has " +
                      std::to_string(named) + " symbols called " + e.your_target + ", so it is left as a number.";
    }
}
// A relocation your object proves for data this object's own module already owns: one row of the review. A row
// that cannot be ticked is listed with its reason.
struct ProvenRelocation {
    enum class Change { Add, GiveTarget, None };
    std::size_t definition = 0;
    std::uint32_t offset = 0, original_value = 0;
    StableId target;
    // before: number, no-target or other-target; before_target is the mapping's other target.
    std::string target_name, before, before_target, code, reason;
    std::int64_t addend = 0;
    Change change = Change::None;
    bool selectable = false, ticked = false, score_drops = false;
    // What Apply stores: a new record, or the existing record with its new target. Its ID is the row's ID.
    ProjectReference record;
};
std::string_view change_name(ProvenRelocation::Change change)
{
    return change == ProvenRelocation::Change::Add ? "add" : change == ProvenRelocation::Change::GiveTarget ? "give-target" : "none";
}
nlohmann::json proof_json(const ProvenRelocation& row)
{
    nlohmann::json out{{"id", row.record.id}, {"offset", row.offset}, {"source", row.record.source.value},
                       {"original_value", row.original_value}, {"target", row.target}, {"target_name", row.target_name},
                       {"addend", row.addend}, {"before", row.before}, {"change", change_name(row.change)},
                       {"selectable", row.selectable}, {"ticked", row.ticked}, {"code", row.code}, {"reason", row.reason}};
    if (!row.before_target.empty()) out["before_target"] = row.before_target;
    if (row.score_drops) out["score_drops"] = true;
    return out;
}
// An allocation for constants of your object that have no name.
struct AddedConstants {
    ConstantRange range;
    Contribution allocation;
    std::string section; // Of your object.
    bool ticked = false;
    // A pointer inside it. Without a symbol it leads to another range, or to `record.target_id`, an allocation of the mapping.
    struct Pointer {
        ProjectReference record;
        StableId symbol;
        bool static_to_add = false; // Export needs the static in this module, so it has to be ticked as well.
        bool stored = false;
    };
    std::vector<Pointer> pointers;
};
// "3 symbols, 1 range of constants and 2 relocations"
std::string added_counts(std::size_t symbols, std::size_t constants, std::size_t relocations)
{
    std::vector<std::string> parts;
    const auto add = [&](std::size_t n, std::string_view one, std::string_view many) {
        parts.push_back(std::to_string(n) + " " + std::string(n == 1 ? one : many));
    };
    if (symbols || !(constants + relocations)) add(symbols, "symbol", "symbols");
    if (constants) add(constants, "range of constants", "ranges of constants");
    if (relocations) add(relocations, "relocation", "relocations");
    std::string out;
    for (std::size_t n = 0; n < parts.size(); ++n) out += (!n ? "" : n + 1 == parts.size() ? " and " : ", ") + parts[n];
    return out;
}
std::string_view basis_name(ConstantBasis basis)
{
    return basis == ConstantBasis::References ? "references" : basis == ConstantBasis::Contents ? "contents" : "position";
}
struct AddedObject {
    CreateModuleInput input;
    Module module;
    bool new_module = false;
    std::string record;
    std::vector<ProjectSymbol> absolute_symbols;
    std::vector<AddedSymbol> symbols;
    // The definitions a changed selection may recover again, in this object only.
    std::vector<std::size_t> recovered_overlaps;
    std::map<std::size_t, std::size_t> review_rows;
    struct FallthroughRequirement { std::size_t definition; StableId successor; std::string name, successor_name; };
    std::vector<FallthroughRequirement> fallthrough_requirements;
    Json left = Json::array(), other = Json::array(), review = Json::array();
    // A definition's row in left; a disengaged index means another module owns the definition's pair.
    std::unordered_map<std::size_t, std::optional<std::size_t>> issues;
    bool object_refusal = false;
    // Each offered symbol's pointers left as numbers and notes, as the last selection that included it had them.
    std::map<std::size_t, std::pair<std::vector<NumberLeft>, std::vector<std::string>>> shown;
    // Each offered symbol's stored pointers to statics this object adds: the offset and the static's symbol. Each is
    // left as a number when its static is not ticked.
    std::map<std::size_t, std::vector<std::pair<std::uint32_t, StableId>>> static_pointers;
    // Data the module already owns: the relocations your object proves, and its pointers that need no row.
    std::vector<ProvenRelocation> proven;
    std::size_t owned_numbers = 0, in_mapping = 0, not_agreeing = 0;
    // Their review rows come after those of the symbols.
    std::vector<AddedConstants> constants;
};
bool adds_constants(const AddedObject& object)
{
    return std::ranges::any_of(object.constants, &AddedConstants::ticked);
}
void leave_symbol(AddedObject& object, std::size_t definition, Json row)
{
    auto& index = object.issues[definition];
    if (index) object.left[*index] = std::move(row);
    else {
        index = object.left.size();
        object.left.push_back(std::move(row));
    }
}
void leave_object(AddedObject& object, Json row)
{
    object.issues.clear();
    object.object_refusal = true;
    object.left = Json::array();
    object.left.push_back(std::move(row));
}
// The first name of your object in this input that is not UTF-8.
const std::string* name_that_is_no_text(const CreateModuleInput& input)
{
    const auto bad = [](const std::string& name) {
        if (std::ranges::none_of(name, [](unsigned char c) { return c >= 0x80; })) return false;
        try { validate_metadata_text(name); } catch (const ValidationError&) { return true; }
        return false;
    };
    for (const auto& s : input.symbols()) {
        if (bad(s.object_name)) return &s.object_name;
        for (const auto& field : s.data_fields)
            if (bad(field.your_target)) return &field.your_target;
    }
    return nullptr;
}
Json* left_row(AddedObject& object, std::size_t definition)
{
    const auto at = object.issues.find(definition);
    return at != object.issues.end() && at->second ? &object.left[*at->second] : nullptr;
}
struct SymbolClaim { std::uint64_t end; std::size_t object, definition; };
using SymbolClaims = std::map<std::uint32_t, SymbolClaim>;
bool overlaps_claim(const SymbolClaims& claimed, const CreateModuleSymbol& symbol)
{
    const auto first = symbol.start.value;
    const auto at = claimed.lower_bound(first);
    return (at != claimed.end() && at->first < std::uint64_t(first) + symbol.size) ||
           (at != claimed.begin() && std::prev(at)->second.end > first);
}
bool correct_overlap_reason(AddedObject& object, const CreateModuleSymbol& symbol, const SymbolClaims& claimed)
{
    auto* left = left_row(object,symbol.definition);
    if (!left || left->at("code")!="overlaps-another-symbol" || overlaps_claim(claimed,symbol)) return false;
    const auto message = object.input.path + ": " + symbol.object_name +
        " was not reconsidered after an overlapping symbol was left out. Check where both symbols end and compare again.";
    (*left)["code"] = (*left)["reason"] = "not-rechecked-after-overlap";
    (*left)["message"] = message;
    auto& row = object.review[object.review_rows.at(symbol.definition)];
    if (row.at("code")=="overlaps-another-symbol") {
        row["code"] = left->at("code");
        row["reason"] = message;
    }
    return true;
}
bool ticks_proof(const AddedObject& object)
{
    return std::ranges::any_of(object.proven, &ProvenRelocation::ticked);
}
// The object changes the mapping: it has a module and adds a module, a symbol, a fixed value, constants or a relocation.
bool writes(const AddedObject& object)
{
    return !object.module.id.empty() &&
           (object.new_module || !object.symbols.empty() || !object.absolute_symbols.empty() || adds_constants(object) || ticks_proof(object));
}
// The object adds a module, a symbol or an allocation, so the mapping records where it came from. Relocations alone
// carry their source in their own provenance and need no Create module record, so older builds still read the project.
bool records_origin(const AddedObject& object)
{
    return writes(object) && (object.new_module || !object.symbols.empty() || !object.absolute_symbols.empty() || adds_constants(object));
}
bool any_selectable(const AddedObject& object)
{
    return std::ranges::any_of(object.review, [](const auto& row) { return row.at("selectable") == true; }) ||
           std::ranges::any_of(object.proven, &ProvenRelocation::selectable);
}
// A pointer to a static of this object is stored only while that static is added in the same plan. Selection only
// shrinks within one plan, so a pointer only moves from stored to a number.
void settle_statics(std::vector<AddedObject>& objects)
{
    for (auto& object : objects) {
        std::set<StableId> planned;
        for (const auto& symbol : object.symbols) planned.insert(symbol.input.symbol);
        for (auto& symbol : object.symbols) {
            std::erase_if(symbol.statics, [&](StaticField& field) {
                if (planned.contains(field.target)) return false;
                std::erase_if(symbol.fields, [&](const ProjectReference& r) { return r.id == field.field; });
                symbol.numbers.push_back(std::move(field.number));
                return true;
            });
            std::ranges::sort(symbol.numbers, {}, &NumberLeft::offset);
            symbol.notes.clear();
            auto& pointers = object.static_pointers[symbol.input.definition];
            pointers.clear();
            for (const auto& field : symbol.statics) {
                symbol.notes.push_back("The pointer at " + offset_text(field.number.offset) + " points to " + field.target_name +
                    ", a static in this object. It is stored only if " + field.target_name + " is added too.");
                pointers.emplace_back(field.number.offset, field.target);
            }
            object.shown[symbol.input.definition] = {symbol.numbers, symbol.notes};
        }
    }
}
std::string mask_id(std::string_view source,const CreateModuleSymbol& symbol,const DiffMask& mask) {
    return id("decision",std::string(source)+mask.id+":"+symbol.symbol+":"+std::string(diff_mask_side_name(mask.side))+":"+std::to_string(mask.offset)+":"+std::to_string(mask.size));
}
std::vector<std::string> mask_values(const DiffMask& mask, std::string id, std::string_view unit, DiffMaskLocation location)
{
    return {std::move(id),mask.image_sha256,std::string(unit),std::string(diff_mask_location_name(location)),mask.symbol,
        std::to_string(mask.offset),std::to_string(mask.size),std::string(diff_mask_side_name(mask.side)),
        std::string(diff_mask_kind_name(mask.kind)),mask.note,mask.patch,mask.confirmed_large?"true":"false"};
}
std::vector<std::string> mask_row(std::string_view source,const CreateModuleSymbol& symbol,const DiffMask& mask,std::string_view unit) {
    return mask_values(mask, mask_id(source,symbol,mask), unit, DiffMaskLocation::Symbol);
}
const std::vector<std::string> mask_header{"id","image_sha256","unit","location","symbol","offset","size","side","kind","note","patch","confirmed_large"};
const std::vector<std::string> source_header{"id","label","sha256","records"};
const std::vector<std::string> evidence_header{"id","kind","entity","source","record","detail"};
const std::vector<std::string> pair_header{"id","unit","target","base_symbol"};
CsvDocument& table(Project& p, std::string path, std::vector<std::string> header)
{
    for(auto& t:p.extra_tables) if(t.path==path) return t;
    p.extra_tables.push_back({std::move(path),std::move(header),{}}); return p.extra_tables.back();
}
Json field_json(const ProjectReference& r) {
    return {{"id",r.id},{"source",r.source.value},{"kind",r.kind==RelocationKind::Dir32?"dir32":"rel32"},
        {"target",r.target_id},{"addend",r.addend},{"observed_target",r.observed_target?Json(r.observed_target->value):Json()},
        {"observed_absolute_value",r.observed_absolute_value},{"state",r.state==diffzilla::ReferenceState::Accepted?"accepted":"rejected"},{"provenance",r.provenance}};
}
}
namespace {
struct SelectionLess {
    bool operator()(const std::string& a, const std::string& b) const {
#ifdef _WIN32
        const auto path=[](const auto& value) {
            return std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(value.data()),value.size()));
        };
        const bool absolute_a = path(a).is_absolute(), absolute_b = path(b).is_absolute();
        if (absolute_a != absolute_b) return absolute_a < absolute_b;
        if (absolute_a) return detail::PortablePathLess{}(a,b);
#endif
        return a < b;
    }
};
using CodePredecessors = std::multimap<std::uint64_t, const Contribution*>;
}

struct CreateModuleIndex {
    std::string guard, source, relocation_problem;
    std::unordered_map<std::string, const ProjectSymbol*> symbols, symbols_by_name;
    std::unordered_map<std::string, std::size_t> names;
    std::unordered_set<std::string_view> owned_names;
    std::map<std::uint32_t, std::uint64_t> spans;
    std::unordered_map<std::string, const Module*> module_ids;
    std::unordered_map<std::string, std::vector<const Module*>> modules;
    std::set<std::string> module_names;
    std::unordered_map<std::string, const Contribution*> owners;
    std::multimap<std::uint32_t, const Contribution*> allocations;
    std::unordered_map<std::string, const OpaqueType*> types;
    std::unordered_map<std::string, std::vector<const ComparisonUnit*>> units;
    std::unordered_map<std::string_view, const std::vector<std::string>*> sources;
    std::unordered_map<std::string_view, std::vector<const std::vector<std::string>*>> evidence;
    std::unordered_map<std::string_view, std::vector<const DiffPair*>> pairs;
    std::unordered_map<std::string_view, std::vector<const DiffMask*>> masks;
    std::shared_ptr<const ResolvedObjectSettings> object_settings;
    std::map<std::uint32_t, std::vector<const ProjectSymbol*>> at_address;
    std::unordered_map<StableId, std::vector<const ProjectSymbol*>> owner_members;
    std::map<std::uint32_t, std::vector<const ProjectReference*>> fields;
    CodePredecessors predecessors;
    std::map<std::string, std::vector<std::size_t>, SelectionLess> objects;
    bool ordinary_scoring = false;
};

void capture_create_module_record_digests(CreateModuleCapture& capture, const CreateModuleCapture* previous,
                                          const NativeTaskControl* control)
{
    auto digests = std::make_shared<detail::MappingRecordDigests>();
    digests->source = capture.source;
    capture.records_sha256 = records_digest(capture.source, control, digests.get(),
        previous ? previous->record_digests.get() : nullptr);
    capture.record_digests_reused = digests->reused;
    capture.record_digests = std::move(digests);
}

void capture_create_module_constants(CreateModuleCapture& capture, std::span<const ReferenceLink> links, std::uint32_t image_base)
{
    std::map<std::size_t, std::vector<const ReferenceLink*>> unnamed;
    for (const auto& link : links)
        if (link.unnamed_section && link.input < capture.objects.size()) unnamed[link.input].push_back(&link);
    for (const auto& [input, own] : unnamed) {
        auto& object = capture.objects[input];
        std::unordered_set<std::size_t> identical;
        for (const auto& symbol : object.symbols())
            if (symbol.score.percentages[0] == 100) identical.insert(symbol.definition);
        auto places = std::make_shared<std::vector<ConstantPlace>>();
        for (const auto* link : own)
            places->push_back({*link->unnamed_section, static_cast<std::uint32_t>(link->addend),
                               static_cast<std::uint32_t>(link->address - image_base), identical.contains(link->source_symbol)});
        std::ranges::sort(*places, [](const auto& a, const auto& b) {
            return std::tie(a.section, a.offset, a.rva, b.identical) < std::tie(b.section, b.offset, b.rva, a.identical);
        });
        // One reference of an identical function is enough at a place.
        places->erase(std::unique(places->begin(), places->end(), [](const auto& a, const auto& b) {
            return std::tie(a.section, a.offset, a.rva) == std::tie(b.section, b.offset, b.rva);
        }), places->end());
        places->shrink_to_fit();
        object.constants = std::move(places);
    }
}

void index_create_module_capture(CreateModuleCapture& capture, const NativeTaskControl* control)
{
    const auto& model = capture.source;
    auto index = std::make_shared<CreateModuleIndex>();
    index->guard = state_digest(model, capture.records_sha256);
    for (const auto& reference : model.references()) {
        detail::task_checkpoint(control);
        if (reference.state != diffzilla::ReferenceState::Unresolved) continue;
        const auto undecided = undecided_relocations(model.materialize(), control);
        if (undecided.total()) index->relocation_problem = relocation_conversion_required_message(undecided);
        break;
    }
    index->ordinary_scoring = true;
    for (const auto& table : model.extra_tables()) {
        for (const auto& row : table.rows) {
            detail::task_checkpoint(control);
            if (table.path == "sources.csv") index->sources.emplace(row[0], &row);
            else if (table.path.starts_with("evidence/") && row[1] == "create-module-v1")
                index->evidence[row[2]].push_back(&row);
            else index->ordinary_scoring = false;
        }
    }
    const auto& config = model.diff_configuration();
    index->ordinary_scoring &= config.own().empty() && config.ignored().empty() && config.library_paths().empty();
    if (index->ordinary_scoring) {
        for (const auto& pair : config.pairs()) index->pairs[pair.unit].push_back(&pair);
        for (const auto& mask : config.masks()) index->masks[mask.unit].push_back(&mask);
    }
    for (const auto& type : model.types()) index->types.emplace(type.id, &type);
    for (const auto& unit : model.comparison_units()) index->units[unit.module_id].push_back(&unit);
    for (const auto& symbol : model.symbols()) {
        detail::task_checkpoint(control);
        index->symbols.emplace(symbol.id, &symbol);
        index->symbols_by_name.emplace(symbol.name, &symbol);
        ++index->names[symbol.name];
        if (symbol.rva) index->at_address[symbol.rva->value].push_back(&symbol);
        if (!symbol.contribution_id.empty()) {
            index->owned_names.insert(symbol.name);
            index->owner_members[symbol.contribution_id].push_back(&symbol);
        }
    }
    for (const auto& owner : model.contributions()) {
        detail::task_checkpoint(control);
        const auto last = std::uint64_t(owner.rva.value) + owner.size;
        auto& boundary = index->spans[owner.rva.value];
        boundary = std::max(boundary, last);
        index->owners.emplace(owner.id, &owner);
        index->allocations.emplace(owner.rva.value, &owner);
        if (owner.kind == SectionKind::Code) index->predecessors.emplace(last, &owner);
    }
    std::uint64_t end = 0;
    for (auto& [first, last] : index->spans) { (void)first; last = end = std::max(end, last); }
    const auto settings = resolved_object_settings(model.diff_configuration(), model);
    index->object_settings = settings;
    for (const auto& module : model.modules()) {
        detail::task_checkpoint(control);
        index->modules[module.object_path].push_back(&module);
        index->module_ids.emplace(module.id, &module);
        index->module_names.insert(module.name);
        if (const auto at = settings->units.find(module.id); at != settings->units.end() && !at->second.object_path.empty()) {
            const auto root = resolve_settings_path(model.root(), model.diff_configuration().rebuilt_root());
            const auto identity = object_identity(model, resolve_settings_path(root, at->second.object_path));
            if (identity != module.object_path) index->modules[identity].push_back(&module);
        }
    }
    for (const auto& reference : model.references()) index->fields[reference.source.value].push_back(&reference);
    std::string basis = index->guard;
    for (std::size_t n = 0; n < capture.objects.size(); ++n) {
        detail::task_checkpoint(control);
        const auto& object = capture.objects[n];
        basis += object.key + object.content_sha256 + object.result_sha256;
        const auto file = object.file.empty() ? std::string{} : path_text(std::filesystem::absolute(object.file).lexically_normal());
        for (const auto* alias : {&object.key, &object.path, &object.identity, &file}) {
            if (alias->empty()) continue;
            auto& selected = index->objects[*alias];
            if (selected.empty() || selected.back() != n) selected.push_back(n);
        }
    }
    index->source = id("source", sha256(basis));
    capture.retained_bytes += sizeof(CreateModuleIndex) + 256 * (model.symbols().size() + model.contributions().size()
        + model.references().size() + model.modules().size() + capture.objects.size());
    capture.retained_bytes += capture.record_digests->retained_bytes();
    capture.index = std::move(index);
}

struct CreateModulePlanData {
    ImageInputSnapshot snapshot;
    std::vector<std::string> keys;
    std::string guard, digest, source;
    // Parts of the guard a refusal names on their own: the mapping records, the settings files and the project path.
    std::string records, settings, root;
    std::string only_symbol;
    // count_only: no score trial ran, so the plan only counts rows and is never applied.
    bool explicit_selection = false, count_only = false;
    std::vector<AddedObject> objects;
    Json preview;
    std::size_t work=0, bytes=0;
    ~CreateModulePlanData() {live_plan_bytes.fetch_sub(bytes,std::memory_order_relaxed);}
};
namespace {
// What changed since the guard and its parts were taken, as a sentence that ends with "<step> Create module again.";
// empty when nothing did.
std::string guard_change(const ProjectReadView& model, const std::string& guard, const std::string& records,
                         const std::string& settings, const std::string& root, std::string_view step)
{
    const auto current = records_digest(model);
    if (state_digest(model, current) == guard) return {};
    const auto again = std::string(step) + " Create module again.";
    // An edit of the records may rewrite the settings files too, as a symbol move does: it is a mapping change.
    if (current != records) return "The mapping changed. " + again;
    if (path_text(model.root()) != root)
        return "The project path is written differently than at the preview: " + root + ". Use that path or " +
               (step == "Preview" ? "preview" : "review") + " Create module again.";
    if (model.diff_configuration().digest() != settings)
        return "The settings in diff.toml or .local/diff.toml changed. " + again;
    return "The mapping changed. " + again;
}
// What changed since the preview.
std::string preview_change(const ProjectReadView& model, const CreateModulePlanData& plan, std::string_view step)
{
    return guard_change(model, plan.guard, plan.records, plan.settings, plan.root, step);
}
}
std::string create_module_preview_changed(const ProjectReadView& model, const CreateModulePlan& plan, std::string_view step)
{
    return plan.data_ ? preview_change(model, *plan.data_, step) : std::string{};
}
const std::string& CreateModulePlan::digest() const { if(!data_) throw ValidationError("Preview Create module first"); return data_->digest; }
const Json& CreateModulePlan::preview() const { if(!data_) throw ValidationError("Preview Create module first"); return data_->preview; }
std::size_t CreateModulePlan::retained_bytes() const { return data_?data_->bytes:0; }
std::size_t CreateModulePlan::work() const { return data_?data_->work:0; }
CreateModuleScore create_module_score(const Json& row)
{
    constexpr std::array fields{"strict_percent", "code_only_percent", "effective_strict_percent", "effective_code_only_percent"};
    CreateModuleScore score;
    for (std::size_t n = 0; n < fields.size(); ++n)
        if (const auto at = row.find(fields[n]); at != row.end() && at->is_number())
            score.percentages[n] = at->get<double>();
    score.complete = row.value("analysis_complete", false) || row.value("unproved_static", false);
    score.confirmed = row.value("extent_confirmed", false);
    return score;
}
namespace {
// A pointer inside ticked constants is stored if its target is there after Apply. Otherwise it is left as a number.
void settle_constants(CreateModulePlanData& plan)
{
    for (auto& object : plan.objects) {
        if (object.constants.empty()) continue;
        std::set<std::string_view> planned;
        for (const auto& symbol : object.symbols) planned.insert(symbol.input.symbol);
        for (auto& constants : object.constants)
            for (auto& pointer : constants.pointers) {
                if (!pointer.symbol.empty()) {
                    pointer.stored = !pointer.static_to_add || planned.contains(pointer.symbol);
                    continue;
                }
                const auto leads_to = pointer.record.observed_target->value;
                const auto target = std::ranges::find_if(object.constants, [&](const AddedConstants& other) {
                    return other.ticked && leads_to >= other.range.rva && leads_to < other.range.rva + other.range.size;
                });
                if (target != object.constants.end()) {
                    pointer.record.target_id = "anchor:" + target->allocation.id;
                    pointer.record.addend = std::int64_t{leads_to} - target->allocation.rva.value;
                }
                pointer.stored = target != object.constants.end() || !pointer.record.target_id.empty();
            }
    }
}
Json constants_evidence(const AddedObject& object)
{
    Json out = Json::array();
    for (const auto& constants : object.constants)
        if (constants.ticked) out.push_back({{"allocation", constants.allocation.id}, {"basis", basis_name(constants.range.basis)}});
    return out;
}
// Consecutive functions with a proved fall-through use one allocation. Separate
// COFF sections could be placed apart by the linker.
void prepare_layout(CreateModulePlanData& plan)
{
    settle_constants(plan);
    for (auto& object : plan.objects) {
        std::map<std::uint32_t, AddedSymbol*> ordered;
        for (auto& symbol : object.symbols) {
            symbol.installed_owner = symbol.allocation.id;
            symbol.installed_size = symbol.allocation.size;
            if (!symbol.existing_owner.empty()) {
                symbol.installed_owner = symbol.existing_owner;
                continue;
            }
            ordered.emplace(symbol.input.start.value, &symbol);
        }
        AddedSymbol* group = nullptr;
        const AddedSymbol* previous = nullptr;
        for (const auto& [address, symbol] : ordered) {
            (void)address;
            if (previous && previous->successor == symbol->input.symbol) {
                symbol->installed_owner = group->allocation.id;
                group->installed_size += symbol->allocation.size;
            } else group = symbol;
            previous = symbol;
        }
    }
}

void install(Project& p, const CreateModulePlanData& plan, const NativeTaskControl* control)
{
    std::unordered_map<std::string,std::size_t> symbols;
    for(std::size_t n=0;n<p.symbols.size();++n) symbols.emplace(p.symbols[n].id,n);
    std::map<std::uint32_t,std::vector<std::size_t>> fields;
    for(std::size_t n=0;n<p.references.size();++n) fields[p.references[n].source.value].push_back(n);
    std::map<std::string,std::string> decisions;
    std::set<StableId> used_pairs;
    std::map<std::string,Json> inherited_masks;
    for(const auto& object:plan.objects) for(const auto& symbol:object.symbols) for(const auto& mask:symbol.input.masks) {
        auto [at,inserted]=inherited_masks.try_emplace(object.input.key,Json::array());
        at->second.push_back(mask_id(plan.source,symbol.input,mask));
    }
    std::size_t count=0;
    std::unordered_map<std::string,std::size_t> record_index;
    for(const auto& object:plan.objects) {
        detail::task_checkpoint(control);
        if(!writes(object)) continue;
        if(object.new_module) p.modules.push_back(object.module);
        for(const auto& symbol:object.absolute_symbols) {p.symbols.push_back(symbol);++count;}
        if(object.new_module && object.input.unit.empty()) {
            decisions.emplace(object.input.key,object.module.id);
            for(const auto& symbol:object.input.symbols()) if(!symbol.pair.empty()) used_pairs.insert(symbol.pair);
        }
        for(const auto& symbol:object.symbols) {
            if (symbol.installed_owner == symbol.allocation.id) {
                auto allocation = symbol.allocation;
                allocation.size = symbol.installed_size;
                p.contributions.push_back(std::move(allocation));
            }
            p.symbols.at(symbols.at(symbol.input.symbol)).contribution_id=symbol.installed_owner;
            for(auto it=fields.lower_bound(symbol.allocation.rva.value);it!=fields.end() && it->first<std::uint64_t(symbol.allocation.rva.value)+symbol.allocation.size;++it)
                for(auto index:it->second) if(p.references[index].contribution_id.empty()
                    && std::uint64_t(it->first)+4<=std::uint64_t(symbol.allocation.rva.value)+symbol.allocation.size)
                    p.references[index].contribution_id=symbol.installed_owner;
            for(auto field:symbol.fields) if(!symbol.existing_fields.contains(field.id)) {
                field.contribution_id = symbol.installed_owner;
                p.references.push_back(std::move(field));
            }
            ++count;
        }
        for(const auto& constants:object.constants) {
            if(!constants.ticked) continue;
            p.contributions.push_back(constants.allocation);
            const auto begin=constants.allocation.rva.value;const auto end=std::uint64_t(begin)+constants.allocation.size;
            std::set<std::uint32_t> recorded;
            for(auto it=fields.lower_bound(begin);it!=fields.end() && std::uint64_t(it->first)+4<=end;++it) for(auto index:it->second)
                if(p.references[index].contribution_id.empty()) {p.references[index].contribution_id=constants.allocation.id;recorded.insert(it->first);}
            for(const auto& pointer:constants.pointers)
                if(pointer.stored && !recorded.contains(pointer.record.source.value)) p.references.push_back(pointer.record);
            ++count;
        }
        // Relocations your object proves in data the module already owns.
        for(const auto& proof:object.proven) {
            if(!proof.ticked) continue;
            if(proof.change==ProvenRelocation::Change::Add) p.references.push_back(proof.record);
            else {
                if(record_index.empty()) for(std::size_t n=0;n<p.references.size();++n) record_index.emplace(p.references[n].id,n);
                const auto at=record_index.find(proof.record.id);
                if(at==record_index.end()) throw ValidationError("The mapping changed. Preview Create module again.");
                auto& record=p.references[at->second];
                record.target_id=proof.record.target_id;record.addend=proof.record.addend;record.observed_target=proof.record.observed_target;
            }
            ++count;
        }
        if(!records_origin(object)) continue;
        Json detail{{"object",object.input.identity},{"object_sha256",object.input.content_sha256},{"result_sha256",object.input.result_sha256},
                {"plan_sha256",plan.digest},{"symbols",object.symbols.size()},{"absolute_symbols",object.absolute_symbols.size()},{"new_module",object.new_module},{"inherited_masks",inherited_masks.contains(object.input.key)?inherited_masks.at(object.input.key):Json::array()}};
        if(adds_constants(object)) detail["constants"]=constants_evidence(object);
        table(p,"evidence/create-module.csv",evidence_header).rows.push_back({
            id("evidence",plan.source+object.input.key),"create-module-v1",object.module.id,plan.source,object.record,detail.dump()});
    }
    if(count==0 && std::ranges::none_of(plan.objects,[](const auto& o){return o.new_module;})) return;
    table(p,"sources.csv",source_header).rows.push_back({plan.source,"Create module",plan.digest,std::to_string(plan.objects.size())});
    // Keep old decisions as their own record. Copy their exact reviewed target,
    // spelling and mask coordinates to the newly created module's unit in one pass.
    auto files=p.diff_configuration.files();
    std::map<std::string,std::size_t> parts;
    for(const auto& [path,text]:p.diff_configuration.files()) {
        const bool pairs=path.starts_with("diff/pairs");
        if(!pairs) continue;
        auto rows=parse_csv(text); if(rows.empty()) continue;
        auto at=std::ranges::find(rows[0],"unit"); if(at==rows[0].end()) continue;
        const auto column=static_cast<std::size_t>(at-rows[0].begin());
        const std::string family=pairs?"diff/pairs":"diff/masks";
        const auto header=write_csv(rows[0],{});std::string bytes=header;std::size_t records=0;
        const auto flush=[&] {
            if(!records) return;
            auto& part=parts[family];std::string target;
            do {target=family+"-"+std::to_string(++part)+".csv";} while(files.contains(target));
            files.emplace(std::move(target),std::move(bytes));bytes=header;records=0;
        };
        for(std::size_t n=1;n<rows.size();++n) if(column<rows[n].size()) if(const auto to=decisions.find(rows[n][column]);to!=decisions.end()) {
            if(pairs && !used_pairs.contains(rows[n][0])) continue;
            auto copy=rows[n];copy[0]=id("decision",plan.source+copy[0]);copy[column]=to->second;
            auto row=write_csv(rows[0],{copy}).substr(header.size());
            if(records==4096 || bytes.size()+row.size()>512*1024) flush();
            bytes+=row;++records;
        }
        flush();
    }
    // Store only the object-keyed spans that were actually applied. Symbol
    // anchors preserve their reporting scope without changing engine policy.
    const auto header=write_csv(mask_header,{});std::string bytes=header;std::size_t records=0,part=0;
    const auto flush_masks=[&] {
        if(!records)return;
        std::string path;do{path="diff/masks-"+std::to_string(++part)+".csv";}while(files.contains(path));
        files.emplace(std::move(path),std::move(bytes));bytes=header;records=0;
    };
    for(const auto& object:plan.objects) if(object.new_module && object.input.unit.empty())
        for(const auto& symbol:object.symbols) for(const auto& mask:symbol.input.masks) {
            auto row=write_csv(mask_header,{mask_row(plan.source,symbol.input,mask,object.module.id)}).substr(header.size());
            if(records==4096 || bytes.size()+row.size()>512*1024)flush_masks();
            bytes+=row;++records;
        }
    flush_masks();
    p.diff_configuration=parse_diff_configuration(files,p.diff_configuration.local_text());
    derive_format_state(p);
}

using ScoreKey = std::tuple<std::string, std::string, std::size_t>;
struct ScoreScope {
    Project project;
    ImageInputSnapshot inputs;
};

void write_scoring_decisions(DiffConfiguration::Files& files, std::string_view family,
    const std::vector<std::string>& columns, const std::vector<std::vector<std::string>>& rows)
{
    const auto header = write_csv(columns, {});
    std::string bytes = header;
    std::size_t part = 0, records = 0;
    const auto flush = [&] {
        files.emplace(std::string(family) + "-" + std::to_string(++part) + ".csv", std::move(bytes));
        bytes = header;
        records = 0;
    };
    for (const auto& row : rows) {
        const auto line = write_csv(columns, {row}).substr(header.size());
        if (records == 4096 || bytes.size() + line.size() > 512 * 1024) flush();
        bytes += line;
        ++records;
    }
    if (records) flush();
}

// Ordinary rows with self-contained linkage can be compared with their own
// owners and names. Keep the full path for other kinds of binding evidence.
std::optional<ScoreScope> score_scope(const ProjectReadView& model, const CreateModuleIndex& catalog,
                                      const CreateModulePlanData& plan, const ImageModeOptions& comparison,
                                      const NativeTaskControl* control)
{
    if (plan.keys.empty() || plan.objects.size() != 1 || !catalog.ordinary_scoring || !model.fold_groups().empty() ||
        (comparison.type_servers && !comparison.type_servers->files().empty())) return {};
    const auto& object = plan.objects.front();
    if (!object.input.retained_index || object.input.ambiguous || !object.input.member.empty() ||
        (object.symbols.empty() && !ticks_proof(object))) return {};
    // Owned data with a ticked relocation your object proves.
    std::set<std::size_t> proving;
    for (const auto& proof : object.proven)
        if (proof.ticked) proving.insert(proof.definition);
    if (std::ranges::any_of(object.symbols, &AddedSymbol::has_jump_table)) return {};
    auto retained = plan.snapshot.scoring_input(*object.input.retained_index, object.input.path);
    if (!retained.valid()) return {};
    std::map<StableId, const ProjectSymbol*> selected;
    std::map<StableId, const Contribution*> owners;
    for (const auto& row : object.input.symbols()) {
        const auto at = catalog.symbols.find(row.symbol);
        if (!row.captured || !row.complete || row.comdat || at == catalog.symbols.end()) return {};
        const auto* symbol = at->second;
        // The scoped mapping bounds discovery from linkage addresses; a lead is scored in the full mapping.
        if (symbol->lead) return {};
        if (!symbol->rva || (symbol->name != row.object_name && (row.pair.empty() || catalog.names.contains(row.object_name))) ||
            symbol->binding != SymbolBinding::External ||
            catalog.names.at(symbol->name) != 1) return {};
        selected.emplace(symbol->id, symbol);
        if (!symbol->contribution_id.empty()) {
            const auto* owner = catalog.owners.at(symbol->contribution_id);
            if (owner->module_id != object.module.id) return {};
            owners.emplace(owner->id, owner);
        }
    }
    for (const auto& [id, owner] : owners)
        for (const auto* member : catalog.owner_members.at(id))
            if (!selected.contains(member->id)) return {};
    // A ticked proven relocation scores in the scope only when it points into an allocation in scope: one of the
    // object's own symbols that its module owns, or an allocation's start. The scope then has the target's bytes and
    // every relocation in them. A target no module owns can lie in another module's bytes, and a relocation to a real
    // literal (__real@...) is checked against every relocation that touches the literal's bytes, so anything else is
    // scored in the full mapping.
    const auto in_scope = [&](const StableId& target) {
        if (target.empty()) return true;
        if (target.starts_with("anchor:")) return owners.contains(target.substr(7));
        const auto at = selected.find(target);
        return at != selected.end() && owners.contains(at->second->contribution_id) &&
               parse_real_literal_name(at->second->name).status == RealNameStatus::Ordinary;
    };
    for (const auto& proof : object.proven)
        if (proof.ticked && !in_scope(proof.record.target_id)) return {};
    for (const auto& row : object.input.symbols()) {
        if (row.code && catalog.predecessors.contains(row.start.value)) return {};
        // A field with no target is scored in the full mapping, also in owned data: a scope has fewer names, so the
        // same place could read differently there.
        for (const auto& field : row.fields)
            if (!selected.contains(field.native_target) || field.weak_target || field.target_absolute_value ||
                field.target_view_owner || !field.native_ordinary_override.empty() || !field.link_alias_default.empty())
                return {};
        // The fields of owned data are the mapping's relocations. Its other pointers are numbers that the comparison
        // reads as the symbol the mapping has at their address, and your object's targets are looked up in the
        // mapping, so every symbol either side can read there must be in scope.
        if (proving.contains(row.definition))
            for (const auto& e : row.data_fields)
                if (!in_scope(e.your_target_id) || !in_scope(e.original_target_id)) return {};
    }
    ScoreScope scope;
    scope.inputs = std::move(retained);
    auto& project = scope.project;
    project.id = model.id();
    project.name = model.name();
    project.image = model.image();
    project.root = model.root();
    project.toolchain = model.toolchain();
    for (const auto& section : model.sections()) project.sections.push_back(section);
    const auto& config = model.diff_configuration();
    std::vector<StableId> unit_keys;
    if (!object.new_module && !object.module.id.empty()) {
        if (object.module.origin != ModuleOrigin::Object) return {};
        project.modules.push_back(object.module);
        auto unit = object.module.id;
        if (const auto at = catalog.units.find(object.module.id); at != catalog.units.end()) {
            if (at->second.size() != 1) return {};
            project.comparison_units.push_back(*at->second.front());
            unit = at->second.front()->id;
        }
        for (const auto& key : std::set{object.module.id, unit}) {
            if (catalog.object_settings->conflicting_units.contains(key)) return {};
            if (const auto at = catalog.object_settings->units.find(key);
                at != catalog.object_settings->units.end() && !at->second.type_pdb_path.empty()) return {};
            unit_keys.push_back(key);
            if (const auto at = catalog.object_settings->keys.find(key); at != catalog.object_settings->keys.end())
                unit_keys.push_back(at->second);
        }
    } else if (!config.units().empty()) {
        // A new module can change which object an existing path key resolves to.
        return {};
    }
    if (comparison.input_unit && *comparison.input_unit != object.input.unit) return {};
    DiffConfiguration::Files files;
    std::vector<std::vector<std::string>> pairs, masks;
    for (const auto& key : std::set{object.input.key, object.input.unit}) {
        if (key.empty()) continue;
        if (const auto at = catalog.pairs.find(key); at != catalog.pairs.end())
            for (const auto* pair : at->second) pairs.push_back({pair->id,pair->unit,pair->target,pair->base_symbol});
        if (const auto at = catalog.masks.find(key); at != catalog.masks.end())
            for (const auto* mask : at->second) masks.push_back(mask_values(*mask, mask->id, mask->unit, mask->location));
    }
    write_scoring_decisions(files, "diff/pairs", pair_header, pairs);
    write_scoring_decisions(files, "diff/masks", mask_header, masks);
    project.diff_configuration = detail::scoped_scoring_settings(config, std::move(files), unit_keys, control);
    for (const auto& [id, owner] : owners) { (void)id; project.contributions.push_back(*owner); }
    std::set<StableId> fences;
    for (const auto& [id, symbol] : selected) {
        (void)id;
        project.symbols.push_back(*symbol);
        const auto section = std::ranges::find_if(project.sections, [&](const auto& row) {
            return row.start.value <= symbol->rva->value && symbol->rva->value < row.end;
        });
        if (section == project.sections.end()) return {};
        // Owned data with a ticked proven relocation ends inside its allocation, which is in scope, so no name or
        // allocation after it bounds it.
        if (!symbol->contribution_id.empty() && owners.at(symbol->contribution_id)->kind != SectionKind::Code &&
            std::ranges::any_of(object.input.symbols(), [&](const auto& row) {
                return row.symbol == symbol->id && proving.contains(row.definition);
            }))
            continue;
        // Ownerless discovery ends at the next mapped name. Retain that address
        // even when its definition belongs to a different object.
        const auto following = catalog.at_address.upper_bound(symbol->rva->value);
        const auto has_fence = following != catalog.at_address.end() && following->first < section->end;
        const auto end = has_fence ? std::uint64_t(following->first) + 1 : section->end;
        // An allocation can bound discovery even if it has no name at its start.
        for (auto at = catalog.allocations.lower_bound(symbol->rva->value); at != catalog.allocations.end() && at->first < end; ++at)
            if (!owners.contains(at->second->id)) return {};
        if (!has_fence) continue;
        for (const auto* next : following->second) {
            if (selected.contains(next->id)) continue;
            if (!next->contribution_id.empty() || catalog.names.at(next->name) != 1) return {};
            if (fences.insert(next->id).second) project.symbols.push_back(*next);
        }
    }
    std::set<StableId> references;
    const auto include = [&](std::uint32_t first, std::uint64_t last) {
        for (auto at = catalog.fields.lower_bound(first); at != catalog.fields.end() && at->first < last; ++at)
            for (const auto* field : at->second) {
                if (!field->target_id.empty() && !selected.contains(field->target_id)) return false;
                if (!field->contribution_id.empty() && !owners.contains(field->contribution_id)) return false;
                if (references.insert(field->id).second) project.references.push_back(*field);
            }
        return true;
    };
    for (const auto& row : object.input.symbols())
        if (!include(row.start.value, std::uint64_t(row.start.value) + row.size)) return {};
    for (const auto& [id, owner] : owners) {
        (void)id;
        if (!include(owner->rva.value, std::uint64_t(owner->rva.value) + owner->size)) return {};
    }
    std::set<std::string_view> sources, inferred_sources;
    const auto provenance = [&](std::string_view value) {
        if (value.empty()) return;
        const auto colon = value.rfind(':');
        const auto source = value.substr(0, colon);
        sources.insert(source);
        if (value.substr(colon + 1) == "size-from-object") inferred_sources.insert(source);
    };
    std::set<StableId> types;
    for (const auto& symbol : project.symbols) {
        provenance(symbol.provenance);
        if (!symbol.type_id.empty() && types.insert(symbol.type_id).second)
            project.types.push_back(*catalog.types.at(symbol.type_id));
    }
    for (const auto& owner : project.contributions) provenance(owner.provenance);
    for (const auto& field : project.references) provenance(field.provenance);
    for (const auto& unit : project.comparison_units) provenance(unit.provenance);
    // Inferred sizes also need a Create module evidence row for the source.
    // Evidence belonging to a different module must stay with the full model.
    std::set<std::string_view> evidenced_sources;
    for (const auto& entity : {object.module.id, StableId{}}) {
        if (entity.empty() && object.module.id.empty()) continue;
        if (const auto at = catalog.evidence.find(entity); at != catalog.evidence.end())
            for (const auto* row : at->second) if (inferred_sources.contains((*row)[3]) && evidenced_sources.insert((*row)[3]).second)
                table(project, "evidence/create-module.csv", evidence_header).rows.push_back(*row);
    }
    if (evidenced_sources != inferred_sources) return {};
    for (const auto source : sources) {
        const auto at = catalog.sources.find(source);
        if (at == catalog.sources.end()) return {};
        table(project, "sources.csv", source_header).rows.push_back(*at->second);
    }
    derive_format_state(project);
    detail::validate_structure(project, control);
    return scope;
}

std::map<ScoreKey, CreateModuleScore> trial_scores(const Project& flat, const PeImage& image,
    CreateModulePlanData& plan, const CreateModuleCapture& capture, const ImageInputSnapshot& inputs,
    const NativeTaskControl* control)
{
    std::map<ScoreKey, CreateModuleScore> scores;
    auto options = capture.comparison;
    for (const auto& object : plan.objects)
        if (!object.symbols.empty() || ticks_proof(object))
            options.score_objects.emplace(object.input.path, object.input.member);
    if (options.score_objects.empty()) return scores;
    detail::task_progress(control, "create-module-score-start", 0, 1);
    plan.work += flat.modules.size() + flat.symbols.size() + flat.contributions.size() + flat.references.size()
        + inputs.input_count();
    auto trial = std::make_shared<Project>(flat);
    install(*trial, plan, control);
    detail::validate_structure(*trial, control);
    detail::task_progress(control, "create-module-score-mapping", 1, 1);
    const auto revision = ProjectReadView::retain(detail::ProjectReadAccess::revision(std::move(trial)));
    options.previous_inputs = inputs;
    options.rebind_retained = true;
    options.score_symbol = [&](std::string_view path, std::string_view member,
                               std::size_t definition, const CreateModuleScore& score) {
        ++plan.work;
        scores.emplace(ScoreKey{path, member, definition}, score);
    };
    (void)image_mode_report(revision, image, std::move(options), control);
    detail::task_progress(control, "create-module-score-comparison", 1, 1);
    return scores;
}

// The code of a layout problem, or empty.
std::string layout_problem(const AddedSymbol& symbol, detail::CodeLayoutContext& layout,
                           const CodePredecessors& predecessors, const NativeTaskControl* control)
{
    using detail::CodeLayoutChecks;
    if (!symbol.input.code) return {};
    const auto own = layout.diagnostics({}, control, std::span(&symbol.installed_owner, 1),
                                        CodeLayoutChecks::AllocationBoundaries);
    if (std::ranges::any_of(own, [](const auto& item) { return item.code == "code-fallthrough"; }))
        return "falls-through";
    if (!own.empty()) return "crosses-allocation";
    const auto [first, end] = predecessors.equal_range(symbol.allocation.rva.value);
    for (auto at = first; at != end; ++at) {
        const auto diagnostics = layout.diagnostics({}, control, std::span(&at->second->id, 1),
                                                    CodeLayoutChecks::AllocationBoundaries);
        if (std::ranges::any_of(diagnostics, [](const auto& item) { return item.code == "code-fallthrough"; }))
            return "follows-fallthrough";
    }
    return {};
}
// The one sentence for each layout code. `other` is the function this one falls through into, or the reason the
// layout check could not finish.
std::string layout_sentence(std::string_view code, std::string_view name, std::string_view other)
{
    const std::string n(name), o(other);
    if (code == "needs-successor") return n + " can only be added together with " + o + " because its code falls through into it.";
    if (code == "falls-through-unavailable") return n + " falls through into " + o + ", which cannot be selected.";
    if (code == "falls-through")
        return "Execution can continue from " + n + " into code owned by another symbol. Check where " + n + " ends in the mapper.";
    if (code == "crosses-allocation") return n + " runs into bytes the mapping gives to another symbol. Check where it ends in the mapper.";
    if (code == "follows-fallthrough") return n + " follows code that falls through into it. Check where the code before it ends in the mapper.";
    return n + " could not finish the code layout check. " + o;
}

void prune_unused_absolute_symbols(CreateModulePlanData& plan)
{
    std::set<StableId> used;
    for (const auto& object : plan.objects)
        for (const auto& symbol : object.symbols)
            for (const auto& field : symbol.fields)
                used.insert(field.target_id);
    for (auto& object : plan.objects)
        std::erase_if(object.absolute_symbols, [&](const auto& symbol) { return !used.contains(symbol.id); });
}

// A review row's code and its one sentence. The code is empty when the row has nothing to say.
struct RowReason {
    std::string code, text;
};
RowReason score_drop_reason(const CreateModuleScore& before, const CreateModuleScore& after)
{
    // Effective scores reflect reporting masks. Only unmasked scores may change a default selection.
    constexpr std::size_t unmasked_scores = 2;
    for (std::size_t n = 0; n < unmasked_scores; ++n) {
        if (!before.percentages[n]) continue;
        if (!after.percentages[n]) return {"score-lost", "This symbol would lose its match score."};
        if (after.percentages[n] < before.percentages[n]) return {"score-lower", "This symbol's match would be lower."};
    }
    if (before.complete && !after.complete)
        return {"comparison-stops", "The comparison would stop before the end of this symbol."};
    if (before.confirmed && !after.confirmed) return {"size-unconfirmed", "The original size would become unconfirmed."};
    return {};
}

// What another object could change: it can define the same static or variable, or use it. A function is certain when its
// name is external and its own bytes and references are the original's.
bool certain_function(const CreateModuleSymbol& symbol)
{
    return symbol.code && symbol.external && symbol.ordinary && !symbol.comdat && symbol.captured && symbol.complete &&
           symbol.score.percentages[0] == 100;
}
std::string unreadable_files(const CreateModuleCapture& capture)
{
    const auto others = capture.unreadable.size() - 1;
    return capture.unreadable.front().stamp.path +
        (others ? " and " + std::to_string(others) + (others == 1 ? " other file" : " other files") : std::string{});
}
std::string unreadable_owner(const CreateModuleCapture& capture, std::string_view subject)
{
    using Reason = CreateModuleUnreadable::Reason;
    const bool one = capture.unreadable.size() == 1;
    const auto reason = capture.unreadable.front().reason;
    const auto what = std::string(subject) + " can belong to " + unreadable_files(capture) + ", which ";
    if (!std::ranges::all_of(capture.unreadable, [&](const auto& file) { return file.reason == reason; }))
        return what + "are missing, unfinished or unreadable. Rebuild those files or take them out of the folder, and compare again.";
    if (reason == Reason::Missing)
        return what + (one ? "is missing. Build that file" : "are missing. Build those files") + " and compare again.";
    if (reason == Reason::Writing)
        return what + (one ? "is still being written. Compare again when it is" : "are still being written. Compare again when they are") + " finished.";
    return what + "could not be read. Rebuild " + (one ? "that file or take it" : "those files or take them") +
        " out of the folder, and compare again.";
}
// What the comparison could not read then can say now whose a symbol is.
void require_same_unreadable(const CreateModuleCapture& capture, std::string_view next)
{
    using Reason = CreateModuleUnreadable::Reason;
    for (const auto& unreadable : capture.unreadable)
        if (image_object_stamp(unreadable.file, unreadable.stamp.path, unreadable.stamp.member) != unreadable.stamp)
            throw ValidationError(unreadable.stamp.path +
                (unreadable.reason == Reason::Missing ? " was missing, and is back since the comparison. "
                 : unreadable.reason == Reason::Writing ? " was still being written, and changed or moved after the comparison. "
                 : " could not be read, and changed or moved after the comparison. ") + std::string(next));
}
constexpr std::string_view preview_again = "Compare the objects and preview Create module again.";
void require_current_objects(const CreateModulePlanData& plan, bool only_applied = false)
{
    for (const auto& object : plan.objects) {
        if (only_applied && !writes(object)) continue;
        const auto& input = object.input;
        if (input.file.empty() || image_object_stamp(input.file, input.stamp.path, input.stamp.member) == input.stamp)
            continue;
        const auto name = object.review.empty() ? std::string("(symbols unavailable)")
            : object.review.front().at("object_name").get<std::string>();
        refuse(input, name, "changed or moved after the preview", "Compare this object again and open a new preview");
    }
}
}
std::string create_module_mapping_digest(const ProjectReadView& model)
{
    return state_digest(model);
}
std::string create_module_mapping_digest(const ProjectReadView& model, const std::string& records)
{
    return state_digest(model, records);
}
std::string create_module_records_digest(const ProjectReadView& model)
{
    return records_digest(model);
}
ImageModeReport collect_create_module(const ProjectReadView& model, const PeImage& image, ImageModeOptions options, const NativeTaskControl* control)
{
    verify_project_image(model.image(),image);
    options.capture_create_module=true;
    options.changed_only=true;
    require_converted_relocations(model.materialize());
    return image_mode_report(model,image,std::move(options),control);
}
static std::shared_ptr<CreateModulePlanData> build_create_module_plan(
    const ProjectReadView& model, const PeImage& image, const ImageInputSnapshot& snapshot,
    std::span<const std::string> keys, const NativeTaskControl* control, std::string_view only_symbol,
    const CreateModulePlanData* reviewed = nullptr, std::span<const StableId> ticked = {}, bool count_only = false,
    bool check_stamps = true)
{
    const auto capture=snapshot.create_module_capture();
    if(!capture) throw ValidationError("Create module has no comparison inputs. Compare the objects with Create module preview first.");
    verify_project_image(model.image(),image);
    const auto& catalog = *capture->index;
    const bool same_revision = detail::ProjectReadAccess::same_retained_header(model, capture->source) &&
        detail::ProjectReadAccess::same_source(model, capture->source);
    // The same revision as the comparison has the comparison's digests; any other model is hashed once here.
    auto records = same_revision ? capture->records_sha256 : records_digest(model);
    const auto guard = same_revision ? catalog.guard : state_digest(model, records);
    if (capture->image_sha256 != image.sha256() || catalog.guard != guard) {
        const auto& source = capture->source;
        const auto changed = guard_change(model, catalog.guard, capture->records_sha256, source.diff_configuration().digest(),
                                          path_text(source.root()), "Preview");
        throw ValidationError(changed.empty() ? "The mapping changed. Preview Create module again." : changed);
    }
    if (!catalog.relocation_problem.empty()) throw ValidationError(catalog.relocation_problem);
    const auto named_index = detail::shared_named_index(model, image, control);
    auto plan = std::make_shared<CreateModulePlanData>();
    plan->snapshot = snapshot;
    plan->guard = guard;
    plan->records = std::move(records);
    plan->settings = model.diff_configuration().digest();
    plan->root = path_text(model.root());
    plan->source = catalog.source;
    plan->only_symbol = only_symbol;
    plan->explicit_selection = reviewed != nullptr;
    plan->count_only = count_only;
    plan->keys.assign(keys.begin(), keys.end());
    const auto& symbols = catalog.symbols;
    const auto& symbols_by_name = catalog.symbols_by_name;
    const auto& owned_names = catalog.owned_names;
    const auto& spans = catalog.spans;
    const auto& module_ids = catalog.module_ids;
    const auto& owners = catalog.owners;
    const auto& fields = catalog.fields;
    const auto count_name = [&](const std::string& name) {
        const auto at = catalog.names.find(name);
        return at == catalog.names.end() ? std::size_t{} : at->second;
    };
    std::unordered_set<std::string_view> fold_members;
    for (const auto& member : model.fold_members()) fold_members.insert(member.id);
    // A static that the module does not own, with its owner, as a note gives it; empty for any other target.
    const auto outside_static = [&](const StableId& target, const StableId& module) -> std::string {
        const auto original = symbols.find(target);
        if (original == symbols.end() || original->second->binding != SymbolBinding::Local) return {};
        if (original->second->contribution_id.empty()) return original->second->name + ", a static that no module owns";
        const auto& owner_id = owners.at(original->second->contribution_id)->module_id;
        if (owner_id == module) return {};
        const auto owner = module_ids.find(owner_id);
        return original->second->name + ", a static that module " + (owner == module_ids.end() ? owner_id : owner->second->name) + " owns";
    };
    // Make relocation stores the target that the mapping has at the original's address, whatever your object has there.
    const auto find_original_static = [&](NumberLeft& left, const StableId& module) {
        if (!left.original_is_address) return;
        const auto binding = named_index->binder().bind(Rva{left.original_value - image.image_base()});
        if (!binding) return;
        left.original_about = outside_static(binding->target_id, module);
        if (!left.original_about.empty() && symbols.at(binding->target_id)->contribution_id.empty()) left.unowned = binding->target_id;
    };
    // disagreeing_number, and its reason when the original points to a static this module does not own that has the name
    // of the static your pointer points to. Both read the same, so the static's owner is the explanation.
    const auto explain_disagreement = [&](NumberLeft& left, const diffzilla::detail::DataFieldEvidence& e, const StableId& module) {
        disagreeing_number(left, e, count_name(e.your_target));
        if (left.code != "disagrees" || left.original_target != left.your_target || left.original_addend != left.your_addend) return;
        auto about = outside_static(e.original_target_id, module);
        if (about.empty()) return;
        left.about = std::move(about);
        left.code = symbols.at(e.original_target_id)->contribution_id.empty() ? "static-unowned" : "static-elsewhere";
        left.reason = "The pointer at " + offset_text(e.offset) + " points to " + left.about +
                      ". A relocation to it " + (left.code == "static-unowned" ? "can" : "would") + " stop Export module, so it is left as a number.";
    };
    std::map<std::string, ProjectSymbol> planned_absolutes;
    SymbolClaims claimed;
    struct DeferredOverlap { std::size_t object; const CreateModuleSymbol* input; bool recovered = false; };
    std::vector<DeferredOverlap> deferred_overlaps;
    const auto allocation_for = [&](const AddedObject& object, const CreateModuleSymbol& s) -> std::optional<Contribution> {
        const LogicalSection* logical = nullptr;
        const auto end = std::uint64_t(s.start.value) + s.size;
        for (const auto& section : model.sections()) {
            ++plan->work;
            if (section.start.value > s.start.value || section.end < end) continue;
            if (logical) return {};
            logical = &section;
        }
        if (!logical) return {};
        // Storage wholly past the section's stored bytes is zero-filled at load: BSS in the original, whatever the object has.
        const auto kind=s.storage==Storage::Code?SectionKind::Code
            :s.storage==Storage::Bss || section_fill(image,s.start.value,end)==SectionFill::ZeroFilled?SectionKind::Bss
            :s.storage==Storage::ReadOnlyData?SectionKind::ReadOnlyData:SectionKind::Data;
        return Contribution{id("allocation",plan->source+s.symbol),object.module.id,logical->id,s.start,s.size,kind,1,false,
            plan->source+(s.extent==ExtentSource::FromObject?":size-from-object":":"+object.record)};
    };
    // Watcom lets a function run into the one behind it, and can leave only a `ret` for that one. While it had no name, the
    // allocation of the first function got its bytes. Named later, it belongs in there, as when both are added at once.
    const auto covering_allocation = [&](const AddedObject& object, const CreateModuleSymbol& s) -> StableId {
        if (!s.code || s.lead || !s.fields.empty() || object.new_module || toolchain_profile(model.toolchain()).names != NameScheme::Watcom) return {};
        const auto end = std::uint64_t(s.start.value) + s.size;
        const Contribution* owner = nullptr;
        for (const auto& [id, contribution] : owners)
            if (contribution->rva.value < s.start.value && s.start.value < std::uint64_t(contribution->rva.value) + contribution->size) owner = contribution;
        plan->work += owners.size();
        // Only the fill behind the function can be outside.
        if (const auto covered = owner ? std::uint64_t(owner->rva.value) + owner->size : end; covered < end) {
            if (end > UINT32_MAX || !image.file_offset(Rva{static_cast<std::uint32_t>(covered)}, end - covered)) return {};
            const auto rest = image.read(Rva{static_cast<std::uint32_t>(covered)}, static_cast<std::size_t>(end - covered));
            if (!diffzilla::detail::compiler_fill(rest, covered, toolchain_profile(model.toolchain()), true)) return {};
        }
        if (!owner || owner->module_id != object.module.id || owner->kind != SectionKind::Code || owner->comdat) return {};
        if (const auto field = fields.lower_bound(s.start.value); field != fields.end() && field->first < end) return {};
        for (const auto& [id, symbol] : symbols)
            if (symbol->contribution_id == owner->id && (!symbol->rva || symbol->size || symbol->rva->value >= s.start.value)) return {};
        return owner->id;
    };
    std::set<std::string, SelectionLess> selected, found;
    std::vector<std::size_t> inputs;
    for (auto key : keys) {
        std::ranges::replace(key, '\\', '/');
        if (!key.starts_with("object:"))
            key = path_text(std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(key.data()), key.size())).lexically_normal());
        if (!selected.insert(key).second) continue;
        if (const auto at = catalog.objects.find(key); at != catalog.objects.end()) {
            inputs.insert(inputs.end(), at->second.begin(), at->second.end());
            found.insert(std::move(key));
        }
    }
    if (keys.empty()) {
        inputs.resize(capture->objects.size());
        std::iota(inputs.begin(), inputs.end(), 0);
    } else {
        std::ranges::sort(inputs);
        inputs.erase(std::unique(inputs.begin(), inputs.end()), inputs.end());
    }
    std::map<std::string_view, const AddedObject*, std::less<>> prior_objects;
    if (reviewed)
        for (const auto& object : reviewed->objects)
            prior_objects.emplace(object.input.key, &object);
    const std::set<StableId> chosen(ticked.begin(), ticked.end());
    std::set<std::string> module_names;
    std::map<std::string,std::size_t> name_suffix;
    // The Object page's button for an object that has a module, as the workspace counts it: "Add 2 symbols to module
    // X…", "Add 1 symbol and 1 relocation to module X…", or "Add symbols to module X…" with nothing to add. It counts
    // the rows a review of the whole object can tick, so a one-symbol plan makes a count-only plan of the object, once
    // per object that needs the text.
    std::map<std::string, std::string, std::less<>> add_buttons;
    const auto add_button = [&](const AddedObject& object) -> std::string {
        if (const auto at = add_buttons.find(object.input.key); at != add_buttons.end()) return at->second;
        const std::array<std::string, 1> object_key{object.input.key};
        const auto counted = build_create_module_plan(model, image, snapshot, object_key, control, {}, nullptr, {}, true, check_stamps);
        plan->work += counted->work;
        std::size_t rows = 0, relocations = 0, constants = 0;
        if (const auto& objects = counted->preview.at("objects"); !objects.empty())
            for (const auto& row : objects.front().at("review_rows")) {
                (row.contains("constants") ? constants : rows) += row.value("selectable", false);
                if (const auto at = row.find("relocations"); at != row.end())
                    for (const auto& relocation : *at) relocations += relocation.value("selectable", false);
            }
        const auto count = added_counts(rows, constants, relocations);
        const auto text = "Add " + (rows + relocations + constants ? count : std::string("symbols")) + " to module " + object.module.name + "…";
        return add_buttons.emplace(object.input.key, text).first->second;
    };
    // Places across the plan. The first relocation that can be ticked at a place lists it: another name's row at that
    // place cannot be ticked, and neither can a row whose 4 bytes overlap a listed place. Two names of one table (a
    // folded copy) read the same 4 bytes, so a place where no row can be ticked is reported once, by the first name
    // that reads it.
    struct ListedPlace {
        std::string name;
        std::size_t serial = 0;
    };
    std::map<std::uint32_t, ListedPlace> proven_places;
    std::set<std::uint32_t> settled_places;
    std::size_t proof_serial = 0;
    // Data this object's own module already owns: a row for each relocation your object proves, ticked unless the
    // review chose otherwise, and a muted row with its reason where one cannot be stored.
    const auto prove = [&](AddedObject& object) {
        using Change = ProvenRelocation::Change;
        const auto relative = [](std::int64_t offset) {
            return offset < 0 ? "-" + offset_text(static_cast<std::uint64_t>(-offset)).substr(1) : offset_text(static_cast<std::uint64_t>(offset));
        };
        const auto mapping_target = [&](const ProjectReference& record) {
            if (const auto at = symbols.find(record.target_id); at != symbols.end()) return target_text(at->second->name, record.addend);
            if (record.target_id.starts_with("anchor:"))
                if (const auto owner = owners.find(record.target_id.substr(7)); owner != owners.end())
                    return value_text(image.image_base() + owner->second->rva.value + record.addend) + " (no name)";
            return target_text(record.target_id, record.addend);
        };
        // What one of your pointers leads to, before places are shared out across the plan.
        struct Outcome {
            enum class Kind { Nothing, Number, InMapping, NotAgreeing, Row } kind = Kind::Row;
            std::uint32_t source = 0;
            std::size_t serial = 0;
            bool original_is_address = false;
            // What the place reads as when another name lists the relocation there.
            std::string listed_before;
            NumberLeft number;
            ProvenRelocation row;
        };
        struct Owned {
            const CreateModuleSymbol* symbol = nullptr;
            const Contribution* allocation = nullptr;
            std::vector<Outcome> fields;
        };
        std::vector<Owned> owned;
        for (const auto& s : object.input.symbols()) {
            if (!only_symbol.empty() && s.symbol != only_symbol) continue;
            if (s.symbol.empty() || s.code || !s.ordinary || !s.captured || !s.complete || s.storage == Storage::Bss) continue;
            const auto original = symbols.find(s.symbol);
            if (original == symbols.end() || original->second->contribution_id.empty()) continue;
            // The gates of the symbol rows: a name several original symbols have, or your data paired with a function.
            if ((count_name(original->second->name) != 1 && s.pair.empty()) || original->second->kind == SymbolKind::Function)
                continue;
            const auto* allocation = owners.at(original->second->contribution_id);
            if (allocation->module_id != object.module.id || allocation->kind == SectionKind::Bss) continue;
            ++plan->work;
            std::map<std::uint32_t, std::uint32_t> overlapping;
            {
                std::vector<std::uint32_t> offsets;
                for (const auto& e : s.data_fields) offsets.push_back(e.offset);
                std::ranges::sort(offsets);
                for (std::size_t n = 1; n < offsets.size(); ++n)
                    if (offsets[n] != offsets[n - 1] && offsets[n] - offsets[n - 1] < 4) {
                        overlapping.try_emplace(offsets[n - 1], offsets[n]);
                        overlapping.try_emplace(offsets[n], offsets[n - 1]);
                    }
            }
            const auto end = std::uint64_t(allocation->rva.value) + allocation->size;
            Owned entry{&s, allocation, {}};
            for (const auto& e : s.data_fields) {
                ++plan->work;
                const auto source = static_cast<std::uint32_t>(s.start.value + e.offset);
                const auto p = offset_text(e.offset);
                const auto yours = target_text(e.your_target, e.your_addend);
                // Records at the 4 bytes, and records that overlap part of them.
                std::vector<const ProjectReference*> exact, partial;
                for (auto at = fields.lower_bound(source < 3 ? 0u : source - 3); at != fields.end() && at->first <= std::uint64_t(source) + 3; ++at)
                    for (const auto* record : at->second) (at->first == source ? exact : partial).push_back(record);
                const auto accepted = [](const ProjectReference* record) { return record->state == diffzilla::ReferenceState::Accepted; };
                const auto* existing = exact.size() == 1 ? exact.front() : nullptr;
                Outcome out;
                out.source = source;
                out.serial = ++proof_serial;
                out.original_is_address = e.original_is_address;
                out.listed_before = !existing ? "number" : existing->target_id.empty() ? "no-target" : "other-target";
                auto& row = out.row;
                row.definition = s.definition; row.offset = e.offset; row.original_value = e.original_value;
                row.target = e.your_target_id; row.target_name = e.your_target; row.addend = e.your_addend;
                const auto settle = [&](Outcome::Kind kind) {
                    out.kind = kind;
                    entry.fields.push_back(std::move(out));
                };
                if (!e.agrees || e.own_section) {
                    // A relocation the mapping has there is not changed. Without one, the pointer is a number already.
                    // A field into your own section that agrees is not counted as one that does not agree.
                    if (std::ranges::any_of(exact, accepted) || std::ranges::any_of(partial, accepted)) {
                        settle(e.agrees ? Outcome::Kind::Nothing : Outcome::Kind::NotAgreeing);
                        continue;
                    }
                    auto left = number_at(e, source);
                    left.listed = panel_lists(image, fields, allocation->rva.value, end, source);
                    find_original_static(left, object.module.id);
                    if (const auto other = overlapping.find(e.offset); other != overlapping.end()) {
                        left.code = "overlap";
                        left.reason = "The pointers at " + p + " and " + offset_text(other->second) + " overlap, so both are left as numbers.";
                    } else if (e.agrees) {
                        // A section of your object is never looked up by name in the mapping.
                        left.code = "own-section";
                        left.reason = own_section_reason(p, e.your_target);
                    } else explain_disagreement(left, e, object.module.id);
                    out.number = std::move(left);
                    settle(Outcome::Kind::Number);
                    continue;
                }
                if (existing && existing->state == diffzilla::ReferenceState::Rejected) {
                    // The strike-out stays.
                    auto left = number_at(e, source);
                    left.code = "struck-out";
                    left.reason = "You struck out the relocation at " + p + ", so the pointer is left as a number.";
                    out.number = std::move(left);
                    settle(Outcome::Kind::Number);
                    continue;
                }
                if (existing && accepted(existing) && existing->kind == RelocationKind::Dir32 &&
                    existing->target_id == e.your_target_id && existing->addend == e.your_addend) {
                    settle(Outcome::Kind::InMapping);
                    continue;
                }
                row.before = existing ? "no-target" : "number";
                const auto cannot = [&](std::string code, std::string reason) {
                    row.code = std::move(code);
                    row.reason = std::move(reason);
                };
                const auto target = symbols.find(e.your_target_id);
                const bool anchor = e.your_target_id.starts_with("anchor:") && owners.contains(e.your_target_id.substr(7));
                // Check does not count a struck-out relocation as overlapping, so only stored ones block a row.
                const auto overlaps = std::ranges::find_if(partial, accepted);
                if (exact.size() > 1) {
                    row.before = "other-target";
                    cannot("several", "The mapping has several relocations at " + p + ".");
                } else if (existing && existing->kind != RelocationKind::Dir32) {
                    row.before = "other-target";
                    if (!existing->target_id.empty()) row.before_target = mapping_target(*existing);
                    cannot("other-kind", "The mapping has another kind of relocation at " + p + ", so Add to module does not change it.");
                } else if (existing && !existing->target_id.empty()) {
                    row.before = "other-target";
                    row.before_target = mapping_target(*existing);
                    if (existing->target_id == e.your_target_id)
                        cannot("other-addend", "The mapping's relocation at " + p + " points to " + row.before_target +
                            " and your object's pointer to " + yours + ". Change relocation target… on the Symbol page changes it.");
                    else
                        cannot("other-target", "The mapping's relocation at " + p + " points to " + row.before_target +
                            ". Change relocation target… on the Symbol page changes it.");
                } else if (existing && existing->observed_absolute_value) {
                    // A target from your object would contradict the fixed value the record observed.
                    cannot("fixed-value-record", "The mapping's relocation at " + p + " has no target and records the fixed value " +
                        value_text(*existing->observed_absolute_value) + ", so Add to module does not change it.");
                } else if (overlaps != partial.end()) {
                    cannot("overlap-record", "The relocation at " + relative(std::int64_t((*overlaps)->source.value) - s.start.value) +
                        " overlaps the 4 bytes at " + p + ".");
                } else if (const auto other = overlapping.find(e.offset); other != overlapping.end()) {
                    cannot("overlap", "Your object's pointers at " + p + " and " + offset_text(other->second) + " overlap.");
                } else if (std::uint64_t(source) + 4 > end) {
                    cannot("past-end", "The 4 bytes at " + p + " go past the end of the module's bytes for " + s.object_name + ".");
                } else if (e.your_absolute_value) {
                    cannot("fixed-value", "The pointer at " + p + " is the fixed value " + e.your_target +
                        ". Add to module does not store fixed values in data a module already owns.");
                } else if (e.your_addend < std::numeric_limits<std::int32_t>::min() || e.your_addend > std::numeric_limits<std::int32_t>::max()) {
                    cannot("addend", "The pointer at " + p + " points too far from " + target_text(e.your_target, 0) + " to store as a relocation.");
                } else if (target == symbols.end() && !anchor) {
                    if (fold_members.contains(e.your_target_id))
                        cannot("folded", e.your_target + " is a folded function. A relocation to it cannot be stored yet.");
                    else if (e.your_target.empty())
                        cannot("no-symbol", "Your object's pointer at " + p + " has no target name.");
                    else
                        cannot("no-symbol", "The mapping has no symbol called " + e.your_target + ".");
                } else if (target != symbols.end() && target->second->binding == SymbolBinding::Local &&
                           (target->second->contribution_id.empty() ||
                            owners.at(target->second->contribution_id)->module_id != object.module.id)) {
                    const auto& name = target->second->name;
                    if (target->second->contribution_id.empty())
                        cannot("static-unowned", name + " is a static that no module owns. A relocation to it can stop Export module.");
                    else {
                        const auto& owner_id = owners.at(target->second->contribution_id)->module_id;
                        const auto owner = module_ids.find(owner_id);
                        cannot("static-elsewhere", name + " is a static that module " +
                            (owner == module_ids.end() ? owner_id : owner->second->name) + " owns. A relocation to it would stop Export module.");
                    }
                } else {
                    row.change = existing ? Change::GiveTarget : Change::Add;
                    row.selectable = true;
                    if (existing) {
                        row.code = "gives-target";
                        row.reason = "The mapping's relocation at " + p + " has no target. Ticking gives it " + yours + " as its target.";
                    }
                }
                if (existing) row.record = *existing;
                else {
                    row.record.id = id("field", plan->source + s.symbol + ":" + std::to_string(e.offset));
                    row.record.contribution_id = allocation->id;
                    row.record.source = Rva{source};
                    row.record.kind = RelocationKind::Dir32;
                    row.record.state = diffzilla::ReferenceState::Accepted;
                    row.record.provenance = plan->source + ":" + object.record;
                }
                settle(Outcome::Kind::Row);
            }
            owned.push_back(std::move(entry));
        }
        // A row that can be ticked lists its place for the plan, unless another name listed the place or 4 bytes
        // that overlap it first. Apply never stores two relocations whose bytes overlap.
        for (auto& entry : owned)
            for (auto& out : entry.fields) {
                if (out.kind != Outcome::Kind::Row || !out.row.selectable || proven_places.contains(out.source)) continue;
                const auto closest = proven_places.lower_bound(out.source < 3 ? 0u : out.source - 3);
                if (closest != proven_places.end() && closest->first <= std::uint64_t(out.source) + 3) {
                    out.row.selectable = false;
                    out.row.change = Change::None;
                    out.row.code = "listed-overlap";
                    out.row.reason = "The relocation that " + closest->second.name + " lists at " +
                        value_text(image.image_base() + closest->first) + " overlaps the 4 bytes at " + offset_text(out.row.offset) + ".";
                    continue;
                }
                proven_places.emplace(out.source, ListedPlace{entry.symbol->object_name, out.serial});
            }
        for (auto& entry : owned) {
            const auto& s = *entry.symbol;
            std::vector<NumberLeft> numbers;
            std::size_t not_agreeing = 0;
            for (auto& out : entry.fields) {
                if (const auto place = proven_places.find(out.source); place != proven_places.end() && place->second.serial != out.serial) {
                    // Another name lists the relocation here; this row is shown and cannot be ticked.
                    ProvenRelocation row;
                    row.definition = s.definition; row.offset = out.row.offset; row.original_value = out.row.original_value;
                    row.target = out.row.target; row.target_name = out.row.target_name; row.addend = out.row.addend;
                    row.before = out.listed_before;
                    row.code = "listed";
                    row.reason = place->second.name + " already lists the relocation at " + value_text(image.image_base() + out.source) + ".";
                    row.record.id = id("field", plan->source + s.symbol + ":" + std::to_string(out.row.offset));
                    row.record.contribution_id = entry.allocation->id;
                    row.record.source = Rva{out.source};
                    row.record.kind = RelocationKind::Dir32;
                    row.record.state = diffzilla::ReferenceState::Accepted;
                    object.proven.push_back(std::move(row));
                    continue;
                }
                const bool lists = out.kind == Outcome::Kind::Row && out.row.selectable;
                if (!lists && !settled_places.insert(out.source).second) continue;
                switch (out.kind) {
                case Outcome::Kind::Nothing: break;
                case Outcome::Kind::Number: numbers.push_back(std::move(out.number)); break;
                case Outcome::Kind::InMapping: ++object.in_mapping; break;
                case Outcome::Kind::NotAgreeing: ++not_agreeing; break;
                case Outcome::Kind::Row: {
                    auto& row = out.row;
                    if (row.selectable) {
                        row.record.target_id = row.target;
                        row.record.addend = row.addend;
                        if (out.original_is_address) row.record.observed_target = Rva{static_cast<std::uint32_t>(row.original_value - image.image_base())};
                        row.ticked = reviewed ? chosen.contains(row.record.id) : true;
                    }
                    object.proven.push_back(std::move(row));
                    break;
                }
                }
            }
            if (numbers.empty() && !not_agreeing) continue;
            std::ranges::sort(numbers, {}, &NumberLeft::offset);
            std::vector<std::string> notes;
            if (not_agreeing == 1)
                notes.push_back("1 pointer in " + s.object_name + " does not agree with the original. The mapping's relocation there is not changed.");
            else if (not_agreeing)
                notes.push_back(std::to_string(not_agreeing) + " pointers in " + s.object_name +
                    " do not agree with the original. The mapping's relocations there are not changed.");
            object.owned_numbers += numbers.size();
            object.not_agreeing += not_agreeing;
            object.shown[s.definition] = {std::move(numbers), std::move(notes)};
        }
    };
    const auto owner_of = [&](const CreateModuleSymbol& symbol) -> StableId {
        const auto at = symbols.find(symbol.symbol);
        return at == symbols.end() || at->second->contribution_id.empty() ? StableId{} : owners.at(at->second->contribution_id)->module_id;
    };
    // A static that several objects have is not this module's if the mapping has a use of it in another module, or gives
    // a function that uses it to one.
    std::optional<std::vector<std::pair<std::uint32_t, const StableId*>>> uses_by_module;
    const auto another_module_uses = [&](const AddedObject& object, const CreateModuleSymbol& symbol) {
        for (const auto& user : object.input.symbols())
            if (std::ranges::binary_search(symbol.used_by, user.definition))
                if (const auto owner = owner_of(user); !owner.empty() && owner != object.module.id) return true;
        if (!uses_by_module) {
            uses_by_module.emplace();
            for (const auto& reference : model.references()) {
                detail::task_checkpoint(control);
                if (reference.state == diffzilla::ReferenceState::Rejected) continue;
                const auto owner = owners.find(reference.contribution_id);
                if (owner == owners.end()) continue;
                if (reference.observed_target) uses_by_module->emplace_back(reference.observed_target->value, &owner->second->module_id);
                if (const auto target = symbols.find(reference.target_id); target != symbols.end() && target->second->rva)
                    uses_by_module->emplace_back(target->second->rva->value, &owner->second->module_id);
            }
            std::ranges::sort(*uses_by_module, {}, [](const auto& use) { return use.first; });
        }
        const auto first = std::ranges::lower_bound(*uses_by_module, symbol.start.value, {}, [](const auto& use) { return use.first; });
        for (auto at = first; at != uses_by_module->end() && at->first < std::uint64_t{symbol.start.value} + symbol.size; ++at)
            if (*at->second != object.module.id) return true;
        return false;
    };
    // The statics that several objects have need a function of the same module that uses them. Returns the definitions
    // of those without one.
    const auto statics_without_user = [&](const AddedObject& object) {
        std::set<std::size_t> certain, waiting;
        if (std::ranges::none_of(object.symbols, [](const auto& added) { return added.input.shared_static; })) return waiting;
        for (const auto& added : object.symbols) (added.input.shared_static ? waiting : certain).insert(added.input.definition);
        for (const auto& symbol : object.input.symbols())
            if (const auto owner = owner_of(symbol); !owner.empty() && owner == object.module.id) certain.insert(symbol.definition);
        for (bool again = true; again;) {
            again = false;
            for (const auto& added : object.symbols)
                if (waiting.contains(added.input.definition) && std::ranges::any_of(added.input.used_by, [&](auto user) { return certain.contains(user); })) {
                    waiting.erase(added.input.definition);
                    certain.insert(added.input.definition);
                    again = true;
                }
        }
        return waiting;
    };
    const auto needs_user = [](const AddedObject& object, const CreateModuleSymbol& symbol) {
        return object.input.path + ": " + symbol.object_name +
            " is a static in several objects. Add it together with a function that uses it, or after one.";
    };
    for (const auto index : inputs) {
        detail::task_checkpoint(control);
        const auto& input = capture->objects[index];
        ++plan->work;
        const auto mapped = catalog.modules.find(input.identity);
        const auto matching_modules = mapped == catalog.modules.end() ? std::size_t{} : mapped->second.size();
        const auto paired_symbol=std::ranges::find_if(input.symbols(),[](const auto& s){return !s.symbol.empty();});
        const auto label=paired_symbol!=input.symbols().end()?paired_symbol->object_name:input.symbols().empty()?std::string("(no symbols)"):input.symbols().front().object_name;
        AddedObject object;object.input=input;object.record=std::to_string(plan->objects.size()+1);
        if (const auto* name = name_that_is_no_text(input)) {
            // The preview and the mapping are UTF-8, so they cannot show this name.
            const auto shown = diffzilla::detail::printable_name(*name);
            const auto message = input.path + ": " + shown + " has a name that is not UTF-8. Rename it in your source and compare again.";
            object.input.captured_symbols.reset();
            leave_object(object, {{"name", shown}, {"code", "name-not-utf8"}, {"reason", message}, {"message", message}});
            plan->objects.push_back(std::move(object));
            continue;
        }
        const auto prior = prior_objects.find(input.key);
        try {
        if(!input.problem.empty()) throw ValidationError(input.problem);
        if(check_stamps && !input.file.empty() && image_object_stamp(input.file,input.stamp.path,input.stamp.member)!=input.stamp) {
            // The same code and sentence as when Apply finds the object changed after the preview.
            const auto message=input.path+": "+label+" changed or moved after the comparison. Compare the object at its current path and preview Create module again.";
            leave_object(object,{{"name",label},{"code","object-changed"},{"reason",message},{"message",message}});
            plan->objects.push_back(std::move(object));
            continue;
        }
        if(input.ambiguous || matching_modules > 1) refuse(input,label,"has several modules for this object path","Set one module's object path and compare again");
        if (!input.member.empty())
        {
            leave_object(object,{{"name",label},{"code","library-member"},{"reason","library-member"},
                {"message","Objects in libraries are not made modules yet"}});
            plan->objects.push_back(std::move(object));
            continue;
        }
        if(!input.module.empty()) {
            const auto at=module_ids.find(input.module);
            if(at==module_ids.end()) refuse(input,label,"has a missing module","Compare this object again");
            object.module=*at->second;
        } else if(matching_modules == 1) object.module = *mapped->second.front();
        else {
            object.new_module=true;
            auto path=std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(input.path.data()),input.path.size()));path.replace_extension();
            const auto base=path_text(path);auto name=base;
            auto& suffix=name_suffix[base];if(!suffix)suffix=2;
            while (module_names.contains(name) || catalog.module_names.contains(name)) name=base+" ("+std::to_string(suffix++)+")";
            module_names.insert(name);
            object.module={id("module",plan->source+input.key),std::move(name),input.path,{},ModuleOrigin::Object};
            if (prior != prior_objects.end() && prior->second->new_module) object.module = prior->second->module;
        }
        std::set<StableId> defined;
        for (const auto& s : input.symbols()) if (!s.symbol.empty()) defined.insert(s.symbol);
        std::optional<diffzilla::detail::TableLeads> tables;
        for(const auto& s:input.symbols()) {
            if (!only_symbol.empty() && s.symbol != only_symbol) continue;
            ++plan->work;
            const auto unrecorded_tables=[&] {
                if (!s.code || s.lead || s.symbol.empty()) return false;
                if (!tables) tables = diffzilla::detail::image_table_leads(model, image, control);
                return tables->at(s.start.value) != nullptr;
            };
            const auto leave=[&](std::string_view reason) {
                const std::string why = reason=="comdat" ? "is a COMDAT. Leave its owner unset until you decide"
                    : reason=="name-not-unique" ? "has several original symbols with this name. Choose which copy should own it before creating its module"
                    : reason=="kind-differs" ? "has a different kind in the original. Review its pair and compare again"
                    : reason=="overlaps-allocation" ? "overlaps bytes owned by a module. Review those bytes in the mapper before creating its module"
                    : reason=="overlaps-another-symbol" ? "overlaps bytes offered for another symbol in this preview. Check where both symbols end and compare again"
                    : reason=="section-unclear" ? "does not fit in one logical section. Review the sections and compare again"
                    : reason=="no-pair" ? "has no pair. Pair it with its original symbol and compare again"
                    : reason=="in-several-objects" && s.shared_static ? "is a static in several objects. Give it an allocation in the module of its object"
                    : reason=="in-several-objects" ? "is in several objects. Remove the stale object or choose the object that should own it"
                    : reason=="initializer-unproven" ? "is the static initializer of an object, and nothing shows that it is the one of this object. Name the function that follows it in the object, or give it an allocation in the module of its object"
                    : reason=="initializer-runs-on" ? "is a static initializer whose code goes on into code without a name. Name the function that starts there and compare again"
                    : unrecorded_tables() ? "has jump tables in front of it that the mapping does not record yet. Record them with symbol-leads and compare again before creating its module"
                    : "could not be compared to the end. Compare it again before creating its module";
                leave_symbol(object,s.definition,{{"name",s.object_name},{"symbol",s.symbol},{"code",reason},{"reason",reason},
                    {"message",input.path+": "+s.object_name+" "+why+"."}});
            };
            if(object.new_module && s.state=="ambiguous" && owned_names.contains(s.object_name))
                refuse(input,s.object_name,"has several original symbols and module ownership would lose this ambiguity",
                    "Give the intended original copy an allocation in the right module, then compare this object again");
            if(s.comdat) {
                // A COMDAT this module already owns has its owner decided: its row says so, and Add to module lists
                // the relocations your object proves in it.
                if(const auto at=symbols.find(s.symbol);!object.module.id.empty() && at!=symbols.end() && !at->second->contribution_id.empty()
                    && owners.at(at->second->contribution_id)->module_id==object.module.id) continue;
                leave("comdat");continue;
            }
            if(s.symbol.empty()) {leave(s.state=="ambiguous"?"name-not-unique":s.state=="several-objects"?"in-several-objects":"no-pair");continue;}
            const auto at=symbols.find(s.symbol);
            if(at==symbols.end()) refuse(input,s.object_name,"has lost its original symbol","Compare this object again");
            const auto& original=*at->second;
            if(count_name(original.name)!=1 && s.pair.empty() && !detail::static_initializer_name(original.name)) {leave("name-not-unique");continue;}
            if(!original.contribution_id.empty()) {
                const auto owner=owners.at(original.contribution_id);
                if(owner->module_id!=object.module.id) {
                    object.issues.try_emplace(s.definition,std::nullopt);
                    object.other.push_back({{"name",s.object_name},{"symbol",s.symbol},{"module",owner->module_id}});
                }
                continue;
            }
            if(s.shared_static && another_module_uses(object,s)) {leave("in-several-objects");continue;}
            if((original.kind==SymbolKind::Function)!=s.code || (s.code && s.storage!=Storage::Code)) {leave("kind-differs");continue;}
            if(s.state=="incomplete" && !s.complete && detail::static_initializer_name(original.name)) {leave("initializer-unproven");continue;}
            if(!s.captured || !s.complete || !s.size) {leave("discovery-limited");continue;}
            const auto discovery = s.code ? named_index->discover(image, s.entry(), control) : nullptr;
            if(discovery && discovery->limited) {leave("discovery-limited");continue;}
            const auto last=std::uint64_t(s.start.value)+s.size;
            if(discovery && detail::static_initializer_name(original.name)
                && std::ranges::any_of(discovery->executable,[&](const auto& span){return span.start.value==last;})) {leave("initializer-runs-on");continue;}
            auto overlap=spans.lower_bound(static_cast<std::uint32_t>(std::min<std::uint64_t>(last,UINT32_MAX)));
            StableId existing_owner;
            if(overlap!=spans.begin() && std::prev(overlap)->second>s.start.value) {
                existing_owner=covering_allocation(object,s);
                if(existing_owner.empty()) {leave("overlaps-allocation");continue;}
            }
            // A changed selection can replay a recovered offer, but cannot promote a row that was not offered.
            bool defer = overlaps_claim(claimed,s);
            if (prior != prior_objects.end()) {
                const auto& old = *prior->second;
                if (std::ranges::binary_search(old.recovered_overlaps,s.definition)) defer = true;
                if (const auto at = old.review_rows.find(s.definition);at != old.review_rows.end()) {
                    const auto& row = old.review[at->second];
                    const auto code = row.value("code",std::string{});
                    if (code=="overlaps-another-symbol" || code=="not-rechecked-after-overlap") defer = true;
                }
            }
            if (defer) {
                deferred_overlaps.push_back({plan->objects.size(),&s});
                leave("overlaps-another-symbol");continue;
            }
            auto allocation = allocation_for(object,s);
            if(!allocation) {leave("section-unclear");continue;}
            AddedSymbol added;added.input=s;added.allocation=std::move(*allocation);added.existing_owner=std::move(existing_owner);
            added.has_jump_table = discovery && !discovery->tables.empty();
            if (discovery)
                for (const auto& edge : discovery->edges)
                    if (edge.kind == DiscoveryEdgeKind::Fallthrough && edge.target.value == last) {
                        added.fallthrough = edge.target;
                        break;
                    }
            for(const auto& mask:s.masks) if(write_csv(mask_header,{mask_row(plan->source,s,mask,object.module.id)}).size()-write_csv(mask_header,{}).size()>4096)
                refuse(input,s.object_name,"has a mask that cannot fit in one mapping record","Shorten the mask's note and preview Create module again");
            // used catches two fields at one offset; stored is what the carry loop below must not carry.
            std::set<std::uint32_t> used, stored;
            // Data: what the original's bytes are at each of your fields, and fields of yours that overlap.
            std::map<std::uint32_t, const diffzilla::detail::DataFieldEvidence*> evidence;
            std::map<std::uint32_t, std::uint32_t> overlapping;
            if (!s.code) {
                for (const auto& e : s.data_fields) evidence.emplace(e.offset, &e);
                std::vector<std::uint32_t> offsets;
                for (const auto& field : s.fields) offsets.push_back(field.offset);
                std::ranges::sort(offsets);
                for (std::size_t n = 1; n < offsets.size(); ++n)
                    if (offsets[n] != offsets[n - 1] && offsets[n] - offsets[n - 1] < 4) {
                        overlapping.try_emplace(offsets[n - 1], offsets[n]);
                        overlapping.try_emplace(offsets[n], offsets[n - 1]);
                    }
            }
            for(const auto& field:s.fields) {
                ++plan->work;
                if(field.type!=6 && field.type!=20) refuse(input,s.object_name,"has a relocation Create module cannot store","Leave it without a module and review its relocations");
                if(field.width!=4 || std::uint64_t(field.offset)+4>s.size || !used.insert(field.offset).second)
                    refuse(input,s.object_name,"has overlapping or incomplete relocations","Review its relocations and compare again");
                ProjectReference r;
                r.id=id("field",plan->source+s.symbol+":"+std::to_string(field.offset)); r.contribution_id=added.allocation.id;
                r.source=Rva{s.start.value+field.offset};r.kind=field.type==6?RelocationKind::Dir32:RelocationKind::Rel32;
                r.target_id=field.native_target;r.addend=field.addend;r.state=diffzilla::ReferenceState::Accepted;r.provenance=plan->source+":"+object.record;
                // Data never stores a relocation that Check would refuse: such a pointer is left as a number.
                std::optional<StaticField> pending;
                if (!s.code) {
                    const auto at_offset = evidence.find(field.offset);
                    const auto* e = at_offset == evidence.end() ? nullptr : at_offset->second;
                    NumberLeft left;
                    if (e) left = number_at(*e, r.source.value);
                    else {
                        left.offset = field.offset; left.source = r.source.value;
                        left.your_target = field.target_name; left.your_addend = field.addend;
                    }
                    // The new allocation starts at the symbol.
                    left.listed = panel_lists(image, fields, s.start.value, last, r.source.value);
                    find_original_static(left, object.module.id);
                    const auto p = offset_text(field.offset);
                    const auto yours = target_text(left.your_target, left.your_addend);
                    const auto number = [&](std::string code, std::string reason) {
                        left.code = std::move(code); left.reason = std::move(reason);
                    };
                    if (const auto other = overlapping.find(field.offset); other != overlapping.end()) {
                        number("overlap", "The pointers at " + p + " and " + offset_text(other->second) + " overlap, so both are left as numbers.");
                    } else if (s.storage == Storage::Bss) {
                        number("bss", s.object_name + " has no initialized bytes, so the pointer at " + p + " is left as a number.");
                    } else if (field.state == ReferenceState::Observed) {
                        if (!e) refuse(input,s.object_name,"has a data field that is not yet a relocation","Review its data relocations and compare again");
                        explain_disagreement(left, *e, object.module.id);
                    } else if (e && e->own_section) {
                        // A section of your object is never looked up by name in the mapping, even when one agrees.
                        number("own-section", own_section_reason(p, e->your_target));
                    } else if (!field.target_absolute_value) {
                        const auto target = symbols.find(r.target_id);
                        const bool anchor = r.target_id.starts_with("anchor:") && owners.contains(r.target_id.substr(7));
                        const auto* existing = [&]() -> const ProjectReference* {
                            const auto old = fields.find(r.source.value);
                            return old == fields.end() || old->second.size() != 1 ? nullptr : old->second.front();
                        }();
                        if (field.addend < std::numeric_limits<std::int32_t>::min() || field.addend > std::numeric_limits<std::int32_t>::max())
                            number("addend", "The pointer at " + p + " points too far from " + target_text(left.your_target, 0) +
                                " to store as a relocation, so it is left as a number.");
                        else if (target == symbols.end() && !anchor) {
                            if (fold_members.contains(r.target_id)) {
                                left.about = left.your_target + ", a folded function";
                                number("folded", "The pointer at " + p + " points to " + left.about +
                                    ". A relocation to it cannot be stored yet, so it is left as a number.");
                            } else if (left.your_target.empty())
                                number("no-symbol", no_name_reason(p));
                            else
                                number("no-symbol", "The pointer at " + p + " points to " + yours + " in your object, and the mapping has no symbol called " +
                                    left.your_target + ", so it is left as a number.");
                        } else if (target != symbols.end() && target->second->binding == SymbolBinding::Local &&
                                   (target->second->contribution_id.empty() ||
                                    owners.at(target->second->contribution_id)->module_id != object.module.id)) {
                            const auto& name = target->second->name;
                            if (!target->second->contribution_id.empty()) {
                                const auto owner = module_ids.find(owners.at(target->second->contribution_id)->module_id);
                                left.about = name + ", a static that module " +
                                    (owner == module_ids.end() ? owners.at(target->second->contribution_id)->module_id : owner->second->name) + " owns";
                                number("static-elsewhere", "The pointer at " + p + " points to " + left.about +
                                    ". A relocation to it would stop Export module, so it is left as a number.");
                            } else if (!defined.contains(target->second->id)) {
                                left.about = name + ", a static that no module owns";
                                number("static-unowned", "The pointer at " + p + " points to " + left.about +
                                    ". A relocation to it can stop Export module, so it is left as a number.");
                            } else if (existing && existing->contribution_id.empty() && existing->state == diffzilla::ReferenceState::Rejected) {
                                number("struck-out", "You struck out the relocation at " + p + ", so the pointer is left as a number.");
                            } else {
                                // Stored while the static is added too; settle_statics decides before each trial.
                                auto later = left;
                                later.code = "static-not-ticked";
                                later.static_name = name;
                                later.static_symbol = target->second->id;
                                // A one-symbol review lists no row for the static, so it cannot be ticked there.
                                if (!plan->only_symbol.empty() && target->second->id != plan->only_symbol) {
                                    later.store_with = object.new_module ? std::string("Create module…") : add_button(object);
                                    later.about = name + ", a static this object adds";
                                    later.reason = "The pointer at " + p + " points to " + later.about + ", so it is left as a number. Use " +
                                        later.store_with + " on the Object page to store it with " + name + ".";
                                } else {
                                    later.about = name + ", a static in this object that is not ticked";
                                    later.reason = "The pointer at " + p + " points to " + name + ", a static in this object that is not ticked, so it is left as a number. Tick " +
                                        name + " too to store it.";
                                }
                                pending = StaticField{r.id, target->second->id, name, std::move(later)};
                            }
                        } else if (existing && existing->contribution_id.empty() && existing->state == diffzilla::ReferenceState::Rejected) {
                            number("struck-out", "You struck out the relocation at " + p + ", so the pointer is left as a number.");
                        }
                    }
                    if (!left.code.empty()) {
                        added.numbers.push_back(std::move(left));
                        continue;
                    }
                }
                if(field.target_absolute_value) {
                    const auto value=*field.target_absolute_value;
                    if(field.type!=6 || field.addend < -std::int64_t(value) || field.addend > std::int64_t(UINT32_MAX)-value || field.target_name.empty())
                        refuse(input,s.object_name,"has an absolute relocation Create module cannot store","Review its relocation target and compare again");
                    const auto observed=std::int64_t(value)+field.addend;
                    if(observed<0 || observed>UINT32_MAX)
                        refuse(input,s.object_name,"has an absolute relocation Create module cannot store","Review its relocation target and compare again");
                    // This is the fixed expression the comparison proved, including
                    // the object's SEH declaration. It has no original byte address.
                    const ProjectSymbol* absolute=nullptr;
                    if(!field.native_target.empty()) {
                        if(const auto target=symbols.find(field.native_target);target!=symbols.end()) absolute=target->second;
                        if(!absolute || absolute->absolute_value!=field.target_absolute_value)
                            refuse(input,s.object_name,"has lost the absolute symbol used by the comparison","Compare the object again");
                    } else if(count_name(field.target_name)) {
                        if(count_name(field.target_name)!=1)
                            refuse(input,s.object_name,"has several original symbols named "+field.target_name,"Choose its relocation target and compare again");
                        absolute=symbols_by_name.at(field.target_name);
                        if(absolute->absolute_value!=field.target_absolute_value || absolute->binding!=SymbolBinding::External)
                            refuse(input,s.object_name,"uses a different fixed value for "+field.target_name,"Review its relocation target and compare again");
                    } else {
                        auto existing=planned_absolutes.find(field.target_name);
                        if(existing==planned_absolutes.end()) {
                            ProjectSymbol target;target.id=id("absolute",plan->source+":"+std::to_string(field.target_name.size())+":"+field.target_name+":"+std::to_string(value));
                            target.name=field.target_name;target.absolute_value=value;target.kind=SymbolKind::Data;
                            target.provenance=plan->source+":"+object.record;
                            existing=planned_absolutes.emplace(field.target_name,std::move(target)).first;
                            object.absolute_symbols.push_back(existing->second);
                        }
                        if(existing->second.absolute_value!=field.target_absolute_value)
                            refuse(input,s.object_name,"uses another fixed value for "+field.target_name,"Review its relocation target and compare again");
                        absolute=&existing->second;
                    }
                    r.target_id=absolute->id;r.observed_absolute_value=static_cast<std::uint32_t>(observed);
                } else if(field.observed_address && *field.observed_address>=image.image_base() && *field.observed_address-image.image_base()<image.image_size())
                    r.observed_target=Rva{static_cast<std::uint32_t>(*field.observed_address-image.image_base())};
                else if(field.target_address) {
                    if(*field.target_address>UINT32_MAX || field.addend < -static_cast<std::int64_t>(*field.target_address)
                        || field.addend > std::int64_t(UINT32_MAX)-static_cast<std::int64_t>(*field.target_address))
                        refuse(input,s.object_name,"has a relocation destination outside the original image","Review its relocation target and compare again");
                    const auto observed=static_cast<std::int64_t>(*field.target_address)+field.addend;
                    if(observed<image.image_base() || observed-image.image_base()>=image.image_size())
                        refuse(input,s.object_name,"has a relocation destination outside the original image","Review its relocation target and compare again");
                    r.observed_target=Rva{static_cast<std::uint32_t>(observed-image.image_base())};
                }
                if(field.state==ReferenceState::Observed) refuse(input,s.object_name,"has a data field that is not yet a relocation","Review its data relocations and compare again");
                // The comparison gives an address without a name as an offset from the symbol before it. If that is a static
                // of another module, the code doesn't refer to it, so the relocation has no target yet, as after a scan.
                if(const auto target=symbols.find(r.target_id);s.code && target!=symbols.end() && target->second->binding==SymbolBinding::Local
                    && target->second->rva && r.observed_target && *r.observed_target!=*target->second->rva && !fields.contains(r.source.value)) {
                    const auto owner=owners.find(target->second->contribution_id);
                    if(owner!=owners.end() ? owner->second->module_id!=object.module.id : !defined.contains(target->second->id)) {r.target_id.clear();r.addend=0;}
                }
                if(const auto old=fields.find(r.source.value);old!=fields.end()) {
                    if(old->second.size()!=1) refuse(input,s.object_name,"has several relocations at one address","Review its relocations and compare again");
                    const auto& existing=*old->second[0];
                    if(!existing.contribution_id.empty() || existing.kind!=r.kind || existing.target_id!=r.target_id || existing.addend!=r.addend || existing.state!=r.state)
                        refuse(input,s.object_name,"has a relocation different from the comparison","Review its relocations and compare again");
                    r=existing;r.contribution_id=added.allocation.id;added.existing_fields.insert(r.id);
                }
                stored.insert(field.offset);
                if (pending) { pending->field = r.id; added.statics.push_back(std::move(*pending)); }
                added.fields.push_back(std::move(r));
            }
            // A struck-out record where a pointer is left as a number moves with the symbol, still struck out.
            for(auto old=fields.lower_bound(s.start.value);old!=fields.end() && old->first<last;++old)
                if(!stored.contains(old->first-s.start.value)) {
                    if(old->second.size()!=1 || !old->second.front()->contribution_id.empty()
                        || old->second.front()->state!=diffzilla::ReferenceState::Rejected || std::uint64_t(old->first)+4>last)
                        refuse(input,s.object_name,"has a stored relocation the comparison did not use","Review its relocations and compare again");
                    auto field=*old->second.front();field.contribution_id=added.allocation.id;
                    added.existing_fields.insert(field.id);added.fields.push_back(std::move(field));
                }
            claimed.emplace(s.start.value,SymbolClaim{last,plan->objects.size(),s.definition});
            object.symbols.push_back(std::move(added));
        }
        } catch(const ValidationError& error) {
            for(const auto& added:object.symbols) claimed.erase(added.allocation.rva.value);
            for(const auto& absolute:object.absolute_symbols) planned_absolutes.erase(absolute.name);
            if(object.new_module) module_names.erase(object.module.name);
            object.module={};object.new_module=false;object.symbols.clear();object.absolute_symbols.clear();object.other=Json::array();
            leave_object(object,{{"name",label},{"code","object-left-alone"},{"reason",error.what()},{"message",error.what()}});
        }
        // A reviewed build leaves alone again each object the preview left alone after its code layout rounds, before
        // that object lists any place, so the other objects list the same relocations as the review showed.
        if (prior != prior_objects.end() && prior->second->object_refusal) {
            const auto& row = prior->second->left.front();
            const auto& code = row.at("code");
            if (code=="layout-rounds-exhausted" || code=="depends-on-left-alone") {
                object.module={};object.new_module=false;object.symbols.clear();object.absolute_symbols.clear();object.other=Json::array();object.shown.clear();
                object.proven.clear();object.static_pointers.clear();object.owned_numbers=object.in_mapping=object.not_agreeing=0;
                leave_object(object,row);
            }
        }
        // A new module owns nothing yet.
        if(!object.module.id.empty() && !object.new_module) prove(object);
        plan->objects.push_back(std::move(object));
    }
    for(const auto& key:selected) if(!found.contains(key)) {
        AddedObject object;object.input.key=key;object.input.path=key;object.input.identity=key;object.record=std::to_string(plan->objects.size()+1);
        const auto reason=key+": (symbols unavailable) is absent from the comparison. Compare this object at its current path and preview Create module again.";
        leave_object(object,{{"name","(symbols unavailable)"},{"code","object-absent"},{"reason",reason},{"message",reason}});
        plan->objects.push_back(std::move(object));
    }
    for (auto& object : plan->objects) {
        if (std::ranges::none_of(object.symbols, [](const auto& symbol) { return symbol.fallthrough.has_value(); })) continue;
        const auto rebuilt = snapshot.object(object.input.path, object.input.member);
        if (!rebuilt) continue;
        const auto definitions = rebuilt->symbols();
        std::map<std::uint32_t, const AddedSymbol*> code;
        for (const auto& symbol : object.symbols)
            if (symbol.input.code) code.emplace(symbol.input.entry().value, &symbol);
        for (auto& symbol : object.symbols) {
            if (!symbol.fallthrough) continue;
            const auto successor = code.find(symbol.fallthrough->value);
            if (successor == code.end() || successor->second->allocation.section_id != symbol.allocation.section_id) continue;
            const auto& next = *successor->second;
            if (symbol.input.definition >= definitions.size() || next.input.definition >= definitions.size()) continue;
            const auto& from = definitions[symbol.input.definition];
            const auto& to = definitions[next.input.definition];
            // Pair identities were established in the retained comparison. Test
            // only whether the two definitions are adjacent in that object.
            if (!from.section || from.section != to.section || std::uint64_t(from.value) + symbol.input.size - symbol.input.lead != to.value) continue;
            symbol.successor = next.input.symbol;
            symbol.successor_name = next.input.object_name;
            object.fallthrough_requirements.push_back({symbol.input.definition, symbol.successor,
                symbol.input.object_name, symbol.successor_name});
        }
    }
    const auto& predecessors = catalog.predecessors;
    std::optional<ScoreScope> scoped;
    try {
        scoped = score_scope(model, catalog, *plan, capture->comparison, control);
    } catch (const ValidationError&) {
        // If the projection cannot be validated, compare against the original context.
    }
    std::optional<Project> trial_base;
    const auto flat = [&]() -> const Project& {
        if (scoped) return scoped->project;
        if (!trial_base) trial_base.emplace(model.materialize());
        return *trial_base;
    };
    const auto score_trial = [&] {
        if (scoped) try {
            return trial_scores(scoped->project, image, *plan, *capture, scoped->inputs, control);
        } catch (const ValidationError&) {
            scoped.reset();
        }
        return trial_scores(flat(), image, *plan, *capture, snapshot, control);
    };
    // The code and the message, with the object's path, of a layout problem; an empty code when there is none.
    const auto check_layout = [&](const AddedObject& object, const AddedSymbol& symbol,
                                  const std::set<StableId>& selected_ids, detail::CodeLayoutContext& layout) {
        RowReason problem;
        std::string other;
        if (!symbol.successor.empty() && !selected_ids.contains(symbol.successor)) {
            problem.code = "needs-successor";
            other = symbol.successor_name;
        } else try {
            problem.code = layout_problem(symbol, layout, predecessors, control);
        } catch (const ValidationError& error) {
            problem.code = "layout-check-unfinished";
            other = error.what();
        }
        if (!problem.code.empty())
            problem.text = object.input.path + ": " + layout_sentence(problem.code, symbol.input.object_name, other);
        return problem;
    };
    const auto selected_ids = [&] {
        std::set<StableId> ids;
        for (const auto& object : plan->objects)
            for (const auto& symbol : object.symbols) ids.insert(symbol.input.symbol);
        return ids;
    };
    std::size_t functions=0;for(const auto& object:plan->objects)for(const auto& symbol:object.symbols)functions+=symbol.input.code;
    if (functions && !reviewed) {
        const auto rounds=layout_rounds_for_testing.value_or(functions);
        bool stable=false;
        for(std::size_t round=0;round<rounds;++round) {
            detail::task_checkpoint(control);
            settle_statics(plan->objects);
            prepare_layout(*plan);
            const auto ids = selected_ids();
            plan->work+=flat().symbols.size()+flat().contributions.size()+flat().references.size()+plan->objects.size();
            auto trial=flat();install(trial,*plan,control);
            detail::CodeLayoutContext layout(trial,image);
            std::size_t dropped=0,remaining=0;
            for(auto& object:plan->objects) {
                std::erase_if(object.symbols,[&](const auto& symbol) {
                    if(!symbol.input.code)return false;
                    const auto problem = check_layout(object, symbol, ids, layout);
                    if (problem.code.empty()) {
                        ++remaining;return false;
                    }
                    leave_symbol(object,symbol.input.definition,{{"name",symbol.input.object_name},{"symbol",symbol.input.symbol},
                        {"code",problem.code},{"reason",problem.text},{"message",problem.text}});
                    ++dropped;return true;
                });
            }
            plan->work+=layout.work().owner_candidates+layout.work().owner_records_prepared;
            if(!dropped || !remaining){stable=true;break;}
        }
        if(!stable) {
            std::vector<std::string> problems(plan->objects.size()),codes(plan->objects.size());std::deque<std::size_t> pending;
            std::unordered_map<std::string,std::pair<std::size_t,std::string>> absolute_owner;
            for(std::size_t n=0;n<plan->objects.size();++n)for(const auto& symbol:plan->objects[n].absolute_symbols)
                absolute_owner.emplace(symbol.id,std::pair{n,symbol.name});
            struct Dependent {std::size_t object;std::string symbol,target;};
            std::vector<std::vector<Dependent>> dependents(plan->objects.size());
            for(std::size_t n=0;n<plan->objects.size();++n) {
                const auto& object=plan->objects[n];
                for(const auto& symbol:object.symbols) {
                    if(symbol.input.code && problems[n].empty()) {
                        problems[n]=object.input.path+": "+symbol.input.object_name+" could not finish the code layout check. Review its code layout and preview Create module again.";
                        codes[n]="layout-rounds-exhausted";
                        pending.push_back(n);
                    }
                    for(const auto& field:symbol.fields) {
                        ++plan->work;
                        if(const auto at=absolute_owner.find(field.target_id);at!=absolute_owner.end() && at->second.first!=n)
                            dependents[at->second.first].push_back({n,symbol.input.object_name,at->second.second});
                    }
                }
            }
            while(!pending.empty()) {
                const auto failed=pending.front();pending.pop_front();
                for(const auto& dependent:dependents[failed]) {++plan->work;if(problems[dependent.object].empty()) {
                    problems[dependent.object]=plan->objects[dependent.object].input.path+": "+dependent.symbol+" uses "+dependent.target+" from "+plan->objects[failed].input.path+", which was left alone. Compare both objects and preview Create module again.";
                    codes[dependent.object]="depends-on-left-alone";
                    pending.push_back(dependent.object);
                }}
            }
            bool released=false;
            for(std::size_t n=0;n<plan->objects.size();++n)if(!problems[n].empty()) {
                auto& object=plan->objects[n];
                // The object's rows, its numbers and counts, and places where the mapping's relocation already agrees
                // were all shared out across the plan. Left alone, it shows none of them, so the places are free again.
                released|=(!object.module.id.empty() && !object.new_module) || !object.proven.empty() || !object.shown.empty()
                    || object.owned_numbers || object.in_mapping || object.not_agreeing;
                object.module={};object.new_module=false;object.symbols.clear();object.absolute_symbols.clear();object.other=Json::array();object.shown.clear();
                object.proven.clear();object.static_pointers.clear();object.owned_numbers=object.in_mapping=object.not_agreeing=0;
                leave_object(object,{{"name","(object left alone)"},{"code",codes[n]},{"reason",problems[n]},{"message",problems[n]}});
            }
            // An object left alone writes nothing, so the places it listed are free again: the other objects list
            // their relocations anew.
            if(released) {
                proven_places.clear();settled_places.clear();
                for(auto& object:plan->objects) {
                    if(object.module.id.empty() || object.new_module) continue;
                    std::erase_if(object.shown,[&](const auto& entry) {
                        return std::ranges::none_of(object.symbols,[&](const auto& symbol){return symbol.input.definition==entry.first;});
                    });
                    object.proven.clear();object.owned_numbers=object.in_mapping=object.not_agreeing=0;
                    prove(object);
                }
            }
        }
    }
    const auto reviewed_row = [&](const AddedObject& object, std::size_t definition) -> const Json* {
        const auto prior = prior_objects.find(object.input.key);
        if (prior == prior_objects.end()) return nullptr;
        const auto at = prior->second->review_rows.find(definition);
        return at == prior->second->review_rows.end() ? nullptr : &prior->second->review[at->second];
    };
    const auto deferred_row = [&](const DeferredOverlap& deferred) -> Json* {
        auto* row = left_row(plan->objects[deferred.object],deferred.input->definition);
        return row && row->at("code")=="overlaps-another-symbol" ? row : nullptr;
    };
    if (!deferred_overlaps.empty()) {
        // Start from the layout survivors, not the provisional claims. Try the deferred rows once in original order.
        // Only ordinary, relocation-free data in a non-code PE section can join these survivors without rebuilding
        // code layout, shared fixed values, or a static pointer already settled in the layout rounds.
        // An existing or offered code allocation can have a direct edge into the new data, not just to its start.
        // A compare does not index unresolved cross-allocation edges. Do not retry when that would require walking code.
        bool may_recover = predecessors.empty();
        claimed.clear();
        for (std::size_t n=0;n<plan->objects.size();++n) {
            detail::task_checkpoint(control);
            const auto& object=plan->objects[n];
            for (const auto& symbol : object.symbols) {
                ++plan->work;
                const auto* old = reviewed_row(object,symbol.input.definition);
                if (reviewed && (!old || !old->at("selectable").get<bool>())) continue;
                const auto start = symbol.allocation.rva.value;
                claimed.emplace(start,SymbolClaim{std::uint64_t(start)+symbol.allocation.size,n,symbol.input.definition});
                // Check visits Code allocations, including allocations for data defined in executable storage.
                may_recover &= symbol.allocation.kind != SectionKind::Code;
            }
        }
        for (auto& deferred : deferred_overlaps) {
            if (!may_recover) break;
            detail::task_checkpoint(control);
            ++plan->work;
            if (!deferred_row(deferred)) continue;
            auto& object = plan->objects[deferred.object];
            const auto& s = *deferred.input;
            if (reviewed) {
                const auto& old = *prior_objects.at(object.input.key);
                if (!std::ranges::binary_search(old.recovered_overlaps,s.definition)) continue;
                const auto* row = reviewed_row(object,s.definition);
                if (!row || !row->at("selectable").get<bool>()) continue;
            }
            if (overlaps_claim(claimed,s) || s.code || !s.ordinary || !s.pair.empty() || !s.masks.empty() ||
                !s.fields.empty() || !s.data_fields.empty() || (s.storage!=Storage::Data && s.storage!=Storage::ReadOnlyData) ||
                symbols.at(s.symbol)->binding!=SymbolBinding::External) continue;
            if (!image.file_offset(s.start,s.size)) continue;
            const auto start=s.start.value;
            const auto end=std::uint64_t(start)+s.size;
            const auto at=fields.lower_bound(start<3?0:start-3);
            if (at!=fields.end() && at->first<end) continue;
            constexpr std::uint32_t code_or_executable = 0x00000020u | 0x20000000u;
            if (!std::ranges::any_of(image.sections(),[&](const auto& section) {
                    return !(section.characteristics & code_or_executable) && section.rva<=start &&
                        end<=std::uint64_t(section.rva)+loaded_section_size(section);
                })) continue;
            auto allocation = allocation_for(object,s);
            if (!allocation) continue;
            AddedSymbol added;added.input=s;added.allocation=std::move(*allocation);
            object.symbols.push_back(std::move(added));
            object.recovered_overlaps.push_back(s.definition);
            claimed.emplace(start,SymbolClaim{end,deferred.object,s.definition});
            deferred.recovered = true;
        }
        for (auto& object : plan->objects) if (!object.recovered_overlaps.empty()) {
            std::ranges::sort(object.recovered_overlaps);
            std::ranges::sort(object.symbols,{},[](const auto& added) { return added.input.definition; });
        }
    }
    plan->digest = sha256(guard + plan->source);
    const auto before_scores = [&](const AddedObject& object, const CreateModuleSymbol& symbol,
                                   const std::map<ScoreKey, CreateModuleScore>& scores) {
        const auto at = scores.find({object.input.path, object.input.member, symbol.definition});
        return at == scores.end() ? CreateModuleScore{} : at->second;
    };
    // Some object adds a symbol or a relocation, so a score trial has something to compare.
    const auto has_symbols = [&] {
        return std::ranges::any_of(plan->objects, [](const auto& object) { return !object.symbols.empty() || ticks_proof(object); });
    };
    // The ticked relocations proven for an owned symbol whose match would drop start unticked, like a symbol. An
    // explicit tick of them is refused unless the preview flagged them.
    const auto settle_proof_scores = [&](AddedObject& object, const std::map<ScoreKey, CreateModuleScore>& scores) {
        std::map<std::size_t, std::vector<ProvenRelocation*>> groups;
        for (auto& row : object.proven)
            if (row.ticked) groups[row.definition].push_back(&row);
        bool changed = false;
        for (auto& [definition, rows] : groups) {
            const auto symbol = std::ranges::find(object.input.symbols(), definition, &CreateModuleSymbol::definition);
            if (symbol == object.input.symbols().end()) continue;
            const auto drop = score_drop_reason(symbol->score, before_scores(object, *symbol, scores));
            const auto& reason = drop.text;
            if (reason.empty()) continue;
            if (reviewed) {
                const auto* prior = prior_objects.at(object.input.key);
                if (std::ranges::any_of(rows, [&](const ProvenRelocation* row) {
                        return std::ranges::any_of(prior->proven, [&](const ProvenRelocation& old) {
                            return old.record.id == row->record.id && old.score_drops;
                        });
                    })) continue;
                throw ValidationError(object.input.path + ": " + symbol->object_name + ". " + reason +
                                      " Change the selection and open a new preview.");
            }
            for (auto* row : rows) {
                row->ticked = false;
                row->score_drops = true;
                // The drop comes first, with its code; a row's own reason, such as the target it gives, stays after it.
                row->code = drop.code;
                row->reason = row->reason.empty() ? reason : reason + " " + row->reason;
            }
            changed = true;
        }
        return changed;
    };
    if (!reviewed)
        for (auto& object : plan->objects) {
            const auto alone = statics_without_user(object);
            std::erase_if(object.symbols, [&](const auto& symbol) {
                if (!alone.contains(symbol.input.definition)) return false;
                const auto message = needs_user(object, symbol.input);
                leave_symbol(object,symbol.input.definition,{{"name",symbol.input.object_name},{"symbol",symbol.input.symbol},
                    {"code","needs-user"},{"reason",message},{"message",message}});
                return true;
            });
        }
    settle_statics(plan->objects);
    prune_unused_absolute_symbols(*plan);
    prepare_layout(*plan);
    // A count-only preview runs no score trial: every after score is the before score, so no row drops.
    auto trial = !reviewed && !count_only && has_symbols() ? score_trial()
                                                           : std::map<ScoreKey, CreateModuleScore>{};
    // Watcom gives strings and other constants no name, so no symbol row can offer them.
    std::optional<CreateModuleConstants> constant_finder;
    const auto offer_constants = [&](AddedObject& object) {
        if (!only_symbol.empty() || object.object_refusal || object.module.id.empty() || object.input.symbols().empty()
            || toolchain_profile(model.toolchain()).names != NameScheme::Watcom) return;
        const auto rebuilt = snapshot.object(object.input.path, object.input.member);
        if (!rebuilt) {
            object.left.push_back({{"name", "(constants without a name)"}, {"code", "constants-not-loaded"}, {"reason", "constants-not-loaded"},
                {"message", object.input.path + ": the comparison no longer has the object in memory, so its constants without a name are not offered. Compare this object by itself."}});
            return;
        }
        if (!constant_finder)
            constant_finder.emplace(model, image, *capture, [&](const CreateModuleInput& input) -> StableId {
                if (!input.module.empty()) return input.module;
                const auto at = catalog.modules.find(input.identity);
                return at == catalog.modules.end() || at->second.size() != 1 ? StableId{} : at->second.front()->id;
            }, control);
        for (auto& range : constant_finder->find(object.input, *rebuilt, control)) {
            ++plan->work;
            CreateModuleSymbol storage;
            storage.symbol = "constants:" + object.input.key + ":" + std::to_string(range.section) + ":" + std::to_string(range.offset) + ":" + std::to_string(range.rva);
            storage.start = Rva{range.rva};
            storage.size = range.size;
            storage.storage = rebuilt->sections()[range.section].storage;
            AddedConstants added;
            if (auto allocation = allocation_for(object, storage)) added.allocation = std::move(*allocation);
            else {
                added.allocation.id = id("allocation", plan->source + storage.symbol);
                range.selectable = false;
                range.code = "section-unclear";
                range.reason = "The bytes do not fit in one logical section. Review the sections and compare again.";
            }
            for (const auto& field : range.fields) {
                AddedConstants::Pointer pointer;
                auto& record = pointer.record;
                record.id = id("field", plan->source + storage.symbol + ":" + std::to_string(field.source));
                record.contribution_id = added.allocation.id;
                record.source = Rva{field.source};
                record.addend = field.addend;
                record.observed_target = Rva{field.leads_to};
                record.provenance = plan->source + ":" + object.record;
                record.target_id = pointer.symbol = field.symbol;
                if (!field.symbol.empty()) {
                    const auto& target = *symbols.at(field.symbol);
                    pointer.static_to_add = target.binding == SymbolBinding::Local &&
                        (target.contribution_id.empty() || owners.at(target.contribution_id)->module_id != object.module.id);
                } else
                    for (const auto& [owner_id, owner] : owners)
                        if (owner->module_id == object.module.id && owner->rva.value <= field.leads_to && field.leads_to < owner->rva.value + owner->size) {
                            record.target_id = "anchor:" + owner_id;
                            record.addend = std::int64_t{field.leads_to} - owner->rva.value;
                        }
                added.pointers.push_back(std::move(pointer));
            }
            added.section = rebuilt->sections()[range.section].name;
            added.range = std::move(range);
            object.constants.push_back(std::move(added));
        }
    };
    for (auto& object : plan->objects) offer_constants(object);
    // Two objects of this plan can't both get the same bytes. A range that its own code proves wins over one that is not sure.
    std::vector<std::pair<const AddedObject*, AddedConstants*>> offered_constants;
    for (auto& object : plan->objects)
        for (auto& constants : object.constants)
            if (constants.range.selectable || constants.range.code == "constants-in-several-objects") offered_constants.emplace_back(&object, &constants);
    std::ranges::sort(offered_constants, {}, [](const auto& entry) { return entry.second->range.rva; });
    const auto certain = [](const auto& entry) { return entry.second->range.proved ? 2 : entry.second->range.basis == ConstantBasis::References ? 1 : 0; };
    const auto give_up = [](const auto& entry, const auto& other) {
        auto& range = entry.second->range;
        range.selectable = false;
        range.code = "constants-in-several-objects";
        range.reason = "The constants of " + other.first->input.path + " can be here too" +
            (other.second->range.basis == ConstantBasis::References ? ", and its code leads to them." : ".");
    };
    for (std::size_t n = 0; n < offered_constants.size(); ++n)
        for (auto k = n + 1; k < offered_constants.size(); ++k) {
            const auto &one = offered_constants[n], &two = offered_constants[k];
            if (two.second->range.rva >= one.second->range.rva + one.second->range.size) break;
            ++plan->work;
            const auto first = certain(one), second = certain(two);
            if (first <= second) give_up(one, two);
            if (second <= first) give_up(two, one);
        }
    const auto review_constants = [&](AddedObject& object) {
        for (auto& added : object.constants) {
            auto& range = added.range;
            if (range.selectable && range.code.empty() && !capture->unreadable.empty()) {
                range.code = "owner-not-certain";
                range.reason = unreadable_owner(*capture, "These bytes") + " Or tick the row if you know that this object owns them.";
            }
            added.ticked = range.selectable && (reviewed ? chosen.contains(added.allocation.id) : range.code.empty());
            object.review.push_back({{"symbol", added.allocation.id},
                {"object_name", range.offset == range.end
                    ? std::to_string(range.size) + (range.size == 1 ? " byte" : " bytes") + " at " + value_text(image.image_base() + range.rva) + ", not in your object"
                    : added.section + offset_text(range.offset) + " to " + added.section + offset_text(range.end)},
                {"mapping_name", ""}, {"start", range.rva}, {"before", nullptr}, {"after", nullptr}, {"before_code", nullptr}, {"after_code", nullptr},
                {"included_after", nullptr}, {"included_after_code", nullptr}, {"selectable", range.selectable}, {"ticked", added.ticked},
                {"score_drops", false}, {"code", range.code}, {"reason", range.reason},
                {"constants", {{"section", added.section}, {"offset", range.offset}, {"end", range.end}, {"size", range.size}, {"basis", basis_name(range.basis)}}}});
        }
    };
    bool selection_changed = false;
    std::size_t offered_count = 0;
    for (auto& object : plan->objects) {
        std::set<std::size_t> offered, included, in_own_allocation;
        for (const auto& symbol : object.symbols) {
            if (!symbol.existing_owner.empty()) in_own_allocation.insert(symbol.input.definition);
            const auto* old = reviewed_row(object,symbol.input.definition);
            if (!reviewed || (old && old->at("selectable").get<bool>())) offered.insert(symbol.input.definition);
        }
        offered_count += offered.size();
        for (const auto& symbol : object.input.symbols()) {
            if (!only_symbol.empty() && symbol.symbol != only_symbol) continue;
            const bool selectable = offered.contains(symbol.definition);
            const auto compared = before_scores(object, symbol, trial);
            const auto after = reviewed || count_only || (!selectable && !compared.percentages.front()) ? symbol.score : compared;
            std::string reason, code;
            // A left-alone row's code, and its one sentence.
            const auto left_reason = [&](const Json& row) {
                reason = row.value("message", std::string{});
                code = row.value("code", std::string{});
            };
            if (selectable && !reviewed) {
                auto drop = score_drop_reason(symbol.score, after);
                reason = std::move(drop.text);
                code = std::move(drop.code);
            } else if (!selectable) {
                ++plan->work;
                if (const auto issue=object.issues.find(symbol.definition);issue!=object.issues.end()) {
                    if (issue->second) left_reason(object.left[*issue->second]);
                    else {
                        reason = "Another module owns this symbol.";
                        code = "in-another-module";
                    }
                } else if (object.object_refusal) left_reason(object.left.front());
                else if (const auto* old=reviewed_row(object,symbol.definition);old && !old->at("selectable").get<bool>()) {
                    reason = old->at("reason").get<std::string>();
                    code = old->at("code").get<std::string>();
                } else {
                    reason = "This module already owns this symbol.";
                    code = "already-owned";
                }
            }
            const bool drops = selectable && !reason.empty();
            // Nothing shows that a file that could not be read doesn't define or use the symbol.
            if (selectable && !reviewed && !capture->unreadable.empty() && !certain_function(symbol) && !in_own_allocation.contains(symbol.definition)) {
                reason += (reason.empty() ? "" : " ") + unreadable_owner(*capture, symbol.object_name) + " Or tick the row if you know that this object owns it.";
                code = "owner-not-certain";
            }
            const bool checked = selectable && (reviewed ? chosen.contains(symbol.symbol) : reason.empty());
            if (checked) included.insert(symbol.definition);
            const auto original = symbols.find(symbol.symbol);
            object.review_rows.emplace(symbol.definition, object.review.size());
            object.review.push_back({{"symbol", symbol.symbol}, {"object_name", symbol.object_name},
                {"mapping_name", original == symbols.end() ? std::string{} : original->second->name},
                {"start", original != symbols.end() && original->second->rva ? Json(original->second->rva->value) : Json()},
                {"before", symbol.score.percentages[0]}, {"after", after.percentages[0]},
                {"before_code", symbol.score.percentages[1]}, {"after_code", after.percentages[1]},
                {"included_after", after.percentages[0]}, {"included_after_code", after.percentages[1]},
                {"selectable", selectable}, {"ticked", checked}, {"score_drops", drops},
                {"code", code}, {"reason", reason}});
        }
        selection_changed |= std::erase_if(object.symbols, [&](const auto& symbol) { return !included.contains(symbol.input.definition); }) != 0;
        review_constants(object);
        if (reviewed && !object.module.id.empty() && object.symbols.empty() && !adds_constants(object) &&
            (!object.left.empty() || !chosen.empty()))
            object.new_module = false;
        std::set<std::size_t> proving;
        for (const auto& row : object.proven) if (row.selectable) proving.insert(row.definition);
        offered_count += proving.size();
        if (!reviewed && !count_only) selection_changed |= settle_proof_scores(object, trial);
    }

    // Every default round only removes rows, so at most one further trial is
    // needed per offered row. Explicit ticks have exactly one final trial.
    for (std::size_t round = 0; (selection_changed || (reviewed && round == 0)) && round <= offered_count; ++round) {
        detail::task_checkpoint(control);
        selection_changed = false;
        for (auto& object : plan->objects) {
            const auto alone = statics_without_user(object);
            selection_changed |= std::erase_if(object.symbols, [&](const auto& symbol) {
                if (!alone.contains(symbol.input.definition)) return false;
                const auto message = needs_user(object, symbol.input);
                if (reviewed) throw ValidationError(message);
                auto& row = object.review[object.review_rows.at(symbol.input.definition)];
                row["reason"] = message;
                row["code"] = "needs-user";
                row["ticked"] = false;
                return true;
            }) != 0;
        }
        settle_statics(plan->objects);
        prune_unused_absolute_symbols(*plan);
        prepare_layout(*plan);
        if (has_symbols() && functions) {
            const auto ids = selected_ids();
            auto trial_mapping = flat();
            install(trial_mapping, *plan, control);
            detail::CodeLayoutContext layout(trial_mapping, image);
            for (auto& object : plan->objects)
                selection_changed |= std::erase_if(object.symbols, [&](const auto& symbol) {
                    const auto problem = check_layout(object, symbol, ids, layout);
                    if (problem.code.empty()) return false;
                    const auto& message = problem.text;
                    if (reviewed) throw ValidationError(message);
                    auto& row = object.review[object.review_rows.at(symbol.input.definition)];
                    row["reason"] = message;
                    row["code"] = problem.code;
                    row["selectable"] = !symbol.successor.empty() && !ids.contains(symbol.successor);
                    row["ticked"] = false;
                    if (row["selectable"] == false)
                        leave_symbol(object,symbol.input.definition,{{"name",symbol.input.object_name},{"symbol",symbol.input.symbol},
                            {"code",problem.code},{"reason",message},{"message",message}});
                    return true;
                }) != 0;
            if (selection_changed) {
                for (auto& object : plan->objects)
                    if (object.symbols.empty() && !any_selectable(object)) {
                        object.module = {};
                        object.new_module = false;
                    }
                continue;
            }
        }
        trial.clear();
        if (has_symbols() && !count_only) trial = score_trial();
        for (auto& object : plan->objects) {
            for (const auto& symbol : object.input.symbols()) {
                if (!object.review_rows.contains(symbol.definition)) continue;
                auto& row = object.review[object.review_rows.at(symbol.definition)];
                const auto compared = trial.find({object.input.path, object.input.member, symbol.definition});
                const auto after = compared == trial.end() && row["ticked"] == false ? symbol.score :
                    compared == trial.end() ? CreateModuleScore{} : compared->second;
                row["after"] = after.percentages[0];
                row["after_code"] = after.percentages[1];
            }
            selection_changed |= std::erase_if(object.symbols, [&](const auto& added) {
                const auto& symbol = added.input;
                const auto after = before_scores(object, symbol, trial);
                const auto drop = score_drop_reason(symbol.score, after);
                const auto& reason = drop.text;
                if (reason.empty()) return false;
                auto& row = object.review[object.review_rows.at(symbol.definition)];
                if (reviewed) {
                    const auto* prior = prior_objects.at(object.input.key);
                    const auto& prior_row = prior->review[prior->review_rows.at(symbol.definition)];
                    if (prior_row.at("score_drops") == true) return false;
                    throw ValidationError(object.input.path + ": " + symbol.object_name + ". " + reason +
                                          " Change the selection and open a new preview.");
                }
                row["reason"] = reason;
                row["code"] = drop.code;
                row["score_drops"] = true;
                row["ticked"] = false;
                row["included_after"] = after.percentages[0];
                row["included_after_code"] = after.percentages[1];
                return true;
            }) != 0;
            selection_changed |= settle_proof_scores(object, trial);
        }
    }
    if (selection_changed) throw ValidationError("Could not confirm the selection. Compare the objects and open a new preview.");

    const auto finish_overlaps = [&] {
        if (deferred_overlaps.empty()) return;
        // Unticked rows may still be offered. A row that is no longer selectable cannot justify an overlap reason.
        std::erase_if(claimed,[&](const auto& entry) {
            const auto& claim = entry.second;
            const auto& object = plan->objects[claim.object];
            return !object.review[object.review_rows.at(claim.definition)].at("selectable").get<bool>();
        });
        for (const auto& deferred : deferred_overlaps) {
            detail::task_checkpoint(control);
            ++plan->work;
            auto& object = plan->objects[deferred.object];
            if (deferred.recovered) {
                if (auto* left=deferred_row(deferred)) *left=nullptr;
            } else {
                correct_overlap_reason(object,*deferred.input,claimed);
            }
        }
        for (auto& object : plan->objects) if (!object.recovered_overlaps.empty()) {
            auto& left = object.left.get_ref<Json::array_t&>();
            std::erase_if(object.issues,[&](const auto& issue) { return issue.second && left[*issue.second].is_null(); });
            std::vector<std::size_t> indices(left.size());
            std::size_t next = 0;
            for (std::size_t n=0;n<left.size();++n) if (!left[n].is_null()) indices[n]=next++;
            for (auto& [definition,index] : object.issues) if (index) *index=indices[*index];
            plan->work += left.size() + object.issues.size();
            std::erase_if(left,[](const Json& row) { return row.is_null(); });
        }
    };
    for (auto& object : plan->objects) {
        if (object.fallthrough_requirements.empty()) continue;
        std::map<StableId, std::vector<const AddedObject::FallthroughRequirement*>> dependents;
        for (const auto& requirement : object.fallthrough_requirements)
            dependents[requirement.successor].push_back(&requirement);
        std::deque<StableId> unavailable;
        for (const auto& row : object.review)
            if (row.at("selectable") == false) unavailable.push_back(row.at("symbol").get<StableId>());
        std::set<StableId> visited;
        while (!unavailable.empty()) {
            auto id = std::move(unavailable.front());
            unavailable.pop_front();
            if (!visited.insert(id).second) continue;
            const auto at = dependents.find(id);
            if (at == dependents.end()) continue;
            for (const auto* requirement : at->second) {
                const auto review_index = object.review_rows.find(requirement->definition);
                if (review_index == object.review_rows.end()) continue;
                auto& row = object.review[review_index->second];
                if (row.at("ticked") == true) continue;
                row["selectable"] = false;
                row["score_drops"] = false;
                row["reason"] = object.input.path + ": "
                    + layout_sentence("falls-through-unavailable", requirement->name, requirement->successor_name);
                row["code"] = "falls-through-unavailable";
                const auto symbol = row.at("symbol").get<StableId>();
                leave_symbol(object,requirement->definition,{{"name",requirement->name},{"symbol",symbol},{"code",row["code"]},
                    {"reason",row["reason"]},{"message",row["reason"]}});
                unavailable.push_back(symbol);
            }
        }
    }
    finish_overlaps();
    settle_statics(plan->objects);
    prune_unused_absolute_symbols(*plan);
    prepare_layout(*plan);
    std::size_t constants_added=0, constant_relocations=0;
    std::size_t absolute_added=0, numbers_left=0, proofs_added=0, proofs_changed=0, in_mapping=0, not_agreeing=0;
    for(auto& object:plan->objects) {
        for (const auto& symbol : object.symbols) numbers_left += symbol.numbers.size();
        numbers_left += object.owned_numbers;
        in_mapping += object.in_mapping;
        not_agreeing += object.not_agreeing;
        for (std::size_t n = 0; n < object.constants.size(); ++n) {
            const auto& constants = object.constants[n];
            if (!constants.ticked) continue;
            ++constants_added;
            const auto left = static_cast<std::size_t>(std::ranges::count(constants.pointers, false, &AddedConstants::Pointer::stored));
            if (left)
                object.review[object.review.size() - object.constants.size() + n]["note"] = left == 1
                    ? "1 pointer in these constants is left as a number, because the module does not get what it leads to."
                    : std::to_string(left) + " pointers in these constants are left as numbers, because the module does not get what they lead to.";
        }
        std::map<std::size_t, Json> proofs;
        for (const auto& row : object.proven) {
            auto [at, inserted] = proofs.try_emplace(row.definition, Json::array());
            at->second.push_back(proof_json(row));
            if (!row.ticked) continue;
            proofs_added += row.change == ProvenRelocation::Change::Add;
            proofs_changed += row.change == ProvenRelocation::Change::GiveTarget;
        }
        for (auto& [definition, rows] : proofs)
            if (const auto row = object.review_rows.find(definition); row != object.review_rows.end())
                object.review[row->second]["relocations"] = std::move(rows);
        std::set<StableId> added;
        for (const auto& symbol : object.symbols) added.insert(symbol.input.symbol);
        for (auto& [definition, shown] : object.shown) {
            const auto row = object.review_rows.find(definition);
            if (row == object.review_rows.end()) continue;
            auto& review = object.review[row->second];
            auto& [numbers, notes] = shown;
            // The user can still untick a static that this plan adds.
            for (auto& number : numbers)
                if (!number.unowned.empty() && added.contains(number.unowned)) {
                    number.required_static = symbols.at(number.unowned)->name;
                    number.original_about.clear();
                }
            auto note = numbers_note(review.at("object_name").get<std::string>(), numbers);
            for (const auto& line : notes) note += (note.empty() ? "" : " ") + line;
            if (!note.empty()) review["note"] = note;
            // A review that unticks one of these statics leaves the pointer as a number, as Apply then does.
            if (const auto pointers = object.static_pointers.find(definition);
                pointers != object.static_pointers.end() && !pointers->second.empty()) {
                Json list = Json::array();
                for (const auto& [offset, target] : pointers->second) list.push_back({{"offset", offset}, {"static", target}});
                review["pointers_to_statics"] = std::move(list);
            }
            if (numbers.empty()) continue;
            Json list = Json::array();
            for (const auto& number : numbers) list.push_back(number_json(number));
            review["left_as_numbers"] = std::move(list);
        }
        absolute_added+=object.absolute_symbols.size();
        for (const auto& constants : object.constants)
            if (constants.ticked) constant_relocations += std::ranges::count(constants.pointers, true, &AddedConstants::Pointer::stored);
        if(object.symbols.empty() && object.absolute_symbols.empty() && !any_selectable(object)) {
            object.module={};object.new_module=false;
        }
    }
    Json objects=Json::array();std::size_t modules_added=0,allocations_added=0,symbols_added=0,relocations_added=0;
    for(const auto& o:plan->objects) {
        Json added=Json::array();
        for(const auto& s:o.symbols) {
            Json relocs=Json::array();for(const auto& r:s.fields) {relocs.push_back(field_json(r));relocations_added+=!s.existing_fields.contains(r.id);}
            added.push_back({{"symbol",s.input.symbol},{"name",s.input.object_name},{"allocation",s.installed_owner},{"start",s.input.start.value},
                {"end",std::uint64_t(s.input.start.value)+s.input.size},{"section",s.allocation.section_id},{"extent_source",static_cast<int>(s.input.extent)},
                {"provenance",s.allocation.provenance},{"relocations",std::move(relocs)}});
            ++symbols_added;
            allocations_added += s.installed_owner == s.allocation.id;
        }
        Json absolutes=Json::array();for(const auto& symbol:o.absolute_symbols)
            absolutes.push_back({{"id",symbol.id},{"name",symbol.name},{"absolute_value",symbol.absolute_value},{"provenance",symbol.provenance}});
        modules_added+=o.new_module;
        objects.push_back({{"key",o.input.key},{"object",o.input.identity},{"object_sha256",o.input.content_sha256},{"result_sha256",o.input.result_sha256},
            {"module",{{"id",o.module.id},{"name",o.module.name},{"object_path",o.module.object_path},{"new",o.new_module}}},
            {"symbols",std::move(added)},{"review_rows",o.review},{"absolute_symbols",std::move(absolutes)},
            {"left_alone",o.left},{"in_another_module",o.other}});
    }
    plan->preview={{"objects",std::move(objects)},{"counts",{{"modules",modules_added},{"allocations",allocations_added+constants_added},{"symbols",symbols_added},{"relocations",relocations_added+proofs_added+constant_relocations}}}};
    if(constants_added) plan->preview["counts"]["constants"]=constants_added;
    if(absolute_added) plan->preview["counts"]["absolute_symbols"]=absolute_added;
    if(numbers_left) plan->preview["counts"]["left_as_numbers"]=numbers_left;
    if(proofs_changed) plan->preview["counts"]["relocations_changed"]=proofs_changed;
    if(in_mapping) plan->preview["counts"]["relocations_in_mapping"]=in_mapping;
    if(not_agreeing) plan->preview["counts"]["relocations_not_agreeing"]=not_agreeing;
    plan->digest=sha256(guard+plan->preview.dump(-1,' ',false,Json::error_handler_t::replace));
    plan->preview["digest"]=plan->digest;
    std::map<std::string,Json> inherited_masks;
    for(const auto& object:plan->objects) for(const auto& symbol:object.symbols) for(const auto& mask:symbol.input.masks) {
        auto [at,inserted]=inherited_masks.try_emplace(object.input.key,Json::array());
        at->second.push_back(mask_id(plan->source,symbol.input,mask));
    }
    Json changes=Json::array();
    for(const auto& object:plan->objects) {
        changes.push_back({{"kind","object"},{"object",object.input.path},{"key",object.input.key},{"module",object.module.id}});
        for (auto row : object.review) {
            row["kind"] = row.contains("constants") ? "review-constants" : "review-symbol";
            row["object"] = object.input.path;
            // One change row never grows with a table: each pointer left as a number is its own row.
            Json numbers = Json::array();
            if (const auto at = row.find("left_as_numbers"); at != row.end()) {
                numbers = std::move(*at);
                row.erase("left_as_numbers");
                row["left_as_numbers_count"] = numbers.size();
            }
            // Likewise each relocation your object proves.
            Json proofs = Json::array();
            if (const auto at = row.find("relocations"); at != row.end()) {
                proofs = std::move(*at);
                row.erase("relocations");
                row["relocations_count"] = proofs.size();
            }
            if (const auto at = row.find("pointers_to_statics"); at != row.end()) {
                const auto count = at->size();
                row.erase(at);
                row["pointers_to_statics_count"] = count;
            }
            const auto symbol = row.at("symbol");
            changes.push_back(std::move(row));
            for (auto& entry : numbers) {
                entry["kind"] = "left-as-number";
                entry["object"] = object.input.path;
                entry["symbol"] = symbol;
                changes.push_back(std::move(entry));
            }
            for (auto& entry : proofs) {
                entry["kind"] = "review-relocation";
                entry["object"] = object.input.path;
                entry["symbol"] = symbol;
                changes.push_back(std::move(entry));
            }
        }
        for(auto row:object.left) {row["kind"]="left-alone";row["object"]=object.input.path;changes.push_back(std::move(row));}
        for(auto row:object.other) {row["kind"]="in-another-module";row["object"]=object.input.path;changes.push_back(std::move(row));}
        if(!writes(object)) continue;
        if(object.new_module) changes.push_back({{"kind","module"},{"id",object.module.id},{"name",object.module.name},{"object_path",object.module.object_path},{"origin","object"}});
        for(const auto& symbol:object.absolute_symbols)
            changes.push_back({{"kind","absolute-symbol"},{"id",symbol.id},{"name",symbol.name},{"absolute_value",symbol.absolute_value},{"provenance",symbol.provenance}});
        for(const auto& symbol:object.symbols) {
            if (symbol.installed_owner == symbol.allocation.id)
                changes.push_back({{"kind","allocation"},{"id",symbol.allocation.id},{"module",object.module.id},{"section",symbol.allocation.section_id},
                    {"start",symbol.allocation.rva.value},{"size",symbol.installed_size},{"storage",symbol.input.code?"code":symbol.input.storage==Storage::Bss?"bss":symbol.input.storage==Storage::ReadOnlyData?"rodata":"data"},{"alignment",symbol.allocation.alignment},{"provenance",symbol.allocation.provenance}});
            changes.push_back({{"kind","symbol"},{"id",symbol.input.symbol},{"name",symbols.at(symbol.input.symbol)->name},{"object_name",symbol.input.object_name},{"allocation",symbol.installed_owner}});
            for(const auto& field:symbol.fields) {auto row=field_json(field);row["encoding"]=row["kind"];row["kind"]="relocation";row["allocation"]=symbol.installed_owner;row["new"]=!symbol.existing_fields.contains(field.id);changes.push_back(std::move(row));}
        }
        for(const auto& constants:object.constants) if(constants.ticked) {
            const auto& allocation=constants.allocation;
            changes.push_back({{"kind","allocation"},{"id",allocation.id},{"module",object.module.id},{"section",allocation.section_id},{"start",allocation.rva.value},{"size",allocation.size},
                {"storage",allocation.kind==SectionKind::Bss?"bss":allocation.kind==SectionKind::ReadOnlyData?"rodata":"data"},{"alignment",allocation.alignment},{"provenance",allocation.provenance},{"basis",basis_name(constants.range.basis)}});
            for(const auto& pointer:constants.pointers) if(pointer.stored) {
                auto row=field_json(pointer.record);row["encoding"]=row["kind"];row["kind"]="relocation";row["allocation"]=allocation.id;row["new"]=true;changes.push_back(std::move(row));
            }
        }
        for(const auto& proof:object.proven) if(proof.ticked) {
            auto row=field_json(proof.record);row["encoding"]=row["kind"];row["kind"]="relocation";row["allocation"]=proof.record.contribution_id;
            row["new"]=proof.change==ProvenRelocation::Change::Add;row["proven"]=true;row["change"]=change_name(proof.change);
            changes.push_back(std::move(row));
        }
        if(!records_origin(object)) continue;
        changes.push_back({{"kind","evidence"},{"id",id("evidence",plan->source+object.input.key)},{"entity",object.module.id},{"source",plan->source},
            {"record",object.record},{"object",object.input.identity},{"object_sha256",object.input.content_sha256},{"result_sha256",object.input.result_sha256},{"plan_sha256",plan->digest},
            {"detail",Json{{"object",object.input.identity},{"object_sha256",object.input.content_sha256},{"result_sha256",object.input.result_sha256},
                {"plan_sha256",plan->digest},{"symbols",object.symbols.size()},{"absolute_symbols",object.absolute_symbols.size()},
                {"new_module",object.new_module},{"inherited_masks",inherited_masks.contains(object.input.key)?inherited_masks.at(object.input.key):Json::array()}}}});
        if(adds_constants(object)) changes.back()["detail"]["constants"]=constants_evidence(object);
    }
    const bool joins_allocation = std::ranges::any_of(plan->objects, [](const auto& object) {
        return std::ranges::any_of(object.symbols, [](const auto& symbol) { return !symbol.existing_owner.empty(); });
    });
    if(modules_added || allocations_added || constants_added || joins_allocation || proofs_added || proofs_changed) changes.push_back({{"kind","source"},{"id",plan->source},{"label","Create module"},{"sha256",plan->digest},{"records",plan->objects.size()}});
    if (std::ranges::any_of(plan->objects, [](const auto& object) {
            return object.new_module && object.input.unit.empty() && std::ranges::any_of(object.input.symbols(),
                [](const auto& row) { return !row.pair.empty(); });
        }) || !inherited_masks.empty()) {
        auto installed = flat();
        install(installed, *plan, control);
        std::set<std::string> existing_decisions;
        for(const auto& [path,text]:flat().diff_configuration.files()) if(path.starts_with("diff/pairs") || path.starts_with("diff/masks")) {
            const auto rows=parse_csv(text);for(std::size_t n=1;n<rows.size();++n) existing_decisions.insert(rows[n][0]);
        }
        for(const auto& [path,text]:installed.diff_configuration.files()) if(path.starts_with("diff/pairs") || path.starts_with("diff/masks")) {
            const auto rows=parse_csv(text);for(std::size_t n=1;n<rows.size();++n) if(!existing_decisions.contains(rows[n][0]))
                changes.push_back({{"kind",path.starts_with("diff/pairs")?"pair":"mask"},{"columns",rows[0]},{"values",rows[n]}});
        }
    }
    plan->preview["changes"]=std::move(changes);
    plan->bytes=2*capture->retained_bytes+4*plan->preview.dump(-1,' ',false,Json::error_handler_t::replace).size()+sizeof(CreateModulePlanData);
    live_plan_bytes.fetch_add(plan->bytes,std::memory_order_relaxed);
    return plan;
}

CreateModulePlan plan_create_module(const ProjectReadView& model, const PeImage& image, const ImageInputSnapshot& snapshot,
                                   std::span<const std::string> keys, const NativeTaskControl* control,
                                   std::string_view only_symbol, CreateModulePreview mode)
{
    CreateModulePlan result;
    result.data_ = build_create_module_plan(model, image, snapshot, keys, control, only_symbol, nullptr, {},
                                           mode == CreateModulePreview::CountOnly, mode != CreateModulePreview::Stored);
    return result;
}
namespace {
// A count-only plan has no after scores, so nothing may be selected or applied from it.
void require_reviewed(const CreateModulePlanData& plan)
{
    if (plan.count_only) throw ValidationError("Open the review before adding to the module.");
}
}

CreateModulePlan select_create_module_symbols(const ProjectReadView& model, const PeImage& image,
    const CreateModulePlan& reviewed, std::span<const StableId> ticked, const NativeTaskControl* control,
    std::string_view expected_digest, bool omit_changed_objects)
{
    if (!reviewed.data_) throw ValidationError("Preview Create module first");
    require_reviewed(*reviewed.data_);
    require_same_unreadable(*reviewed.data_->snapshot.create_module_capture(), preview_again);
    if (!omit_changed_objects) require_current_objects(*reviewed.data_);
    if (!expected_digest.empty() && reviewed.digest() != expected_digest)
        throw ValidationError("The comparison changed after the preview. Preview Create module again.");
    const std::set<StableId> chosen(ticked.begin(), ticked.end());
    if (chosen.size() != ticked.size()) throw ValidationError("Tick each row only once.");
    // Symbol IDs and relocation row IDs: record IDs are unique across the mapping, so the two never collide.
    std::set<StableId> defaults, available;
    for (const auto& object : reviewed.data_->objects) {
        for (const auto& row : object.review) {
            if (row.at("selectable") == true) available.insert(row.at("symbol").get<StableId>());
            if (row.at("ticked") == true) defaults.insert(row.at("symbol").get<StableId>());
        }
        for (const auto& row : object.proven) {
            if (row.selectable) available.insert(row.record.id);
            if (row.ticked) defaults.insert(row.record.id);
        }
    }
    if (!std::ranges::includes(available, chosen))
        throw ValidationError("A ticked row is unavailable. Open a new preview and check its reason.");
    if (defaults == chosen)
        return current_create_module_plan(model, image, reviewed, control);

    CreateModulePlan result;
    result.data_ = build_create_module_plan(model, image, reviewed.data_->snapshot, reviewed.data_->keys,
                                           control, reviewed.data_->only_symbol, reviewed.data_.get(), ticked);
    // Apply writes the chosen rows of the review, except inputs the caller expressly allowed it to omit on change.
    std::map<std::pair<std::string, StableId>, bool> chosen_rows;
    struct ReviewedFixed { const AddedObject* object; const ProjectSymbol* record; };
    std::unordered_map<std::string_view, ReviewedFixed> reviewed_fixed;
    for (const auto& object : reviewed.data_->objects) {
        for (const auto& fixed : object.absolute_symbols)
            reviewed_fixed.emplace(fixed.id,ReviewedFixed{&object,&fixed});
        for (const auto& row : object.review) {
            const auto& id = row.at("symbol").get_ref<const StableId&>();
            if (row.at("selectable")==true && chosen.contains(id)) chosen_rows.emplace(std::pair{object.input.key,id},false);
        }
        for (const auto& proof : object.proven)
            if (proof.selectable && chosen.contains(proof.record.id)) chosen_rows.emplace(std::pair{object.input.key,proof.record.id},false);
    }
    const auto written = [&](const AddedObject& object, const StableId& id) {
        const auto at = chosen_rows.find({object.input.key,id});
        if (at == chosen_rows.end() || at->second) throw ValidationError("The selected rows changed. Open a new preview.");
        at->second = true;
    };
    std::set<std::string> omitted;
    for (const auto& object : result.data_->objects) {
        if (object.module.id.empty()) {
            const auto& input = object.input;
            if (omit_changed_objects && !input.file.empty() &&
                image_object_stamp(input.file, input.stamp.path, input.stamp.member) != input.stamp)
                omitted.insert(input.key);
            continue;
        }
        for (const auto& fixed : object.absolute_symbols) {
            const auto at = reviewed_fixed.find(fixed.id);
            if (at == reviewed_fixed.end()) continue;
            const auto& old = at->second;
            if (old.object->input.key!=object.input.key || old.record->provenance!=fixed.provenance ||
                old.record->name!=fixed.name || old.record->absolute_value!=fixed.absolute_value)
                throw ValidationError(object.input.path + ": the fixed value " + fixed.name + " was reviewed from " +
                    old.object->input.path + ". Open a new preview before using it from another object.");
        }
        for (const auto& symbol : object.symbols) written(object,symbol.input.symbol);
        for (const auto& constants : object.constants) if (constants.ticked) written(object,constants.allocation.id);
        for (const auto& row : object.proven)
            if (row.selectable && row.ticked) written(object,row.record.id);
    }
    for (const auto& [key, applied] : chosen_rows)
        if (!applied && !omitted.contains(key.first))
            throw ValidationError("A ticked row is unavailable. Open a new preview and check its reason.");
    return result;
}
CreateModulePlan current_create_module_plan(const ProjectReadView& model,const PeImage& image,const CreateModulePlan& reviewed,const NativeTaskControl* control,
                                            bool omit_empty_modules)
{
    if(!reviewed.data_) throw ValidationError("Preview Create module first");
    require_reviewed(*reviewed.data_);
    verify_project_image(model.image(),image);require_converted_relocations(model.materialize());
    const auto& original=*reviewed.data_;
    if(const auto changed=preview_change(model,original,"Preview");!changed.empty()) throw ValidationError(changed);
    require_same_unreadable(*original.snapshot.create_module_capture(), preview_again);
    if (original.explicit_selection) {
        require_current_objects(original, true);
        return reviewed;
    }
    std::vector<std::string> problems(original.objects.size()),codes(original.objects.size());std::deque<std::size_t> pending;
    for(std::size_t n=0;n<original.objects.size();++n) {
        detail::task_checkpoint(control);const auto& object=original.objects[n];const auto& input=object.input;
        if(!writes(object))continue;
        if(input.file.empty() || image_object_stamp(input.file,input.stamp.path,input.stamp.member)==input.stamp)continue;
        const auto symbol=std::ranges::find_if(input.symbols(),[](const auto& s){return !s.symbol.empty();});
        const auto name=symbol==input.symbols().end()?"(symbols unavailable)":symbol->object_name;
        problems[n]=input.path+": "+name+" changed or moved after the comparison. Compare the object at its current path and preview Create module again.";codes[n]="object-changed";pending.push_back(n);
    }
    // A module that nothing is ticked for. Its rows stay as reviewed, so that they can still be ticked.
    std::vector<bool> empty(original.objects.size());
    if (omit_empty_modules)
        for (std::size_t n = 0; n < original.objects.size(); ++n) {
            const auto& object = original.objects[n];
            empty[n] = problems[n].empty() && object.new_module && object.symbols.empty() && object.absolute_symbols.empty() && !adds_constants(object);
        }
    if(pending.empty() && std::ranges::find(empty,true)==empty.end())return reviewed;
    // Only added fixed symbols can disappear with another object. Original
    // symbol IDs remain present. Propagate those dependencies once per field.
    std::unordered_map<std::string,std::pair<std::size_t,std::string>> absolute_owner;
    for(std::size_t n=0;n<original.objects.size();++n) for(const auto& symbol:original.objects[n].absolute_symbols)
        absolute_owner.emplace(symbol.id,std::pair{n,symbol.name});
    struct Dependent {std::size_t object;std::string symbol,target;};
    std::vector<std::vector<Dependent>> dependents(original.objects.size());
    for(std::size_t n=0;n<original.objects.size();++n) for(const auto& symbol:original.objects[n].symbols) for(const auto& field:symbol.fields)
        if(const auto at=absolute_owner.find(field.target_id);at!=absolute_owner.end() && at->second.first!=n)
            dependents[at->second.first].push_back({n,symbol.input.object_name,at->second.second});
    while(!pending.empty()) {
        const auto failed=pending.front();pending.pop_front();
        for(const auto& dependent:dependents[failed]) if(problems[dependent.object].empty()) {
            problems[dependent.object]=original.objects[dependent.object].input.path+": "+dependent.symbol+" uses "+dependent.target+" from "+original.objects[failed].input.path+", which was left alone. Compare both objects and preview Create module again.";
            codes[dependent.object]="depends-on-left-alone";
            pending.push_back(dependent.object);
        }
    }
    auto plan=std::make_shared<CreateModulePlanData>();plan->snapshot=original.snapshot;plan->keys=original.keys;
    plan->guard=original.guard;plan->digest=original.digest;plan->source=original.source;plan->work=original.work;
    plan->records=original.records;plan->settings=original.settings;plan->root=original.root;
    plan->only_symbol=original.only_symbol;
    plan->objects=original.objects;plan->preview=original.preview;
    std::set<StableId> omitted_modules;
    for (std::size_t n = 0; n < plan->objects.size(); ++n) if (empty[n]) {
        auto& object = plan->objects[n];
        omitted_modules.insert(object.module.id);
        object.module = {};
        object.new_module = false;
        const std::string reason = "No row of this object is ticked, so it gets no module. Tick the rows to add.";
        object.left.push_back({{"name", "(object left alone)"}, {"code", "nothing-ticked"}, {"reason", reason}, {"message", object.input.path + ": " + reason}});
        auto& row = plan->preview["objects"][n];
        row["module"] = {{"id", ""}, {"name", ""}, {"object_path", ""}, {"new", false}};
        row["left_alone"] = object.left;
    }
    for(std::size_t n=0;n<plan->objects.size();++n) if(!problems[n].empty()) {
        auto& object=plan->objects[n];omitted_modules.insert(object.module.id);object.module={};object.new_module=false;
        object.symbols.clear();object.absolute_symbols.clear();object.other=Json::array();
        leave_object(object,{{"name","(object left alone)"},{"code",codes[n]},{"reason",problems[n]},{"message",problems[n]}});
        object.shown.clear();
        object.static_pointers.clear();
        object.constants.clear();
        for (auto& row : object.review)
            if (row.contains("constants")) {
                row["selectable"] = row["ticked"] = false;
                row["reason"] = problems[n];
                row["code"] = codes[n];
                row.erase("note");
            }
        object.owned_numbers=object.in_mapping=object.not_agreeing=0;
        std::map<std::size_t, Json> proofs;
        for (auto& proof : object.proven) {
            proof.selectable = false;
            proof.ticked = false;
            proof.score_drops = false;
            proof.code = codes[n];
            proof.reason = problems[n];
            auto [at, inserted] = proofs.try_emplace(proof.definition, Json::array());
            at->second.push_back(proof_json(proof));
        }
        for (const auto& [definition, index] : object.review_rows) {
            auto& row = object.review[index];
            row["selectable"] = false;
            row["ticked"] = false;
            row["reason"] = problems[n];
            row["code"] = codes[n];
            // Nothing of the object is added, so no pointer of it is left as a number.
            row.erase("note");
            row.erase("left_as_numbers");
            row.erase("pointers_to_statics");
            row.erase("relocations");
            if (const auto at = proofs.find(definition); at != proofs.end()) row["relocations"] = at->second;
        }
        auto& row=plan->preview["objects"][n];row["module"]={{"id",""},{"name",""},{"object_path",""},{"new",false}};
        row["symbols"]=Json::array();row["absolute_symbols"]=Json::array();row["left_alone"]=object.left;row["in_another_module"]=Json::array();
        row["review_rows"] = object.review;
    }
    // An omitted input can take away the offer behind a refusal. Update the explanation, not the reviewed selection.
    std::vector<bool> corrected(plan->objects.size());
    if (std::ranges::any_of(plan->objects,[](const auto& object) {
            return std::ranges::any_of(object.left,[](const auto& row) { return row.at("code")=="overlaps-another-symbol"; });
        })) {
        SymbolClaims offers;
        for (std::size_t n=0;n<plan->objects.size();++n) {
            if (!problems[n].empty()) continue;
            const auto& object=plan->objects[n];
            for (const auto& symbol : object.input.symbols()) {
                detail::task_checkpoint(control);
                ++plan->work;
                const auto row=object.review_rows.find(symbol.definition);
                if (row==object.review_rows.end() || object.review[row->second].at("selectable")!=true) continue;
                offers.emplace(symbol.start.value,SymbolClaim{std::uint64_t(symbol.start.value)+symbol.size,n,symbol.definition});
            }
        }
        for (std::size_t n=0;n<plan->objects.size();++n) {
            if (!problems[n].empty()) continue;
            auto& object=plan->objects[n];
            for (const auto& symbol : object.input.symbols()) {
                detail::task_checkpoint(control);
                ++plan->work;
                if (correct_overlap_reason(object,symbol,offers)) corrected[n]=true;
            }
            if (corrected[n]) {
                auto& row=plan->preview["objects"][n];
                row["left_alone"]=object.left;
                row["review_rows"]=object.review;
            }
        }
    }
    std::size_t modules=0,symbols=0,allocations=0,relocations=0,absolutes=0,numbers=0,changed=0,in_mapping=0,not_agreeing=0,constants=0;
    for(const auto& object:plan->objects) {modules+=object.new_module;symbols+=object.symbols.size();absolutes+=object.absolute_symbols.size();
        numbers+=object.owned_numbers;in_mapping+=object.in_mapping;not_agreeing+=object.not_agreeing;
        for(const auto& symbol:object.symbols) {
            allocations += symbol.installed_owner == symbol.allocation.id;
            numbers += symbol.numbers.size();
            for(const auto& field:symbol.fields)relocations+=!symbol.existing_fields.contains(field.id);
        }
        for(const auto& added:object.constants) if(added.ticked) {
            ++constants;++allocations;
            relocations+=std::ranges::count(added.pointers,true,&AddedConstants::Pointer::stored);
        }
        for(const auto& proof:object.proven) if(proof.ticked) {
            relocations+=proof.change==ProvenRelocation::Change::Add;
            changed+=proof.change==ProvenRelocation::Change::GiveTarget;
        }}
    plan->preview["counts"]={{"modules",modules},{"allocations",allocations},{"symbols",symbols},{"relocations",relocations}};
    if(constants)plan->preview["counts"]["constants"]=constants;
    if(original.preview["counts"].contains("absolute_symbols"))plan->preview["counts"]["absolute_symbols"]=absolutes;
    if(numbers)plan->preview["counts"]["left_as_numbers"]=numbers;
    if(changed)plan->preview["counts"]["relocations_changed"]=changed;
    if(in_mapping)plan->preview["counts"]["relocations_in_mapping"]=in_mapping;
    if(not_agreeing)plan->preview["counts"]["relocations_not_agreeing"]=not_agreeing;
    std::unordered_map<std::string,std::size_t> object_of;
    for(std::size_t n=0;n<plan->objects.size();++n)object_of.emplace(plan->objects[n].input.key,n);
    Json changes=Json::array();bool omitted=false,empty_module=false;
    const AddedObject* corrected_object=nullptr;
    std::size_t review_index=0,left_index=0;
    for(const auto& old:original.preview.at("changes")) {
        const auto kind=old.at("kind").get<std::string>();
        if(kind=="source") {if(modules || symbols || constants || relocations || changed)changes.push_back(old);continue;}
        if(kind=="pair" || kind=="mask") {
            bool remove=false;for(std::size_t n=0;n<old.at("columns").size();++n)if(old.at("columns")[n]=="unit")remove=omitted_modules.contains(old.at("values")[n].get<std::string>());
            if(!remove)changes.push_back(old);continue;
        }
        if(kind=="object") {
            const auto index=object_of.at(old.at("key").get<std::string>());omitted=!problems[index].empty();
            corrected_object=corrected[index]?&plan->objects[index]:nullptr;
            review_index=left_index=0;
            empty_module=empty[index];
            if (empty_module) {
                auto row = old;
                row["module"] = "";
                changes.push_back(std::move(row));
                row = plan->objects[index].left.back();
                row["kind"] = "left-alone";
                row["object"] = plan->objects[index].input.path;
                changes.push_back(std::move(row));
                continue;
            }
            if(omitted) {auto row=old;row["module"]="";changes.push_back(std::move(row));
                changes.push_back({{"kind","left-alone"},{"object",plan->objects[index].input.path},{"code",codes[index]},{"reason",problems[index]},{"message",problems[index]}});continue;}
        }
        if (omitted || (empty_module && (kind=="module" || kind=="evidence"))) continue;
        // The change list emits these arrays in order, with their proof and number rows interleaved.
        if (corrected_object && (kind=="review-symbol" || kind=="left-alone")) {
            const auto& reason=kind=="review-symbol" ? corrected_object->review[review_index++] : corrected_object->left[left_index++];
            auto row=old;
            row["code"]=reason.at("code");
            row["reason"]=reason.at("reason");
            if (kind=="left-alone") row["message"]=reason.at("message");
            changes.push_back(std::move(row));
        } else changes.push_back(old);
    }
    plan->preview["changes"]=std::move(changes);
    // The digest continues to name the reviewed plan. Every kept mapping row
    // is exactly a row of that plan, including its provenance and chosen name.
    plan->bytes=original.bytes;live_plan_bytes.fetch_add(plan->bytes,std::memory_order_relaxed);
    CreateModulePlan result;result.data_=std::move(plan);return result;
}
void install_create_module(Project& project, const PeImage& image, const CreateModulePlan& plan, const NativeTaskControl* control)
{
    if(!plan.data_) throw ValidationError("Preview Create module first");
    require_reviewed(*plan.data_);
    verify_project_image(project.image,image);require_converted_relocations(project);
    if(const auto changed=preview_change(detail::ProjectReadAccess::borrow(project),*plan.data_,"Preview");!changed.empty())
        throw ValidationError(changed);
    require_same_unreadable(*plan.data_->snapshot.create_module_capture(), preview_again);
    if (plan.data_->explicit_selection) require_current_objects(*plan.data_, true);
    install(project,*plan.data_,control);
}
bool apply_create_module(ProjectEditor& editor, const PeImage& image, const CreateModulePlan& plan, const NativeTaskControl* control)
{
    if(!plan.data_) throw ValidationError("Preview Create module first");
    require_reviewed(*plan.data_);
    auto checked=current_create_module_plan(ProjectReadView::retain(editor.retain_revision()),image,plan,control);
    const auto& objects=checked.data_->objects;
    // "Add 3 symbols and 12 relocations to module tables" for the ticked symbols and the relocations your object
    // proves; "Give 1 relocation its target in module tables" when the ticked rows only give targets.
    const auto changed_in=[](const AddedObject& object) {
        const auto count=[](std::size_t n,std::string_view one,std::string_view many) {
            return std::to_string(n)+" "+std::string(n==1?one:many);
        };
        std::size_t adds=0,targets=0;
        const auto constants=static_cast<std::size_t>(std::ranges::count(object.constants,true,&AddedConstants::ticked));
        for(const auto& proof:object.proven) if(proof.ticked) {
            adds+=proof.change==ProvenRelocation::Change::Add;
            targets+=proof.change==ProvenRelocation::Change::GiveTarget;
        }
        const auto added=added_counts(object.symbols.size(),constants,adds);
        if(!targets) return "Add "+added+" to module "+object.module.name;
        const auto give=count(targets,"relocation","relocations")+(targets==1?" its target":" their targets");
        if(object.symbols.empty() && !adds && !constants) return "Give "+give+" in module "+object.module.name;
        return "Add "+added+" and give "+give+" in module "+object.module.name;
    };
    const auto label=objects.size()==1 && !objects.front().new_module
        ? changed_in(objects.front())
        : objects.size()==1?"Create module":"Create modules for "+std::to_string(objects.size())+" objects";
    return editor.apply(label,[&](Project& p){install_create_module(p,image,checked,control);},control,&image);
}
namespace {
std::vector<std::string> move_replicated_group(Project& project, const ReplicatedDefinitions& definitions,
                                              const ReplicatedCopy& selected,
                                              const CreateModuleCapture& capture,
                                              const CreateModuleInput& input, const Module& destination,
                                              const NativeTaskControl* control)
{
    const auto group = std::ranges::find(definitions.groups, selected.group, &ReplicatedDefinition::id);
    if (group == definitions.groups.end())
        throw ValidationError("The selected copy has no replicated group.");
    std::vector<const ReplicatedCopy*> copies;
    for (const auto& copy : definitions.copies)
        if (copy.group == selected.group)
            copies.push_back(&copy);
    const auto includes = [&](const StableId& id) {
        return std::ranges::any_of(copies, [&](const auto* copy) { return copy->id == id; });
    };
    if (std::ranges::any_of(definitions.roles, [&](const auto& role) { return includes(role.copy); }))
        throw ValidationError("This replicated group has related symbols or relocations that need review before it can move.");
    if (std::ranges::any_of(definitions.reviews, [&](const auto& review) { return review.group == selected.group; }))
        throw ValidationError("Review the approved policy before moving this replicated group.");
    const auto unit_count = [&](const StableId& module) {
        return std::ranges::count(project.comparison_units, module, &ComparisonUnit::module_id);
    };
    // Moving the entire unit preserves its separate copy identity.
    if (unit_count(destination.id) == 0 || std::ranges::any_of(copies, [](const auto* copy) {
            return copy->unit_kind != ReplicatedUnitKind::Unit;
        }))
        throw ValidationError("The destination module needs a separate object assignment for each copy in this replicated group.");

    std::unordered_set<StableId> moved_allocations;
    std::unordered_set<StableId> moved_units;
    bool shares_allocation_or_object = false;
    for (const auto* copy : copies) {
        detail::task_checkpoint(control);
        if (copy->module == destination.id)
            continue;
        const auto allocation = std::ranges::find(project.contributions, copy->owner, &Contribution::id);
        const auto module = std::ranges::find(project.modules, copy->module, &Module::id);
        const auto unit = std::ranges::find(project.comparison_units, copy->unit, &ComparisonUnit::id);
        if (allocation == project.contributions.end() || module == project.modules.end() ||
            unit == project.comparison_units.end())
            throw ValidationError("A copy in this replicated group shares its bytes or object with other records.");
        shares_allocation_or_object |= !copy->size || allocation->size != *copy->size || allocation->rva != copy->start ||
            std::ranges::count(project.symbols, allocation->id, &ProjectSymbol::contribution_id) != 1 ||
            std::ranges::count(project.contributions, copy->module, &Contribution::module_id) != 1 ||
            unit_count(copy->module) != 1 || module->object_path == unit->object_path;
        moved_allocations.insert(copy->owner);
        moved_units.insert(copy->unit);
        for (const auto& object : capture.objects)
            if (&object != &input && std::ranges::any_of(object.symbols(), [&](const auto& symbol) {
                    return symbol.symbol == copy->symbol && symbol.captured;
                }))
                throw ValidationError("Another module's object defines a copy in this replicated group.");
    }
    if (moved_units.empty())
        return {};
    const auto owner_after_move = [&](const Contribution& allocation) -> const StableId& {
        return moved_allocations.contains(allocation.id) ? destination.id : allocation.module_id;
    };
    for (const auto& reference : project.references) {
        detail::task_checkpoint(control);
        if (reference.state != diffzilla::ReferenceState::Accepted)
            continue;
        const auto target = std::ranges::find(project.symbols, reference.target_id, &ProjectSymbol::id);
        if (target == project.symbols.end() || target->binding != SymbolBinding::Local)
            continue;
        const auto from = std::ranges::find(project.contributions, reference.contribution_id, &Contribution::id);
        const auto to = std::ranges::find(project.contributions, target->contribution_id, &Contribution::id);
        if (from != project.contributions.end() && to != project.contributions.end() &&
            from->module_id == to->module_id && owner_after_move(*from) != owner_after_move(*to))
            throw ValidationError("Moving this replicated group would break a local relocation.");
    }
    if (shares_allocation_or_object)
        throw ValidationError("A copy in this replicated group shares its bytes or object with other records.");

    std::vector<std::string> warnings{"This symbol is one of " + std::to_string(copies.size()) +
        " copies in replicated group " + group->linkage_name + ". All " + std::to_string(copies.size()) +
        " copies move to " + destination.name + "."};
    const auto& config = project.diff_configuration;
    std::map<StableId, StableId> rekey;
    for (const auto* copy : copies) {
        if (!moved_units.contains(copy->unit))
            continue;
        for (const auto& pair : config.pairs()) {
            if (pair.target != copy->symbol)
                continue;
            if (pair.unit == copy->unit)
                warnings.push_back("Reviewed pair " + pair.id + " follows the group to " + destination.name + ".");
            else if (pair.unit == copy->module)
                warnings.push_back("Reviewed pair " + pair.id + " is unused after this move. Review its pair in " +
                                   destination.name + ".");
        }
        for (const auto& mask : config.masks()) {
            if (mask.symbol != copy->symbol)
                continue;
            if (mask.unit == copy->unit)
                warnings.push_back("Mask " + mask.id + " follows the group to " + destination.name + ".");
            else if (mask.unit == copy->module && mask.side == DiffMaskSide::Target &&
                     mask.location == DiffMaskLocation::Symbol && mask.image_sha256 == project.image.sha256 &&
                     mask.offset <= *copy->size && mask.size <= *copy->size - mask.offset) {
                rekey.emplace(mask.id, copy->unit);
                warnings.push_back("Mask " + mask.id + " follows the group to " + destination.name + ".");
            } else if (mask.unit == copy->module)
                warnings.push_back("Mask " + mask.id + " is unused after this move. Review its bytes in " +
                                   destination.name + ".");
        }
    }
    for (auto& allocation : project.contributions)
        if (moved_allocations.contains(allocation.id))
            allocation.module_id = destination.id;
    for (auto& unit : project.comparison_units)
        if (moved_units.contains(unit.id))
            unit.module_id = destination.id;
    project.diff_configuration = rekey_reviewed_decisions(config, rekey);
    (void)replicated_definitions(project, {}, control);
    return warnings;
}
} // namespace

std::vector<std::string> install_symbol_owner(Project &project, const PeImage &image, const ImageInputSnapshot &snapshot,
                          std::string_view key, std::string_view symbol_id, const NativeTaskControl *control)
{
    const auto capture = snapshot.create_module_capture();
    if (!capture)
        throw ValidationError("Compare the object again before changing the module that owns its symbol.");
    verify_project_image(project.image, image);
    require_converted_relocations(project);
    if (capture->image_sha256 != image.sha256() ||
        state_digest(capture->source) != state_digest(detail::ProjectReadAccess::borrow(project)))
        throw ValidationError("The mapping changed. Compare the object again before moving its symbol.");
    const CreateModuleInput *input = nullptr, *same_file = nullptr;
    const auto file_name = [](std::string_view path) { return path.substr(path.find_last_of("/\\:") + 1); };
    for (const auto &object : capture->objects)
    {
        if (object.key == key || object.path == key)
        {
            if (input)
                throw ValidationError("Several compared objects match \"" + std::string(key) + "\". Use the key of one of them, such as \""
                                      + input->key + "\" or \"" + object.key + "\".");
            input = &object;
        }
        if (!same_file && file_name(object.path) == file_name(key))
            same_file = &object;
    }
    if (!input)
        throw ValidationError("No compared object is \"" + std::string(key) + "\". Give the full path that the comparison shows"
                              + (same_file ? ", such as \"" + same_file->path + "\"." : "."));
    if (!input->problem.empty() || input->ambiguous || !input->member.empty() || input->module.empty())
        throw ValidationError("Choose one module for this object before moving its symbol.");
    const auto destination = std::ranges::find(project.modules, input->module, &Module::id);
    if (destination == project.modules.end() || destination->origin != ModuleOrigin::Object)
        throw ValidationError("Choose one module for this object before moving its symbol.");
    if (!input->file.empty() && image_object_stamp(input->file, input->stamp.path, input->stamp.member) != input->stamp)
        throw ValidationError("The object changed or moved. Compare it again before moving its symbol.");
    std::optional<ReplicatedDefinitions> replicated;
    const ReplicatedCopy* group_copy = nullptr;
    if (project.required_features.contains("replicated-definitions")) {
        replicated = replicated_definitions(project, {}, control);
        const auto copy = std::ranges::find(replicated->copies, symbol_id, &ReplicatedCopy::symbol);
        if (copy != replicated->copies.end())
            group_copy = &*copy;
        else if (std::ranges::any_of(replicated->roles, [&](const auto& role) { return role.entity == symbol_id; }))
            throw ValidationError("This symbol is a related record in a replicated group. Review the group before moving it.");
    }
    const CreateModuleSymbol *captured = nullptr;
    std::size_t definitions = 0;
    for (const auto &object : capture->objects)
        for (const auto &symbol : object.symbols())
            if (symbol.symbol == symbol_id)
            {
                ++definitions;
                if (&object == input)
                    captured = &symbol;
            }
    if (!captured || definitions != 1 || !captured->captured || !captured->complete || !captured->size ||
        captured->comdat || captured->state == "ambiguous" || captured->state == "several-objects")
        throw ValidationError("This symbol needs a complete, unique non-COMDAT pair before moving its owner.");
    require_same_unreadable(*capture, "Compare the objects again before moving a symbol.");
    if (!capture->unreadable.empty() && !certain_function(*captured))
        throw ValidationError(unreadable_owner(*capture, captured->object_name));
    for (const auto &own : project.diff_configuration.own())
        if (own.object == input->key && own.symbol == captured->object_name)
            throw ValidationError("Remove the Not in the original mark before moving this symbol.");
    const auto symbol = std::ranges::find(project.symbols, symbol_id, &ProjectSymbol::id);
    if (symbol != project.symbols.end() && symbol->lead && symbol->kind != SymbolKind::Function)
        throw ValidationError("Moving the owner of data with a lead is not supported. Clear the lead first.");
    if (symbol == project.symbols.end() || !symbol->rva || symbol->extent_start() != captured->start || symbol->lead != captured->lead ||
        (symbol->kind == SymbolKind::Function) != captured->code)
        throw ValidationError("The pair from the comparison no longer identifies this original symbol.");
    if (captured->pair.empty() && std::ranges::count(project.symbols, symbol->name, &ProjectSymbol::name) != 1)
        throw ValidationError("The original name has several definitions. Review this pair before moving its owner.");
    const auto owned = std::ranges::find(project.contributions, symbol->contribution_id, &Contribution::id);
    if (owned == project.contributions.end())
        throw ValidationError("This symbol has no owner. Use Create module first.");
    if (group_copy)
        return move_replicated_group(project, *replicated, *group_copy, *capture, *input, *destination, control);
    if (owned->module_id == destination->id)
        return {};
    auto start = captured->start.value;
    auto end = std::uint64_t(start) + captured->size;
    if (owned->comdat || start < owned->rva.value || end > std::uint64_t(owned->rva.value) + owned->size ||
        (symbol->size && *symbol->size + std::uint64_t{symbol->lead} != captured->size))
        throw ValidationError("The symbol does not fit inside its current allocation.");
    if (!captured->code && !symbol->size) {
        auto boundary = std::uint64_t(owned->rva.value) + owned->size;
        bool mapped_end = !owned->provenance.ends_with(":size-from-object");
        for (const auto& next : project.symbols)
            if (next.contribution_id == owned->id && next.rva && next.rva->value > start && next.extent_start().value < boundary) {
                boundary = next.extent_start().value;
                mapped_end = true;
            }
        if (!mapped_end || end != boundary)
            throw ValidationError("Data size is unconfirmed. Review its size before moving its owner.");
    }
    const auto& config = project.diff_configuration;
    const auto old = std::ranges::find(project.modules, owned->module_id, &Module::id);
    std::set<StableId> old_scopes{owned->module_id};
    const auto remember_path = [&](std::string_view path) {
        if (path.empty())
            return;
        old_scopes.insert(object_key(path));
        if (!config.rebuilt_root().empty()) {
            const auto folder = resolve_settings_path(project.root, config.rebuilt_root());
            const auto absolute = resolve_settings_path(folder, path).lexically_normal().generic_u8string();
            old_scopes.insert(object_key(std::string(absolute.begin(), absolute.end())));
        }
    };
    if (old != project.modules.end())
        remember_path(old->object_path);
    const auto settings = resolved_object_settings(config, detail::ProjectReadAccess::borrow(project));
    const auto remember_setting = [&](const StableId& unit) {
        if (const auto found = settings->units.find(unit); found != settings->units.end())
            remember_path(found->second.object_path);
    };
    remember_setting(owned->module_id);
    for (const auto& unit : project.comparison_units)
        if (unit.module_id == owned->module_id) {
            old_scopes.insert(unit.id);
            remember_path(unit.object_path);
            remember_setting(unit.id);
        }

    const auto new_scope = input->unit.empty() ? destination->id : input->unit;
    std::map<StableId, StableId> rekey;
    std::vector<std::string> warnings;
    const bool has_pair = std::ranges::any_of(config.pairs(), [&](const auto& pair) {
        return pair.unit == new_scope && pair.target == symbol_id;
    });
    bool carried_pair = false;
    for (const auto& pair : config.pairs()) {
        if (pair.target != symbol_id || !old_scopes.contains(pair.unit))
            continue;
        if (!has_pair && !carried_pair && pair.base_symbol == captured->object_name) {
            rekey.emplace(pair.id, new_scope);
            carried_pair = true;
            warnings.push_back("Reviewed pair " + pair.id + " follows this symbol to " + destination->name + ".");
        } else {
            warnings.push_back("Reviewed pair " + pair.id + " is unused after this move. Review its pair in " +
                               destination->name + ".");
        }
    }
    for (const auto& mask : config.masks()) {
        if (mask.symbol != symbol_id || !old_scopes.contains(mask.unit))
            continue;
        if (mask.side == DiffMaskSide::Target && mask.location == DiffMaskLocation::Symbol &&
            mask.image_sha256 == image.sha256() && mask.offset <= captured->size &&
            mask.size <= captured->size - mask.offset) {
            rekey.emplace(mask.id, new_scope);
            warnings.push_back("Mask " + mask.id + " follows this symbol to " + destination->name + ".");
        } else {
            warnings.push_back("Mask " + mask.id + " is unused after this move. Review its bytes in " +
                               destination->name + ".");
        }
    }
    if (captured->code && !symbol->size)
    {
        const auto names = detail::shared_named_index(capture->source, image, control);
        const auto found = names->discover(image, captured->entry(), control);
        if (!found->complete || !found->safe_layout || found->membership_ambiguous || found->limited ||
            found->primary.end != end)
            throw ValidationError("The function size is unconfirmed. Review it before moving the function.");
    }
    if (captured->code && captured->storage != Storage::Code)
        throw ValidationError("The pair from the comparison has a different storage kind. Review it before moving the symbol.");
    if (owned->common)
    {
        // An object defines COMMON storage only by its symbols, so filler moves along when no symbol would be left with it.
        bool before = false, after = false;
        for (const auto& other : project.symbols)
            if (other.contribution_id == owned->id && other.rva && other.id != symbol_id)
            {
                before |= other.rva->value < start;
                after |= other.rva->value >= end;
            }
        const auto last = std::uint64_t(owned->rva.value) + owned->size;
        if (!before) start = owned->rva.value;
        if (!after) end = last;
    }
    std::unordered_map<std::string, const Contribution *> allocations;
    std::unordered_map<std::string, const ProjectSymbol *> symbols;
    for (const auto &allocation : project.contributions)
        allocations.emplace(allocation.id, &allocation);
    for (const auto &item : project.symbols)
        symbols.emplace(item.id, &item);
    const auto new_module = [&](const Contribution &allocation, std::uint32_t address) -> std::string_view {
        return allocation.id == owned->id && address >= start && address < end ? std::string_view(destination->id)
                                                                               : std::string_view(allocation.module_id);
    };
    for (const auto &reference : project.references)
        if (reference.state == diffzilla::ReferenceState::Accepted)
        {
            detail::task_checkpoint(control);
            if (reference.target_id == "anchor:" + owned->id &&
                (start != owned->rva.value || end != std::uint64_t(owned->rva.value) + owned->size))
                throw ValidationError("Review references to this allocation's anchor before moving only part of it.");
            const auto target = symbols.find(reference.target_id);
            if (target == symbols.end() || target->second->binding != SymbolBinding::Local || !target->second->rva)
                continue;
            const auto from = allocations.find(reference.contribution_id),
                       to = allocations.find(target->second->contribution_id);
            if (from == allocations.end() || to == allocations.end())
                continue;
            if (from->second->module_id == to->second->module_id &&
                new_module(*from->second, reference.source.value) !=
                    new_module(*to->second, target->second->rva->value))
                throw ValidationError(
                    "Moving this symbol would break a local relocation. Review its relocations first.");
        }
    const auto old_id = owned->id;
    const auto section = owned->section_id;
    const auto destination_id = destination->id;
    for (const auto &other : project.symbols)
        if (other.contribution_id == old_id && other.rva)
        {
            detail::task_checkpoint(control);
            const auto first = other.extent_start().value;
            const auto last = std::uint64_t(other.rva->value) + other.size.value_or(1);
            if (first < end && last > start && other.id != symbol_id)
            {
                if (other.kind == SymbolKind::Function || first < start || last > end)
                    throw ValidationError(
                        "Another symbol crosses or shares this span. Review its allocation before moving the owner.");
            }
        }
    const auto original_start=owned->rva.value;
    const auto original_alignment = owned->alignment;
    const auto original_provenance = owned->provenance;
    std::vector<StableId> fragments{old_id};
    auto move_id = old_id;
    if (start > original_start)
    {
        move_id = split_contribution(
            project, {old_id, Rva{start}, fresh_id(project, "allocation", old_id + ":move-head"), section});
        fragments.push_back(move_id);
    }
    const auto moving = *std::ranges::find(project.contributions, move_id, &Contribution::id);
    if (end < std::uint64_t(moving.rva.value) + moving.size)
        fragments.push_back(
            split_contribution(project, {move_id, Rva{static_cast<std::uint32_t>(end)},
                                         fresh_id(project, "allocation", old_id + ":move-tail"), section}));
    for (const auto &fragment : fragments)
    {
        auto replacement = *std::ranges::find(project.contributions, fragment, &Contribution::id);
        replacement.provenance = original_provenance;
        if (original_alignment)
            replacement.alignment = std::gcd(*original_alignment, replacement.rva.value - original_start);
        if (fragment == move_id)
            replacement.module_id = destination_id;
        update_contribution(project, replacement);
    }
    project.diff_configuration = rekey_reviewed_decisions(config, rekey);
    return warnings;
}
void validate_symbol_owner_move(const Project& before, Project& after, const PeImage& image,
                                const NativeTaskControl* control)
{
    ++move_validation_work;
    check_allocation_conflicts(allocation_conflicts(before), after);
    validate_switch_storage_adoption(before, after, &image, control);
}
bool move_symbol_owner(ProjectEditor &editor, const PeImage &image, const ImageInputSnapshot &snapshot,
                       std::string_view object, std::string_view symbol, const NativeTaskControl *control,
                       std::vector<std::string>* warnings)
{
    std::vector<std::string> reviewed;
    const bool changed = editor.apply(
        "Move symbol owner",
        [&](Project &project) {
            reviewed = install_symbol_owner(project, image, snapshot, object, symbol, control);
            validate_symbol_owner_move(editor.draft(), project, image, control);
        }, control, &image);
    if (warnings)
        *warnings = std::move(reviewed);
    return changed;
}

} // namespace diffzilla::diff
