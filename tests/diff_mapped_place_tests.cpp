// Operands that lead to the address in the original through another symbol than the mapping reads there.
#include "diffzilla/diff_package.hpp"
#include "diffzilla/export.hpp"
#include "diffzilla/image.hpp"
#include "diffzilla/listing.hpp"
#include "diff_project.hpp"
#include "named_index.hpp"
#include "table_leads_fixture.hpp"
#include "test_case.hpp"

namespace
{
using namespace diffzilla;
using testing::LeadCodeFixture;
using test::require;
namespace d = diffzilla::diff;
constexpr std::uint32_t place = LeadCodeFixture::constants;

// `first_` has an operand with the address `rva`: 0xa1 reads 4 bytes there and 0xa0 one.
LeadCodeFixture reads(std::uint32_t rva, std::initializer_list<unsigned> opcode)
{
    LeadCodeFixture f;
    f.constant_bytes.resize(0x40);
    f.name("first_");
    f.code(opcode);
    f.address(rva);
    f.code({0xc3, 0x90, 0x90});
    return f;
}
ProjectSymbol variable(std::string name, std::uint32_t rva, SymbolBinding binding = SymbolBinding::External)
{
    return {name, name, {}, {}, Rva{rva}, binding, SymbolKind::Data};
}
enum class From { NamesList, StoredRelocation, Package, ProposedRelocation, RejectedRelocation, Module };
constexpr std::initializer_list<unsigned> load = {0xa1}, load_byte = {0xa0}, load_indexed = {0x8b, 0x80}, load_byte_indexed = {0x8a, 0x80}, lea = {0x8d, 0x05}, lea_indexed = {0x8d, 0x80};
struct Case {
    std::uint32_t address = place + 5;
    std::vector<ProjectSymbol> symbols{variable("handler", place), variable("font", place + 8)};
    std::string name = "font";
    std::int64_t distance = -3;
    std::initializer_list<unsigned> opcode = load;
    std::string compiler = "watcom10.6";
    bool own_static = false, relocations = true;
    std::string other_module; // The symbol that a second module owns.
};
d::Result compared(const Case& c, From from)
{
    const auto original = reads(c.address, c.opcode);
    const auto bytes = original.image(c.relocations);
    const auto image = parse_pe(bytes);
    const test::TempDir temporary("mapped-place");
    auto project = from == From::NamesList ? original.project(bytes, c.compiler) : original.owned(bytes, c.compiler);
    project.symbols.insert(project.symbols.end(), c.symbols.begin(), c.symbols.end());
    if (!c.other_module.empty()) {
        const auto section = std::ranges::find_if(project.sections, [](const LogicalSection& s) { return s.start.value <= place && s.end > place; });
        project.modules.push_back({"n", "Other", "other.obj", "modules/n.toml"});
        project.contributions.push_back({"d", "n", section->id, Rva{place}, 0x40, SectionKind::Data, 4});
        testing::symbol_of(project, c.other_module).contribution_id = "d";
    }
    if (from != From::NamesList && from != From::Module)
        project.references.push_back({"field", "c", Rva{LeadCodeFixture::text + static_cast<std::uint32_t>(c.opcode.size())}, RelocationKind::Dir32, c.symbols[0].id,
                                      std::int64_t{c.address} - c.symbols[0].rva->value, Rva{c.address},
                                      from == From::StoredRelocation || from == From::Package ? diffzilla::ReferenceState::Accepted
                                          : from == From::ProposedRelocation ? diffzilla::ReferenceState::Unresolved : diffzilla::ReferenceState::Rejected});
    derive_format_state(project);
    save_project_new(project, temporary.path() / "project");
    const auto model = load_project_read_view(temporary.path() / "project");
    const Listing listing(model, &image);
    const auto object = d::parse_coff(original.object(), d::object_limits(model.toolchain()));
    const auto refer = [&](d::SymbolInput& yours) {
        auto& field = yours.references.at(0);
        field.target_name = c.name;
        field.addend = c.distance;
        field.target_address.reset();
        field.native_target.clear();
        field.coff_section_target = false;
        field.coff_target_own_static = c.own_static;
        field.coff_undefined_external = !c.own_static;
        field.coff_target_location = c.own_static ? d::Location::Defined : d::Location::Undefined;
        field.target_storage.reset();
    };
    if (from == From::Package) {
        export_project(load_project_snapshot(temporary.path() / "project"), image, temporary.path() / "package");
        const auto package = d::load_package(temporary.path() / "package");
        const auto unit = std::ranges::find(package.units(), std::string("m"), &d::PackageUnit::id)->id;
        const auto& symbol = package.select(unit, "first_");
        auto original_side = package.input(symbol);
        auto yours = package.read_base(symbol, object, package.select_base_pair(symbol, object).index);
        refer(yours);
        package.resolve_references(yours, unit);
        d::CompareOptions options;
        options.toolchain = package.identity().compiler;
        return d::compare(original_side, yours, options);
    }
    auto yours = d::read_rebuilt_symbol(object, d::find_definition(object, "first_").value());
    refer(yours);
    const auto target = from == From::NamesList
        ? d::ownerless_symbol_input(model, image, listing, "first_", *detail::shared_named_index(model, image))->input
        : d::project_symbol_input(model, image, listing, "first_");
    d::resolve_reference_addresses(yours, model, nullptr, d::reference_unit(model, target));
    auto options = d::configured_options(model.diff_configuration());
    options.toolchain = model.toolchain();
    return d::compare(target, yours, options);
}
bool same(const d::Result& result) { return result.rows.at(0).change == d::Change::Equal; }
void both(const Case& c, bool expected, const std::string& what)
{
    for (const auto from : {From::NamesList, From::StoredRelocation, From::Package}) {
        const auto result = compared(c, from);
        std::string notes;
        for (const auto& note : result.diagnostics) notes += "; " + note;
        for (const auto& note : result.annotations) notes += "; " + note.message;
        require(same(result) == expected, what + (from == From::NamesList ? " (names list)" : from == From::Package ? " (package)" : " (module)") + notes);
    }
}
std::string text(const d::Line& line)
{
    std::string out;
    for (const auto& token : line.tokens) out += token.text;
    return out;
}

void a_distance_in_front_of_a_symbol_matches()
{
    both({}, true, "font-3 is not the place that the original reads as handler+5");
    const auto result = compared({}, From::StoredRelocation);
    require(text(*result.rows.at(0).target).find("handler+0x5") != std::string::npos
                && text(*result.rows.at(0).base).find("font-0x3") != std::string::npos, "the row does not show both readings");
    require(std::ranges::any_of(result.annotations, [](const auto& note) { return note.message.starts_with("1 operand matches by its address"); }),
            "the result does not say that the address decided");
    Case array; // An array that starts at another index.
    array.distance = -0x10;
    array.symbols[1].rva = Rva{place + 0x15};
    both(array, true, "a larger distance differs");
    Case inside; // The mapping reads the place from a larger symbol around yours.
    inside.symbols[1].rva = Rva{place + 1};
    inside.distance = 4;
    require(same(compared(inside, From::StoredRelocation)), "a symbol inside the one in the mapping differs");
}
void another_address_differs()
{
    Case c;
    c.distance = -4;
    both(c, false, "font-4 matches handler+5");
    c.distance = 3;
    both(c, false, "font+3 matches handler+5");
}
void the_start_of_another_symbol_needs_a_reason()
{
    Case c;
    c.symbols = {variable("handler", place + 5), variable("font", place + 8)};
    both(c, true, "an operand of 4 bytes at font-3 reads font, but does not match");
    c.opcode = load_byte;
    both(c, false, "1 byte at font-3 is only in handler, but matches");
    const auto result = compared(c, From::StoredRelocation);
    require(std::ranges::find(result.rows.at(0).causes, "Your font-0x3 leads to the same address, but the original has handler there") != result.rows.at(0).causes.end(),
            "the row does not say why");
    c.opcode = lea;
    both(c, false, "lea of font-3 reads nothing in font, but matches the address of handler");
    c.opcode = load_indexed;
    both(c, false, "an operand with a register does not read at font-3, but matches the address of handler");
    c.opcode = load;
    c.symbols[1].rva = Rva{place + 9};
    c.distance = -4;
    both(c, false, "4 bytes at font-4 do not reach font, but match");
    c.symbols[1].rva = Rva{place};
    c.distance = 5;
    both(c, false, "font+5 matches another symbol that starts there");
    c.symbols[1].rva = Rva{place + 5};
    c.distance = 0;
    both(c, true, "two names of one place differ");
}
void an_array_in_front_of_which_a_small_variable_is_matches_with_a_register()
{
    Case c;
    c.symbols = {variable("handler", place + 4), variable("font", place + 8)};
    c.address = place + 4;
    c.distance = -4;
    c.opcode = load_indexed;
    both(c, false, "[eax+font-4] matches handler, whose size is unknown");
    c.symbols[0].size = 4;
    for (const auto from : {From::NamesList, From::StoredRelocation}) {
        const auto result = compared(c, from);
        require(same(result), "[eax+font-4] differs, although handler has only the 4 bytes that the operand reads");
        require(text(*result.rows.at(0).target).find("handler") != std::string::npos && text(*result.rows.at(0).base).find("font-0x4") != std::string::npos,
                "the row does not show both readings");
        require(std::ranges::any_of(result.annotations, [](const auto& note) { return note.message.starts_with("1 operand matches by its address"); }),
                "the result does not say that the address decided");
    }
    require(!same(compared(c, From::Package)), "a package has the size of a symbol that it doesn't own");
    // Any of the four bytes can be the one that the original means.
    c.opcode = load_byte_indexed;
    both(c, false, "a byte of handler matches");
    c.opcode = lea_indexed;
    both(c, false, "lea with a register matches");
    c.opcode = load_indexed;
    c.address = place + 5;
    both(c, false, "another address matches");
    // The array is in front of the small variable.
    c = {};
    c.symbols = {variable("handler", place + 8), variable("font", place)};
    c.symbols[0].size = 4;
    c.address = place + 8;
    c.distance = 8;
    c.opcode = load_indexed;
    both(c, false, "[eax+font+8] matches handler");
}
void a_place_past_another_symbol_differs()
{
    Case c;
    c.symbols = {variable("handler", place + 4), variable("font", place)};
    c.distance = 5;
    both(c, false, "font+5 matches handler+1, although handler starts in between");
    // The stored target is `far`, in front of both.
    c.symbols = {variable("far", place), variable("font", place + 8), variable("handler", place + 0x10)};
    c.address = place + 0x20;
    c.distance = 0x18;
    both(c, false, "font+0x18 matches a place past handler, because the stored target is another symbol");
    const auto causes = compared(c, From::StoredRelocation).rows.at(0).causes;
    require(std::ranges::find(causes, "Your font+0x18 leads to the same address, but the original has handler+0x10 there") != causes.end(),
            "the row does not name the nearest symbol");
    c.symbols.pop_back();
    for (const auto from : {From::StoredRelocation, From::Package}) require(same(compared(c, from)), "font+0x18 differs without another symbol in between");
}
void your_symbol_has_to_be_the_one_in_the_mapping()
{
    Case c;
    c.name = "unknown";
    both(c, false, "a name without a symbol matches");
    c = {};
    c.symbols.push_back(variable("other", place + 0x20));
    c.symbols.back().name = "font";
    both(c, false, "a name that two symbols have matches");
    c.symbols.back().rva.reset();
    c.symbols.back().binding = SymbolBinding::Local;
    both(c, false, "a name that a symbol without an address has too matches");
    c = {};
    c.symbols[1].binding = SymbolBinding::Local;
    c.other_module = "font";
    for (const auto from : {From::StoredRelocation, From::Package}) {
        c.own_static = false;
        require(!same(compared(c, from)), "an external matches a static of another module");
        c.own_static = true;
        require(!same(compared(c, from)), "a static matches one of another module");
    }
    c = {};
    c.other_module = "font";
    for (const auto from : {From::StoredRelocation, From::Package}) require(same(compared(c, from)), "a global of another module differs");
    c = {};
    c.own_static = true;
    both(c, true, "a static differs although no module owns the only symbol with its name");
    for (const auto from : {From::NamesList, From::Package}) {
        const auto result = compared(c, from);
        require(std::ranges::any_of(result.annotations, [](const auto& note) { return note.message.starts_with("No module owns font in the mapping"); }),
                "nothing says that other objects were not checked");
    }
}
// The original's own target is a static of another module, and your object refers to an external of that name.
void a_static_of_another_module_is_never_your_external()
{
    for (const auto* compiler : {"msvc6.0", "watcom10.6"}) {
        Case c;
        c.compiler = compiler;
        c.symbols[0].binding = SymbolBinding::Local;
        c.other_module = c.name = "handler";
        c.distance = 5;
        const auto result = compared(c, From::StoredRelocation);
        require(!same(result), "an external matches a static of another module at the same distance");
        require(std::ranges::any_of(result.rows.at(0).causes, [](const auto& cause) { return cause.starts_with("Your object refers to handler in another object"); }),
                "the row does not say why");
        // An export has no such reference, so a package needs no rule of its own.
        bool refused = false;
        try {
            compared(c, From::Package);
        } catch (const ValidationError&) {
            refused = true;
        }
        require(refused, "a package has a reference to a static of another module");
        c.symbols[0].binding = SymbolBinding::External;
        for (const auto from : {From::StoredRelocation, From::Package}) require(same(compared(c, from)), "an external of another module differs");
    }
}
void the_original_has_to_have_an_address_there()
{
    Case c;
    require(!same(compared(c, From::ProposedRelocation)), "a relocation that nobody accepted matches");
    require(!same(compared(c, From::RejectedRelocation)), "a rejected relocation matches");
    require(same(compared(c, From::Module)), "a base relocation without a stored one is not enough");
    c.relocations = false;
    require(!same(compared(c, From::Module)), "a number matches");
    require(!same(compared(c, From::NamesList)), "a number in an original without base relocations matches");
    require(same(compared(c, From::StoredRelocation)), "an accepted relocation is not enough without base relocations");
}
// A table entry or a call that both sides resolve to `address`, under two names.
d::Result fields(d::Storage storage, std::vector<unsigned char> bytes, d::Reference original, d::Reference yours)
{
    d::SymbolInput target;
    target.name = "table";
    target.storage = storage;
    target.size = static_cast<std::uint32_t>(bytes.size());
    for (const auto byte : bytes) target.bytes.push_back(std::byte{byte});
    auto base = target;
    target.references = {std::move(original)};
    base.references = {std::move(yours)};
    d::CompareOptions options;
    options.toolchain = "watcom10.6";
    return d::compare(target, base, options);
}
void table_entries_and_calls_follow_the_same_rule()
{
    d::Reference original, yours;
    original.type = yours.type = 6;
    original.native_id = "field";
    original.target_name = "handler";
    original.addend = 5;
    original.target_address = 0x402080;
    yours.target_name = "font";
    yours.addend = -3;
    yours.mapped_address = 0x402088;
    const std::vector<unsigned char> entry{0x85, 0x20, 0x40, 0};
    require(fields(d::Storage::Data, entry, original, yours).strict_percent == 100, "a table entry differs");
    auto other = yours;
    other.mapped_address = 0x402089;
    require(fields(d::Storage::Data, entry, original, other).strict_percent != 100, "a table entry with another address matches");
    auto start = original;
    start.target_address = 0x402085;
    start.addend = 0;
    const auto named = fields(d::Storage::Data, entry, start, yours);
    require(named.strict_percent != 100, "a table entry matches the start of another symbol");
    require(std::ranges::any_of(named.annotations, [](const auto& note) { return note.message.ends_with("but the original has handler there"); }),
            "the comparison does not say why the table entry differs");

    original = {};
    original.offset = 1;
    original.type = 20;
    original.address_in_image = true;
    original.target_name = "first_name";
    original.target_address = 0x401000;
    yours = {};
    yours.offset = 1;
    yours.type = 20;
    yours.target_name = "second_name";
    yours.mapped_address = 0x401000;
    const std::vector<unsigned char> call{0xe8, 0, 0, 0, 0, 0xc3};
    require(fields(d::Storage::Code, call, original, yours).strict_percent == 100, "a call to a second name of one function differs");
    yours.mapped_address = 0x401010;
    require(fields(d::Storage::Code, call, original, yours).strict_percent != 100, "a call to another function matches");
}
// `first_` calls 0x1010, which the mapping stores as first_ and a distance. Your object calls `second_`.
void a_call_to_code_without_a_name_says_so()
{
    LeadCodeFixture f;
    f.name("first_");
    f.code({0xe8, 0x0b, 0, 0, 0, 0xc3, 0x90, 0x90});
    f.name("second_");
    f.code({0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x40, 0xc3});
    const auto bytes = f.image();
    const auto image = parse_pe(bytes);
    for (const bool named : {false, true}) for (const bool packaged : {false, true}) {
        const test::TempDir temporary("mapped-place");
        auto project = f.owned(bytes);
        project.references.push_back({"field", "c", Rva{LeadCodeFixture::text + 1}, RelocationKind::Rel32, "first_", 0x10,
                                      Rva{LeadCodeFixture::text + 0x10}, diffzilla::ReferenceState::Accepted});
        // Added after the relocation was stored.
        if (named) project.symbols.push_back({"third_", "third_", "c", {}, Rva{LeadCodeFixture::text + 0x10}, SymbolBinding::External, SymbolKind::Function});
        derive_format_state(project);
        save_project_new(project, temporary.path() / "project");
        d::SymbolInput original;
        if (packaged) {
            export_project(load_project_snapshot(temporary.path() / "project"), image, temporary.path() / "package");
            const auto package = d::load_package(temporary.path() / "package");
            original = package.input(package.select(package.units()[0].id, "first_"));
        } else {
            const auto model = load_project_read_view(temporary.path() / "project");
            original = d::project_symbol_input(model, image, Listing(model, &image), "first_");
        }
        auto yours = original;
        auto& field = yours.references.at(0);
        field = {};
        field.offset = 1;
        field.type = 20;
        field.target_name = "second_";
        field.mapped_address = LeadCodeFixture::base + LeadCodeFixture::text + 8;
        d::CompareOptions options;
        options.toolchain = "watcom10.6";
        const auto result = d::compare(original, yours, options);
        const bool said = std::ranges::any_of(result.annotations, [](const auto& note) {
            return note.message == "+0x0: The original calls code that has no name in the mapping. first_+0x10 is only its distance from "
                                   "the nearest name before it";
        });
        require(!same(result) && said != named, named ? "a call to a third function is reported as one without a name"
                                                       : "the comparison does not say that the called function has no name");
    }
}
void another_compiler_compares_names()
{
    Case c;
    c.compiler = "msvc6";
    both(c, false, "a Microsoft project matches by the address");
}
} // namespace

int main(int argc, char** argv)
{
    return test::run(argc, argv, {
        {"a_call_to_code_without_a_name_says_so", a_call_to_code_without_a_name_says_so},
        {"a_distance_in_front_of_a_symbol_matches", a_distance_in_front_of_a_symbol_matches},
        {"a_place_past_another_symbol_differs", a_place_past_another_symbol_differs},
        {"an_array_in_front_of_which_a_small_variable_is_matches_with_a_register", an_array_in_front_of_which_a_small_variable_is_matches_with_a_register},
        {"another_address_differs", another_address_differs},
        {"another_compiler_compares_names", another_compiler_compares_names},
        {"table_entries_and_calls_follow_the_same_rule", table_entries_and_calls_follow_the_same_rule},
        {"a_static_of_another_module_is_never_your_external", a_static_of_another_module_is_never_your_external},
        {"the_original_has_to_have_an_address_there", the_original_has_to_have_an_address_there},
        {"the_start_of_another_symbol_needs_a_reason", the_start_of_another_symbol_needs_a_reason},
        {"your_symbol_has_to_be_the_one_in_the_mapping", your_symbol_has_to_be_the_one_in_the_mapping},
    });
}
