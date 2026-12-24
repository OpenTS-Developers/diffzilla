#include "diffzilla/scan.hpp"
#include "discovery_fixture.hpp"
#include "reference_selection.hpp"
#include "project_read_access.hpp"

#include "diffzilla/allocation.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/reference.hpp"
#include "diffzilla/seed.hpp"

#include <algorithm>
#include <random>
#include <chrono>
#include <filesystem>
#include <functional>
#include <iostream>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include "test_case.hpp"

namespace {

using namespace diffzilla;
namespace fs = std::filesystem;

using ::diffzilla::test::require;

template<class Function>
void rejects(Function&& function, std::string_view message)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try { function(); }
    catch (const ValidationError& error) {
        require(std::string_view(error.what()).find(message) != std::string_view::npos,
                std::string("unexpected diagnostic: ") + error.what());
        return;
    }
    throw std::runtime_error("expected a refusal containing: " + std::string(message));
}

struct Temporary {
    fs::path path;
    Temporary()
    {
        path = fs::temp_directory_path() / ("diffzilla-scan-" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()) + "-" + std::to_string(std::random_device{}()));
        require(fs::create_directory(path), "temporary directory collision");
    }
    ~Temporary()
    {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }
};

void put16(std::vector<std::byte>& bytes, std::size_t offset, std::uint16_t value)
{
    for (unsigned index = 0; index < 2; ++index)
        bytes.at(offset + index) = static_cast<std::byte>((value >> (index * 8)) & 0xff);
}

void put32(std::vector<std::byte>& bytes, std::size_t offset, std::uint32_t value)
{
    for (unsigned index = 0; index < 4; ++index)
        bytes.at(offset + index) = static_cast<std::byte>((value >> (index * 8)) & 0xff);
}

void put_code(std::vector<std::byte>& bytes, std::size_t offset, std::initializer_list<unsigned> code)
{
    std::size_t index = 0;
    for (const auto value : code) bytes.at(offset + index++) = static_cast<std::byte>(value & 0xff);
}

constexpr std::size_t text_at(std::uint32_t rva) { return rva - 0x1000 + 0x200; }
constexpr std::size_t rdata_at(std::uint32_t rva) { return rva - 0x2000 + 0x600; }
constexpr std::size_t data_at(std::uint32_t rva) { return rva - 0x3000 + 0x800; }

// A generated PE32 carrying one instance of every operand shape the analyzer
// reads. Nothing here is executed; the bytes are data.
std::vector<std::byte> image_bytes()
{
    std::vector<std::byte> bytes(0xa00);
    constexpr std::size_t pe = 0x80, optional = pe + 24, section_table = optional + 224;
    put16(bytes, 0, 0x5a4d);
    put32(bytes, 0x3c, pe);
    put32(bytes, pe, 0x00004550);
    put16(bytes, pe + 4, 0x014c);
    put16(bytes, pe + 6, 3);
    put16(bytes, pe + 20, 224);
    put16(bytes, pe + 22, 0x0102);
    put16(bytes, optional, 0x010b);
    put32(bytes, optional + 16, 0x1000);
    put32(bytes, optional + 28, 0x00400000);
    put32(bytes, optional + 32, 0x1000);
    put32(bytes, optional + 36, 0x200);
    put32(bytes, optional + 56, 0x5000);
    put32(bytes, optional + 60, 0x200);
    put32(bytes, optional + 92, 16);
    const auto section = [&](unsigned index, std::string_view name, std::uint32_t rva,
                             std::uint32_t virtual_size, std::uint32_t raw, std::uint32_t raw_size,
                             std::uint32_t flags) {
        const auto record = section_table + index * 40;
        for (std::size_t i = 0; i < name.size(); ++i) bytes.at(record + i) = static_cast<std::byte>(name[i]);
        put32(bytes, record + 8, virtual_size);
        put32(bytes, record + 12, rva);
        put32(bytes, record + 16, raw_size);
        put32(bytes, record + 20, raw);
        put32(bytes, record + 36, flags);
    };
    section(0, ".text", 0x1000, 0x400, 0x200, 0x400, 0x60000020);
    section(1, ".rdata", 0x2000, 0x200, 0x600, 0x200, 0x40000040);
    section(2, ".data", 0x3000, 0x400, 0x800, 0x200, 0xc0000040);
    for (std::size_t index = 0x200; index < 0x600; ++index) bytes[index] = std::byte{0xcc};

    put_code(bytes, text_at(0x1000), {0xe8, 0x0b, 0x00, 0x00, 0x00});          // call 0x1010
    put_code(bytes, text_at(0x1005), {0xff, 0x15});                            // call [0x402100]
    put32(bytes, text_at(0x1007), 0x00402100);
    put_code(bytes, text_at(0x100b), {0xe9, 0x30, 0x00, 0x00, 0x00});          // jmp 0x1040
    put_code(bytes, text_at(0x1010), {0xa1});                                  // mov eax, [0x403000]
    put32(bytes, text_at(0x1011), 0x00403000);
    put_code(bytes, text_at(0x1015), {0x8b, 0x04, 0x85});                      // mov eax, [eax*4+0x402000]
    put32(bytes, text_at(0x1018), 0x00402000);
    put_code(bytes, text_at(0x101c), {0xb8});                                  // mov eax, 0x403004
    put32(bytes, text_at(0x101d), 0x00403004);
    put_code(bytes, text_at(0x1021), {0xb8});                                  // mov eax, 0x404000
    put32(bytes, text_at(0x1022), 0x00404000);
    put_code(bytes, text_at(0x1026), {0x74, 0x02});                            // je 0x102a
    put_code(bytes, text_at(0x1028), {0xeb, 0x16});                            // jmp 0x1040
    put_code(bytes, text_at(0x102a), {0xc3});
    put_code(bytes, text_at(0x1040), {0xff, 0x24, 0x85});                      // jmp [eax*4+0x401060]
    put32(bytes, text_at(0x1043), 0x00401060);
    put32(bytes, text_at(0x1060), 0x00401070);
    put32(bytes, text_at(0x1064), 0x00401074);
    put32(bytes, text_at(0x1068), 0x00401078);
    put32(bytes, text_at(0x106c), 0x00000000);
    for (const std::uint32_t target : {0x1070u, 0x1074u, 0x1078u}) put_code(bytes, text_at(target), {0xc3});
    put_code(bytes, text_at(0x1080), {0x90, 0xff, 0xff});                      // nop, then an invalid encoding
    // Two mapped functions sharing one allocation (module "other").
    put_code(bytes, text_at(0x10a0), {0x74, 0x0e});                            // je 0x10b0, 8-bit
    put_code(bytes, text_at(0x10a2), {0xe9, 0x09, 0x00, 0x00, 0x00});          // jmp 0x10b0, tail transfer
    put_code(bytes, text_at(0x10b0), {0x0f, 0x84, 0x0a, 0x00, 0x00, 0x00});    // je 0x10c0, internal
    put_code(bytes, text_at(0x10b6), {0xe9, 0xf5, 0xff, 0xff, 0xff});          // jmp 0x10b0, own start
    put_code(bytes, text_at(0x10c0), {0xc3});

    put32(bytes, rdata_at(0x2000), 0x00401000);
    put32(bytes, rdata_at(0x2004), 0x00401014);
    put32(bytes, rdata_at(0x2008), 0x00402100);
    put32(bytes, rdata_at(0x200c), 0x00404000);
    put32(bytes, rdata_at(0x2010), 0x00001234);
    put32(bytes, rdata_at(0x2014), 0x00403200);
    put32(bytes, rdata_at(0x2018), 0x00402020);
    put32(bytes, rdata_at(0x201c), 0x00405000);

    put32(bytes, data_at(0x3000), 0x00401005);
    put32(bytes, data_at(0x3004), 0x5a5a5a5a);
    put32(bytes, data_at(0x3008), 0x00402044);
    put32(bytes, data_at(0x3010), 0x00404000);
    put32(bytes, data_at(0x3014), 0x00401010);
    put32(bytes, data_at(0x3022), 0x00401000);
    return bytes;
}

Project fixture(const PeImage& image)
{
    Project project;
    project.id = "project";
    project.name = "Scan fixture";
    project.image = {"image", "fixture.exe", image.sha256(), 0x400000, 0x5000};
    project.sections = {{"text", ".text", Rva{0x1000}, 0x1400},
                        {"rdata", ".rdata", Rva{0x2000}, 0x2200},
                        {"data", ".data", Rva{0x3000}, 0x3400}};
    project.modules = {{"main", "Main", "main.obj", "modules/main.toml"},
                       {"other", "Other", "other.obj", "modules/other.toml"}};
    project.contributions = {
        {"c-entry", "main", "text", Rva{0x1000}, 0x40, SectionKind::Code, 4},
        {"c-switch", "main", "text", Rva{0x1040}, 0x40, SectionKind::Code, 4},
        {"c-bad", "main", "text", Rva{0x1080}, 0x10, SectionKind::Code, 4},
        {"c-rodata", "main", "rdata", Rva{0x2000}, 0x20, SectionKind::ReadOnlyData, 4},
        {"c-anchor", "main", "rdata", Rva{0x2040}, 0x10, SectionKind::ReadOnlyData, 4},
        {"c-data", "main", "data", Rva{0x3000}, 0x18, SectionKind::Data, 4},
        {"c-odd", "main", "data", Rva{0x3020}, 0x10, SectionKind::Data, 4},
        {"c-bss", "main", "data", Rva{0x3200}, 0x80, SectionKind::Bss, 4}};
    project.symbols = {
        {"s-entry", "_entry", {}, "c-entry", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function},
        {"s-inner", "_inner", {}, "c-entry", Rva{0x1010}, SymbolBinding::Local, SymbolKind::Function},
        {"s-switch", "_switch", {}, "c-switch", Rva{0x1040}, SymbolBinding::External, SymbolKind::Function},
        {"s-bad", "_bad", {}, "c-bad", Rva{0x1080}, SymbolBinding::External, SymbolKind::Function},
        {"s-table", "_table", {}, "c-rodata", Rva{0x2000}, SymbolBinding::External, SymbolKind::Data},
        {"s-data", "_data", {}, "c-data", Rva{0x3000}, SymbolBinding::External, SymbolKind::Data},
        {"s-bss", "_bss", {}, "c-bss", Rva{0x3200}, SymbolBinding::External, SymbolKind::Data},
        {"s-import", "__imp__Beep", {}, {}, Rva{0x2100}, SymbolBinding::External, SymbolKind::Data, 4}};
    validate_structure(project);
    return project;
}

const ProjectReference& at(const Project& project, std::uint32_t source)
{
    const auto found = std::ranges::find_if(project.references, [&](const ProjectReference& reference) {
        return reference.source.value == source;
    });
    if (found == project.references.end()) {
        std::ostringstream message;
        message << "no reference at 0x" << std::hex << source;
        throw std::runtime_error(message.str());
    }
    return *found;
}

bool has(const Project& project, std::uint32_t source)
{
    return std::ranges::any_of(project.references, [&](const ProjectReference& reference) {
        return reference.source.value == source;
    });
}

void bound(const Project& project, std::uint32_t source, RelocationKind kind, std::uint32_t observed,
           std::string_view target, std::int64_t addend)
{
    const auto& reference = at(project, source);
    std::ostringstream message;
    message << "wrong proposal at 0x" << std::hex << source << ": " << reference.target_id << " + "
            << reference.addend << " observing 0x"
            << (reference.observed_target ? reference.observed_target->value : 0);
    require(reference.kind == kind && reference.observed_target && reference.observed_target->value == observed
            && reference.target_id == target && reference.addend == addend
            && reference.state == ReferenceState::Accepted, message.str());
}

const std::vector<std::string>* evidence_of(const Project& project, std::string_view id)
{
    for (const auto& table : project.extra_tables) {
        if (!table.path.starts_with("evidence/")) continue;
        for (const auto& row : table.rows) if (row.size() == 6 && row[1] == "scan" && row[2] == id) return &row;
    }
    return nullptr;
}

std::vector<std::vector<std::string>> auxiliary(const Project& project)
{
    std::vector<std::vector<std::string>> rows;
    for (const auto& table : project.extra_tables) {
        rows.push_back({table.path});
        rows.push_back(table.header);
        for (const auto& row : table.rows) rows.push_back(row);
    }
    return rows;
}

std::string source_records(const Project& project)
{
    for (const auto& table : project.extra_tables) {
        if (table.path != "sources.csv") continue;
        for (const auto& row : table.rows) if (row.size() == 4 && row[1] == "fixture.exe#scan") return row[3];
    }
    return "absent";
}

void proposes_every_operand_shape()
{
    const auto image = parse_pe(image_bytes());
    auto project = fixture(image);
    const auto summary = scan_references(project, image, {"main"});

    require(summary.contributions == 7, "the analyzer did not scan every initialized allocation");
    require(project.references.size() == 10, "wrong candidate count: "
            + std::to_string(project.references.size()));
    require(summary.added == 10 && summary.unchanged == 0 && summary.updated == 0, "wrong scan summary");
    require(summary.unmapped == 1, "wrong unmapped count: " + std::to_string(summary.unmapped));
    require(summary.unbound == 0, "a candidate was left unbound");

    bound(project, 0x1007, RelocationKind::Dir32, 0x2100, "s-import", 0);
    bound(project, 0x100c, RelocationKind::Rel32, 0x1040, "s-switch", 0);
    bound(project, 0x1011, RelocationKind::Dir32, 0x3000, "s-data", 0);
    bound(project, 0x1018, RelocationKind::Dir32, 0x2000, "s-table", 0);
    bound(project, 0x101d, RelocationKind::Dir32, 0x3004, "s-data", 4);
    require(!has(project, 0x1022), "an immediate no allocation owns became a candidate");
    // A call into another mapped function of the same allocation is a function-level
    // reference: a rebuilt function-level object relocates it.
    bound(project, 0x1001, RelocationKind::Rel32, 0x1010, "s-inner", 0);

    bound(project, 0x1043, RelocationKind::Dir32, 0x1060, "s-switch", 0x20);
    bound(project, 0x1060, RelocationKind::Dir32, 0x1070, "s-switch", 0x30);
    bound(project, 0x1064, RelocationKind::Dir32, 0x1074, "s-switch", 0x34);
    bound(project, 0x1068, RelocationKind::Dir32, 0x1078, "s-switch", 0x38);
    require(!has(project, 0x106c), "the analyzer walked past the end of the jump table");

    const auto view = detail::ProjectReadAccess::borrow(project);
    const auto hints = detail::data_pointer_hints(view, image, Rva{0x2000}, 0x3400);
    require(hints.size() == 10, "data pointer hints lost plausible addresses");
    require(!has(project, 0x2000) && !has(project, 0x3000) && !has(project, 0x3022),
        "data pointer hints were stored as relocations");

    const auto notes = [&](std::string_view text) {
        return std::ranges::any_of(summary.notes, [&](const std::string& note) {
            return note.find(text) != std::string::npos;
        });
    };
    require(notes("invalid or truncated encoding"), "the invalid encoding was not reported");
    require(notes("through an 8-bit field"), "the short branch leaving its allocation was not reported");

    require(source_records(project) == "10", "wrong source record count: " + source_records(project));
    const auto* row = evidence_of(project, at(project, 0x1043).id);
    require(row, "the jump table proposal has no evidence");
    require((*row)[5].find("scan 5: memory operand of the instruction at 0x1040") == 0
            && (*row)[5].find("observed 0x1060") != std::string::npos,
            "wrong evidence detail: " + (*row)[5]);
    require(evidence_of(project, at(project, 0x1060).id)->at(5).find("jump table entry for the jump at 0x1040")
            != std::string::npos, "a table entry does not name its jump");
    require(at(project, 0x1001).id == derived_id(image.sha256(), "reference", "0x1001"),
            "a candidate has an undocumented identity");
    require(at(project, 0x1001).provenance.find(derived_id(image.sha256(), "source", "scan") + ":") == 0,
            "a candidate carries no scan provenance");
    validate_structure(project);
}

void proposes_transfers_between_functions_of_one_allocation()
{
    const auto image = parse_pe(image_bytes());
    auto project = fixture(image);
    project.contributions.push_back({"c-tail", "other", "text", Rva{0x10a0}, 0x30, SectionKind::Code, 4});
    project.symbols.push_back({"s-first", "_first", {}, "c-tail", Rva{0x10a0}, SymbolBinding::External, SymbolKind::Function});
    project.symbols.push_back({"s-second", "_second", {}, "c-tail", Rva{0x10b0}, SymbolBinding::External, SymbolKind::Function});
    validate_structure(project);
    const auto summary = scan_references(project, image, {"other"});
    // A rebuilt function-level object relocates the tail jump; one section does not.
    bound(project, 0x10a3, RelocationKind::Rel32, 0x10b0, "s-second", 0);
    require(project.references.size() == 1 && summary.added == 1,
            "an internal branch or a jump to its own function became a candidate");
    require(std::ranges::any_of(summary.notes, [](const std::string& note) {
                return note.find("enters the mapped function at 0x10b0 through an 8-bit field") != std::string::npos;
            }), "the short transfer between functions was not reported");
    require(evidence_of(project, at(project, 0x10a3).id)->at(5).find("enters the mapped function at 0x10b0")
            != std::string::npos, "the transfer proposal does not explain itself");
    validate_structure(project);
}

void restricts_itself_to_the_requested_scope()
{
    const auto image = parse_pe(image_bytes());
    auto project = fixture(image);
    const auto one = scan_references(project, image, {{}, "c-data"});
    require(one.contributions == 1 && one.added == 0, "an allocation scope proposed the wrong candidates");
    require(project.references.empty(), "an allocation scope left other allocations alone");

    auto ranged = fixture(image);
    const auto range = scan_references(ranged, image, {{}, {}, Rva{0x1010}, 0x1020});
    require(range.added == 2 && ranged.references.size() == 2, "a range scope proposed the wrong candidates");
    require(has(ranged, 0x1011) && has(ranged, 0x1018) && !has(ranged, 0x1007),
            "a range scope kept a field outside it");
    require(range.contributions == 1, "a range scope scanned an allocation it does not touch");

    auto quiet = fixture(image);
    const auto nothing = scan_references(quiet, image, {{}, "c-anchor"});
    require(nothing.added == 0 && nothing.contributions == 1, "an empty allocation proposed something");
    require(quiet.references.empty() && auxiliary(quiet) == auxiliary(fixture(image)),
            "a scan that proposes nothing still changed the project");

    auto empty = fixture(image);
    rejects([&] { (void)scan_references(empty, image, {"other"}); }, "no allocation covers the requested scope");
    rejects([&] { (void)scan_references(empty, image, {}); },
            "Choose exactly one of a module, an allocation or an address range");
    rejects([&] { (void)scan_references(empty, image, {"main", "c-data"}); }, "Choose exactly one of a module, an allocation or an address range");
    rejects([&] { (void)scan_references(empty, image, {"absent"}); }, "no module has the identity absent");
    rejects([&] { (void)scan_references(empty, image, {{}, "absent"}); }, "no allocation has the identity absent");
    rejects([&] { (void)scan_references(empty, image, {{}, {}, Rva{0x1010}, 0x1010}); },
            "a range needs an end above its start");
    auto other = fixture(image);
    other.image.sha256 = std::string(64, 'c');
    rejects([&] { (void)scan_references(other, image, {"main"}); },
            "the executable does not match this project");
    require(empty.references.empty(), "a refused scan reached the project");
}

void rescanning_preserves_decisions()
{
    const auto image = parse_pe(image_bytes());
    auto project = fixture(image);
    (void)scan_references(project, image, {"main"});
    (void)decide_references(project, {{at(project, 0x1001).id}}, ReferenceState::Accepted);
    (void)decide_references(project, {{at(project, 0x1007).id}}, ReferenceState::Rejected);
    const auto accepted = at(project, 0x1001).id, rejected = at(project, 0x1007).id;

    const auto again = scan_references(project, image, {"main"});
    require(again.unchanged == 10 && again.added == 0 && again.updated == 0 && again.withdrawn == 0,
            "a repeated scan did not recognize its own proposals");
    require(project.references.size() == 10, "a repeated scan duplicated its proposals");
    require(at(project, 0x1001).state == ReferenceState::Accepted && at(project, 0x1001).id == accepted,
            "a repeated scan reopened an accepted reference");
    require(at(project, 0x1007).state == ReferenceState::Rejected && at(project, 0x1007).id == rejected,
            "a repeated scan resurrected a rejected reference");
    require(source_records(project) == "10", "a repeated scan consumed record numbers");

    // A definition that binds an unbound candidate reaches it on the next scan.
    auto growing = fixture(image);
    std::erase_if(growing.contributions, [](const Contribution& contribution) {
        return contribution.id == "c-switch" || contribution.id == "c-rodata";
    });
    std::erase_if(growing.symbols, [](const ProjectSymbol& symbol) { return symbol.id == "s-table"; });
    for (auto& symbol : growing.symbols) if (symbol.id == "s-switch") symbol.contribution_id.clear();
    const auto sparse = scan_references(growing, image, {{}, "c-entry"});
    require(sparse.unbound == 1 && at(growing, 0x1011).target_id == "s-data", "wrong sparse scan");
    require(at(growing, 0x100c).target_id == "s-switch",
            "a target with a known address but no allocation was not used");
    require(at(growing, 0x1018).target_id.empty() && at(growing, 0x1018).state == ReferenceState::Accepted,
            "an unmapped target produced a binding");
    growing.contributions.push_back({"c-rodata", "main", "rdata", Rva{0x2000}, 0x20,
                                     SectionKind::ReadOnlyData, 4});
    growing.symbols.push_back({"s-table", "_table", {}, "c-rodata", Rva{0x2000},
                               SymbolBinding::External, SymbolKind::Data});
    const auto bound_now = scan_references(growing, image, {{}, "c-entry"});
    require(bound_now.updated == 1 && bound_now.unchanged == 5, "the rescan did not bind the new target");
    require(at(growing, 0x1018).target_id == "s-table", "the rescan kept a stale binding");
    require(evidence_of(growing, at(growing, 0x1018).id), "the updated candidate lost its evidence");

    // Unbound scanner records can be withdrawn; bound and struck-out ones stay.
    auto shrinking = fixture(image);
    (void)scan_references(shrinking, image, {{}, "c-entry"});
    const auto provenance = derived_id(image.sha256(), "source", "scan") + ":1";
    shrinking.references.push_back({"obsolete-unbound", "c-entry", Rva{0x1030}, RelocationKind::Dir32, {}, 0, {}, ReferenceState::Accepted, provenance});
    shrinking.references.push_back({"obsolete-bound", "c-entry", Rva{0x1034}, RelocationKind::Dir32, "s-entry", 0, {}, ReferenceState::Accepted, provenance});
    shrinking.references.push_back({"obsolete-struck", "c-entry", Rva{0x1038}, RelocationKind::Dir32, {}, 0, {}, ReferenceState::Rejected, provenance});
    const auto smaller = scan_references(shrinking, image, {{}, "c-entry"});
    require(smaller.withdrawn == 1 && smaller.unproposed == 1 && smaller.unchanged == 6,
        "rescan did not preserve bound and struck-out records");
    require(!has(shrinking, 0x1030) && has(shrinking, 0x1034) && has(shrinking, 0x1038), "wrong rescan withdrawal");
    validate_structure(shrinking);
}

void binds_to_the_nearest_anchor()
{
    const auto image = parse_pe(image_bytes());
    auto project = fixture(image);
    project.contributions.push_back({"c-wide", "other", "text", Rva{0x1000}, 0x200, SectionKind::Code, 4});
    project.symbols.push_back({"s-wide", "_wide", {}, "c-wide", Rva{0x1000},
                               SymbolBinding::External, SymbolKind::Function});
    project.symbols.push_back({"s-alias", "_alias", {}, "c-entry", Rva{0x1010},
                               SymbolBinding::External, SymbolKind::Function});
    const ReferenceBinder binder(project);
    const auto expect = [&](std::uint32_t target, std::string_view id, std::int64_t addend) {
        const auto binding = binder.bind(Rva{target});
        std::ostringstream message;
        message << "wrong binding for 0x" << std::hex << target;
        require(binding && binding->target_id == id && binding->addend == addend, message.str());
    };
    expect(0x1010, "s-alias", 0);                 // an external definition outranks a local one
    expect(0x1030, "s-alias", 0x20);              // the nearest preceding symbol inside the narrowest claim
    expect(0x2044, "anchor:c-anchor", 4);         // an allocation with no symbol uses its anchor
    expect(0x2100, "s-import", 0);                // an unowned symbol at exactly that address
    expect(0x2020, "s-table", 0x20);              // one past an allocation that ends there
    require(!binder.bind(Rva{0x2030}), "an address no allocation reaches produced a binding");
    require(binder.owner(Rva{0x1030}) == StableId{"c-entry"}, "the narrowest claim did not win");
    require(!binder.owner(Rva{0x2030}), "an unowned address reported an owner");
}

void binds_inside_a_sized_symbol_no_allocation_owns()
{
    const auto image = parse_pe(image_bytes());
    auto project = fixture(image);
    // A sized named symbol that no allocation owns holds the address 0x4000
    // that an immediate, a read-only word and a data word point at.
    project.symbols.push_back({"s-far", "_gFar", {}, {}, Rva{0x3ff8}, SymbolBinding::External, SymbolKind::Data, 0x10});
    project.symbols.push_back({"s-loose", "_gLoose", {}, {}, Rva{0x2180}, SymbolBinding::External, SymbolKind::Data});
    validate_structure(project);
    const ReferenceBinder binder(project);
    const auto expect = [&](std::uint32_t target, std::string_view id, std::int64_t addend) {
        const auto binding = binder.bind(Rva{target});
        std::ostringstream message;
        message << "wrong binding for 0x" << std::hex << target;
        require(binding && binding->target_id == id && binding->addend == addend, message.str());
    };
    expect(0x4000, "s-far", 8);                   // inside the sized symbol
    expect(0x3ff8, "s-far", 0);                   // at its start, as before
    expect(0x2102, "s-import", 2);                // inside a four-byte import slot
    expect(0x2180, "s-loose", 0);                 // a symbol with no size binds only at its start
    require(!binder.bind(Rva{0x4008}), "the address one past a sized unowned symbol produced a binding");
    require(!binder.bind(Rva{0x2181}), "an address after a symbol with no size produced a binding");
    expect(0x1030, "s-inner", 0x20);              // an allocation's own symbols still come first

    const auto summary = scan_references(project, image, {"main"});
    require(summary.unmapped == 0 && summary.unbound == 0, "a value inside the sized symbol stayed unmapped");
    require(project.references.size() == 11 && summary.added == 11, "wrong candidate count: "
            + std::to_string(project.references.size()));
    bound(project, 0x1022, RelocationKind::Dir32, 0x4000, "s-far", 8);
    require(detail::data_pointer_hints(detail::ProjectReadAccess::borrow(project), image, Rva{0x2000}, 0x3400).size() == 10, "sized ownerless pointer hints changed");
    validate_structure(project);
}

// The binding rule before sized unowned symbols bound what they hold.
std::optional<ReferenceBinding> earlier_rule(const Project& project, std::uint32_t target)
{
    const auto narrowest = [&](bool one_past) -> const Contribution* {
        const Contribution* result = nullptr;
        for (const auto& contribution : project.contributions) {
            if (contribution.size == 0) continue;
            const auto end = std::uint64_t{contribution.rva.value} + contribution.size;
            const bool inside = one_past ? end == target : contribution.rva.value <= target && target < end;
            if (inside && (!result || contribution.size < result->size
                           || (contribution.size == result->size && contribution.id < result->id))) result = &contribution;
        }
        return result;
    };
    const auto before = [](const ProjectSymbol& a, const ProjectSymbol& b) {
        if (a.rva->value != b.rva->value) return a.rva->value < b.rva->value;
        const auto rank = [](const ProjectSymbol& symbol) { return symbol.binding == SymbolBinding::External ? 0 : 1; };
        if (rank(a) != rank(b)) return rank(a) < rank(b);
        return a.id < b.id;
    };
    const auto within = [&](const Contribution& owner) -> std::optional<ReferenceBinding> {
        const ProjectSymbol* best = nullptr;
        for (const auto& symbol : project.symbols) {
            if (!symbol.rva || symbol.contribution_id != owner.id || symbol.rva->value > target) continue;
            if (!best || best->rva->value < symbol.rva->value || (best->rva->value == symbol.rva->value && before(symbol, *best)))
                best = &symbol;
        }
        if (best) return ReferenceBinding{best->id, std::int64_t{target} - best->rva->value};
        return ReferenceBinding{anchor_id(owner.id), std::int64_t{target} - owner.rva.value};
    };
    if (const auto* owner = narrowest(false)) return within(*owner);
    const ProjectSymbol* exact = nullptr;
    for (const auto& symbol : project.symbols)
        if (symbol.rva && symbol.contribution_id.empty() && symbol.rva->value == target && (!exact || before(symbol, *exact)))
            exact = &symbol;
    if (exact) return ReferenceBinding{exact->id, 0};
    if (const auto* owner = narrowest(true)) return within(*owner);
    return {};
}

// Guard: a model whose every named symbol has an allocation binds every
// address, and so scans, exactly as before sized unowned symbols bound.
void a_fully_owned_model_binds_as_before()
{
    const auto image = parse_pe(image_bytes());
    auto project = fixture(image);
    std::erase_if(project.symbols, [](const ProjectSymbol& symbol) { return symbol.contribution_id.empty(); });
    project.contributions.push_back({"c-tail", "other", "text", Rva{0x10a0}, 0x30, SectionKind::Code, 4});
    project.symbols.push_back({"s-first", "_first", {}, "c-tail", Rva{0x10a0}, SymbolBinding::External, SymbolKind::Function, 0x10});
    project.symbols.push_back({"s-sized", "_sized", {}, "c-data", Rva{0x3008}, SymbolBinding::Local, SymbolKind::Data, 4});
    validate_structure(project);
    require(std::ranges::none_of(project.symbols, [](const ProjectSymbol& symbol) { return symbol.contribution_id.empty(); }),
            "the guard model has a symbol no allocation owns");
    const ReferenceBinder binder(project);
    for (std::uint32_t target = 0; target < 0x5000; ++target) {
        const auto now = binder.bind(Rva{target});
        const auto earlier = earlier_rule(project, target);
        require(now.has_value() == earlier.has_value()
                && (!now || (now->target_id == earlier->target_id && now->addend == earlier->addend)),
                "a fully owned model binds differently at " + std::to_string(target));
    }
    const auto summary = scan_references(project, image, {"main"});
    require(summary.unmapped == 1 && summary.unbound == 1, "wrong scan of the fully owned model");
    for (const auto& reference : project.references) {
        if (!reference.observed_target) continue;
        const auto earlier = earlier_rule(project, reference.observed_target->value);
        require(earlier ? reference.target_id == earlier->target_id && reference.addend == earlier->addend
                        : reference.target_id.empty(),
                "a stored binding of the fully owned model changed at " + std::to_string(reference.source.value));
    }

    // The complete set of proposals, each bound by the earlier rule, and the
    // complete scan report.
    struct Expected { std::uint32_t source; RelocationKind kind; std::uint32_t observed; std::string_view owner; };
    const std::vector<Expected> proposals{
        {0x1001, RelocationKind::Rel32, 0x1010, "c-entry"}, {0x1007, RelocationKind::Dir32, 0x2100, "c-entry"},
        {0x100c, RelocationKind::Rel32, 0x1040, "c-entry"}, {0x1011, RelocationKind::Dir32, 0x3000, "c-entry"},
        {0x1018, RelocationKind::Dir32, 0x2000, "c-entry"}, {0x101d, RelocationKind::Dir32, 0x3004, "c-entry"},
        {0x1043, RelocationKind::Dir32, 0x1060, "c-switch"}, {0x1060, RelocationKind::Dir32, 0x1070, "c-switch"},
        {0x1064, RelocationKind::Dir32, 0x1074, "c-switch"}, {0x1068, RelocationKind::Dir32, 0x1078, "c-switch"},
        };
    const auto line = [](std::uint32_t source, RelocationKind kind, std::uint32_t observed, std::string_view owner,
                         std::string_view target, std::int64_t addend, ReferenceState state) {
        std::ostringstream text;
        text << std::hex << "0x" << source << (kind == RelocationKind::Rel32 ? " rel32 " : " dir32 ") << owner
             << " observes 0x" << observed << " -> " << (target.empty() ? "(none)" : target) << std::dec << " + " << addend
             << (state == ReferenceState::Accepted ? "" : " decided");
        return text.str();
    };
    std::vector<std::string> expected, actual;
    for (const auto& proposal : proposals) {
        const auto earlier = earlier_rule(project, proposal.observed);
        expected.push_back(line(proposal.source, proposal.kind, proposal.observed, proposal.owner,
                                earlier ? std::string_view(earlier->target_id) : std::string_view{},
                                earlier ? earlier->addend : 0, ReferenceState::Accepted));
    }
    for (const auto& reference : project.references)
        actual.push_back(line(reference.source.value, reference.kind,
                              reference.observed_target ? reference.observed_target->value : 0, reference.contribution_id,
                              reference.target_id, reference.addend, reference.state));
    std::ranges::sort(actual);
    std::ranges::sort(expected);
    std::string listed;
    for (const auto& text : actual) listed += "\n  " + text;
    require(actual == expected, "the fully owned scan proposed another set of references:" + listed);
    const std::vector<std::string> notes{
        "the branch at 0x1028 leaves c-entry through an 8-bit field, which no relocation can express",
        "c-entry: analysis has unresolved exits; the compiler allocation cannot be inferred automatically",
        "c-entry: unsymbolized direct jumps may be internal or tail transfers; review function membership",
        "c-entry: existing contribution is the hard allocation bound; discovery does not resize it",
        "1 values in c-entry point inside the image where no allocation owns the bytes",
        "c-switch: provisional or incomplete inline DWORD table; automatic extent growth requires confirmed bounds",
        "c-switch: unknown gap bytes in the primary storage interval require review",
        "c-switch: analysis has unresolved exits; the compiler allocation cannot be inferred automatically",
        "c-switch: existing contribution is the hard allocation bound; discovery does not resize it",
        "c-bad: analysis has unresolved exits; the compiler allocation cannot be inferred automatically",
        "c-bad: existing contribution is the hard allocation bound; discovery does not resize it",
        "decoding c-bad stopped at 0x1081: invalid or truncated encoding, or conflicting instruction streams",
};
    std::string written;
    for (const auto& note : summary.notes) written += "\n  " + note;
    require(summary.notes == notes, "the fully owned scan report changed its notes:" + written);
    require(summary.contributions == 7 && summary.instructions != 0 && summary.added == 10 && summary.updated == 0
            && summary.unchanged == 0 && summary.withdrawn == 0 && summary.differing == 0 && summary.unproposed == 0
            && summary.skipped == 0, "the fully owned scan report changed its counts: "
            + std::to_string(summary.instructions) + " instructions");
}

// A model with no allocations, so bind reads only ownerless symbols.
Project ownerless(std::vector<ProjectSymbol> symbols)
{
    Project project;
    project.symbols = std::move(symbols);
    return project;
}

ProjectSymbol sized_symbol(std::string id, std::uint32_t rva, std::optional<std::uint64_t> size,
                           SymbolBinding binding = SymbolBinding::External)
{
    return {id, "_" + id, {}, {}, Rva{rva}, binding, SymbolKind::Data, size};
}

// One long symbol under many short ones that end before each searched address:
// each search skips the short ones instead of stepping over them.
void a_long_symbol_under_many_short_ones_is_found_in_few_steps()
{
    constexpr std::uint32_t count = 30000;
    std::vector<ProjectSymbol> symbols{sized_symbol("long", 0x1000, 0x100000)};
    for (std::uint32_t i = 0; i < count; ++i) symbols.push_back(sized_symbol("short" + std::to_string(i), 0x2000 + 8 * i, 4));
    const auto project = ownerless(std::move(symbols));
    const ReferenceBinder binder(project);
    const auto before = detail::sized_symbol_steps();
    for (std::uint32_t i = 0; i < count; ++i) {
        const auto address = 0x2006 + 8 * i;
        const auto binding = binder.bind(Rva{address});
        require(binding && binding->target_id == "long" && binding->addend == std::int64_t{address} - 0x1000,
                "an address in a gap was not bound to the long symbol at " + std::to_string(address));
    }
    const auto steps = detail::sized_symbol_steps() - before;
    // Two logarithmic searches per address: a few steps on each of 16 tree
    // levels for 30001 symbols. Stepping back over the short symbols took
    // about 15000 per address.
    require(steps <= std::uint64_t{count} * 128, "the searches took " + std::to_string(steps) + " steps");
}

// The search for a sized ownerless symbol gives what a direct search gives:
// the containing symbol that starts last, and at one start an external
// definition before a local one, then the lower identity.
void sized_ownerless_symbols_bind_as_a_direct_search()
{
    std::vector<ProjectSymbol> symbols;
    std::uint32_t seed = 12345;
    const auto next = [&] { seed = seed * 1103515245u + 12345u; return (seed >> 8) & 0xffffu; };
    for (unsigned i = 0; i < 400; ++i) {
        const auto rva = 0x1000 + next() % 0x400;
        const auto shape = next() % 8;
        std::optional<std::uint64_t> size;
        if (shape == 1) size = 0;
        else if (shape < 6) size = 1 + next() % 0x40;
        else if (shape == 6) size = 0x100 + next() % 0x300;
        symbols.push_back(sized_symbol("s" + std::to_string(next() % 1000) + "-" + std::to_string(i), rva, size,
                                       next() % 2 ? SymbolBinding::External : SymbolBinding::Local));
    }
    const auto project = ownerless(symbols);
    const ReferenceBinder binder(project);
    const auto before = [](const ProjectSymbol& a, const ProjectSymbol& b) {
        const auto rank = [](const ProjectSymbol& symbol) { return symbol.binding == SymbolBinding::External ? 0 : 1; };
        if (rank(a) != rank(b)) return rank(a) < rank(b);
        return a.id < b.id;
    };
    for (std::uint32_t target = 0xf00; target < 0x1900; ++target) {
        const ProjectSymbol* expected = nullptr;
        for (const auto& symbol : symbols)
            if (symbol.rva->value == target && (!expected || before(symbol, *expected))) expected = &symbol;
        if (!expected) {
            for (const auto& symbol : symbols) {
                if (!symbol.size || symbol.rva->value > target || target - symbol.rva->value >= *symbol.size) continue;
                if (!expected || symbol.rva->value > expected->rva->value
                    || (symbol.rva->value == expected->rva->value && before(symbol, *expected))) expected = &symbol;
            }
        }
        const auto binding = binder.bind(Rva{target});
        require(expected ? binding && binding->target_id == expected->id
                               && binding->addend == std::int64_t{target} - expected->rva->value
                         : !binding,
                "the binder and a direct search disagree at " + std::to_string(target));
    }
}

// A size that reaches past every address does not wrap around.
void a_size_past_every_address_holds_the_bytes_after_its_start()
{
    const auto project = ownerless({sized_symbol("huge", 0x1000, std::numeric_limits<std::uint64_t>::max()),
                                    sized_symbol("wide", 0x80000000u, (std::uint64_t{1} << 32) + 0x10)});
    const ReferenceBinder binder(project);
    const auto at = [&](std::uint32_t target, std::string_view id) {
        const auto binding = binder.bind(Rva{target});
        return binding && binding->target_id == id;
    };
    require(at(0x1001, "huge") && at(0x7fffffff, "huge"), "an address inside a symbol whose end overflows was not bound");
    require(at(0x80000001, "wide") && at(0xffffffff, "wide"), "an address inside a symbol past 4 GB was not bound");
    require(!binder.bind(Rva{0x0fff}), "an address before every symbol was bound");
}

void decides_by_identity_and_filter()
{
    const auto image = parse_pe(image_bytes()); auto project = fixture(image);
    (void)scan_references(project, image, {"main"});
    const auto id = at(project, 0x1060).id;
    require(decide_references(project, {{id}}, ReferenceState::Rejected) == 1, "strike-out changed no field");
    require(decide_references(project, {{id}}, ReferenceState::Accepted) == 1, "restore changed no field");
    require(decide_references(project, {{id}}, ReferenceState::Accepted) == 0, "unchanged restore counted");
    rejects([&] { decide_references(project, {{"absent"}}, ReferenceState::Rejected); }, "no reference has the identity absent");
    rejects([&] { decide_references(project, {}, ReferenceState::Rejected); }, "List relocation IDs");
    rejects([&] { decide_references(project, {{id}}, ReferenceState::Unresolved); }, "no longer a state");
    validate_structure(project);
}

void scan_edits_survive_an_edit_group()
{
    Temporary temporary;
    const auto directory = temporary.path / "project";
    const auto image = parse_pe(image_bytes());
    save_project_new(fixture(image), directory);
    ProjectEditor editor(load_project_snapshot(directory));

    ScanSummary summary;
    require(editor.apply("Scan Main", [&](Project& draft) {
        summary = scan_references(draft, image, {"main"});
    }), "the scan group changed nothing");
    require(summary.added == 10 && editor.draft().references.size() == 10 && editor.is_dirty(),
            "the candidates did not reach the draft");
    require(source_records(editor.draft()) == "10", "the scan source did not reach the draft");

    require(editor.apply("Strike out the table", [&](Project& draft) {
        ReferenceFilter filter;
        filter.ids = {at(draft, 0x1060).id};
        (void)decide_references(draft, filter, ReferenceState::Rejected);
    }), "the decision group changed nothing");
    require(at(editor.draft(), 0x1060).state == ReferenceState::Rejected, "the decision did not reach the draft");

    require(editor.undo() && at(editor.draft(), 0x1060).state == ReferenceState::Accepted,
            "undo did not reopen the accepted candidates");
    require(editor.undo() && editor.draft().references.empty() && !editor.is_dirty(),
            "undo did not withdraw the candidates");
    require(source_records(editor.draft()) == "absent", "undo left the scan source behind");
    require(!evidence_of(editor.draft(), "any"), "undo left scan evidence behind");
    require(editor.redo() && editor.draft().references.size() == 10, "redo did not repeat the scan");
}

void foreign_and_ownerless_physical_fields_are_preserved()
{
    const auto image = parse_pe(image_bytes()); auto project = fixture(image);
    project.contributions.push_back({"foreign", "other", "text", Rva{0x1100}, 0x40, SectionKind::Code});
    const auto scanner_source = derived_id(image.sha256(), "source", "scan");
    const auto scanner = scanner_source + ":1";
    project.extra_tables = {{"sources.csv", {"id", "label", "sha256", "records"},
        {{"named-source", "Imported", image.sha256(), "2"}, {scanner_source, "fixture.exe#scan", image.sha256(), "1"}}}};
    project.references = {
        {"imported", {}, Rva{0x1001}, RelocationKind::Rel32, "s-entry", 9, Rva{0x1009}, ReferenceState::Unresolved, "named-source:1"},
        {"foreign-scan", "foreign", Rva{0x1007}, RelocationKind::Dir32, "s-data", 7, Rva{0x3007}, ReferenceState::Accepted, scanner},
        {"foreign-unproposed", "foreign", Rva{0x1030}, RelocationKind::Dir32, "s-entry", 0, Rva{0x1000}, ReferenceState::Accepted, scanner},
        {"unowned-overlap", {}, Rva{0x1017}, RelocationKind::Dir32, "s-data", 0, Rva{0x3000}, ReferenceState::Rejected, "named-source:2"},
        {"unowned-scanner", {}, Rva{0x1100}, RelocationKind::Dir32, "s-entry", 0, Rva{0x1000}, ReferenceState::Unresolved, scanner},
    };
    const auto before = project.references;
    const auto metadata_before = auxiliary(project);
    const auto scanned = scan_references(project, image, {{}, "c-entry"});
    require(scanned.added == 3 && scanned.updated == 0 && scanned.withdrawn == 0 && scanned.differing == 2 && scanned.skipped == 1,
        "Scanner ignored physical foreign/unowned field collisions: " + scan_report(scanned));
    require(project.references.size() == before.size() + 3,
        "Foreign/unassigned references or metadata changed");
    const auto metadata_after = auxiliary(project);
    for (const auto& row : metadata_before) if (row.size() > 1 && row[0] == "named-source")
        require(std::ranges::find(metadata_after, row) != metadata_after.end(), "Scanner changed foreign source metadata");
    for (std::size_t i = 0; i < before.size(); ++i) {
        const auto& old = before[i]; const auto& now = project.references[i];
        require(now.id == old.id && now.contribution_id == old.contribution_id && now.source == old.source
            && now.kind == old.kind && now.target_id == old.target_id && now.addend == old.addend
            && now.observed_target == old.observed_target && now.state == old.state && now.provenance == old.provenance,
            "Scanner updated or withdrew a foreign or ownerless reference");
    }
    validate_structure(project);
}

void same_source_foreign_records_do_not_mask_scoped_scanner_rows()
{
    const auto image = parse_pe(testing::switch_bytes());
    const auto scanner_source = derived_id(image.sha256(), "source", "scan");
    const auto make = [&] {
        auto p = testing::discovery_project(image, true);
        p.extra_tables = {
            {"sources.csv", {"id", "label", "sha256", "records"},
                {{"foreign-source", "Foreign", image.sha256(), "2"}, {scanner_source, "fixture.exe#scan", image.sha256(), "2"}}},
            {"evidence/a.csv", {"id", "kind", "entity", "source", "record", "detail"},
                {{"obsolete-proof", "scan", "z-obsolete-scanner", scanner_source, "1", "obsolete"}}},
        };
        p.references = {
            {"a-obsolete-foreign", {}, Rva{0x1014}, RelocationKind::Dir32, "function", 0, Rva{0x1000}, ReferenceState::Rejected, "foreign-source:1"},
            {"z-obsolete-scanner", "switch", Rva{0x1014}, RelocationKind::Dir32, {}, 0, Rva{0x1000}, ReferenceState::Accepted, scanner_source + ":1"},
            {"a-proposed-foreign", {}, Rva{0x1008}, RelocationKind::Dir32, "function", 32, Rva{0x1020}, ReferenceState::Rejected, "foreign-source:2"},
            {"z-proposed-scanner", "switch", Rva{0x1008}, RelocationKind::Dir32, "function", 31, Rva{0x101f}, ReferenceState::Accepted, scanner_source + ":2"},
        };
        return p;
    };
    for (const auto remove_foreign_control : {false, true}) {
        auto p = make();
        if (remove_foreign_control) std::erase_if(p.references, [](const auto& r) { return r.id == "a-obsolete-foreign"; });
        const auto summary = scan_references(p, image, {{}, "switch"});
        require(summary.withdrawn == 1 && summary.skipped == 1 && summary.added == 2,
            "Foreign source representative hid an obsolete owned scanner row or proposed duplicate was withdrawn");
        require(std::ranges::find(p.references, "z-obsolete-scanner", &ProjectReference::id) == p.references.end()
            && !evidence_of(p, "z-obsolete-scanner"), "Owned obsolete scanner field/evidence survived withdrawal");
        const auto scanner = std::ranges::find(p.references, "z-proposed-scanner", &ProjectReference::id);
        const auto foreign = std::ranges::find(p.references, "a-proposed-foreign", &ProjectReference::id);
        require(scanner != p.references.end() && scanner->contribution_id == "switch" && scanner->state == ReferenceState::Accepted
            && scanner->target_id == "function" && scanner->addend == 31 && scanner->observed_target == Rva{0x101f}
            && scanner->provenance == scanner_source + ":2", "Proposed duplicate scanner record was wrongly treated as unproposed or rewritten");
        require(foreign != p.references.end() && foreign->contribution_id.empty() && foreign->state == ReferenceState::Rejected
            && foreign->target_id == "function" && foreign->addend == 32 && foreign->observed_target == Rva{0x1020},
            "Duplicate proposed source rewrote foreign knowledge");
        if (!remove_foreign_control) {
            const auto obsolete_foreign = std::ranges::find(p.references, "a-obsolete-foreign", &ProjectReference::id);
            require(obsolete_foreign != p.references.end() && obsolete_foreign->contribution_id.empty()
                && obsolete_foreign->state == ReferenceState::Rejected && obsolete_foreign->target_id == "function",
                "Scanner withdrawal deleted foreign same-source knowledge");
        }
        validate_structure(p);
    }
}

void inline_table_scopes_and_symbol_sizes()
{
    for (const auto after : {false, true}) {
        const auto image = parse_pe(testing::switch_bytes(after));
        auto project = testing::discovery_project(image, true, after);
        ScanScope scope; scope.contribution_id = "switch";
        const auto summary = scan_references(project, image, scope);
        require(summary.added == 3 && project.references.size() == 3, "Trailing/table-before-code references were incomplete or table bytes decoded as operands");
        for (const auto& reference : project.references) {
            require(reference.kind == RelocationKind::Dir32 && reference.state == ReferenceState::Accepted,
                "Discovery manufactured another encoding or accepted a table candidate");
            require(reference.source.value == 0x1008 || reference.source.value == 0x1020 || reference.source.value == 0x1024,
                "A DWORD table byte was decoded as an instruction reference");
        }
        project.references.clear(); project.extra_tables.clear(); project.symbols.clear();
        scope.contribution_id.clear(); scope.begin = Rva{0x1020}; scope.end = 0x1028;
        const auto scoped = scan_references(project, image, scope);
        require(scoped.added == 2 && project.references[0].source.value == 0x1020 && project.references[1].source.value == 0x1024,
            "Table-only scope seeded data as code or missed owner-wide dispatch evidence");
    }
    auto bytes = testing::switch_bytes(); testing::put32(bytes, 0x228, 0x401010);
    const auto image = parse_pe(bytes); auto project = testing::discovery_project(image, true);
    ScanScope scope; scope.contribution_id = "switch";
    require(scan_references(project, image, scope).added == 3, "Pointer-looking bytes outside the owner extended its table");
    project.references.clear(); project.extra_tables.clear(); project.contributions[0].size = 0x26;
    require(scan_references(project, image, scope).added == 2, "An incomplete DWORD table entry was fabricated");
}

void listed_decisions_scale()
{
    for (const unsigned size : {30000u, 300000u}) {
        Project p;
        p.modules = {{"module", "Synthetic", "synthetic.obj", "modules/synthetic.toml"}};
        p.contributions = {{"code", "module", "text", Rva{0x1000}, 4ull * size, SectionKind::Code}};
        ReferenceFilter selected;
        for (unsigned i = 0; i < size; ++i) {
            const auto id = "field-" + std::to_string(i);
            selected.ids.push_back(id);
            p.references.push_back({id, "code", Rva{0x1000 + 4 * i}, RelocationKind::Dir32});
        }
        const auto receipt = detail::select_explicit_references(p, selected.ids);
        require(receipt.reference_records_examined == size && receipt.requested_ids_examined == 2ull * size,
            "Listed decisions repeat searches in the relocation table");
        require(decide_references(p, selected, ReferenceState::Rejected) == size, "Large strike-out omitted IDs");
        require(decide_references(p, selected, ReferenceState::Accepted) == size, "Large restore required targets");
    }
}

void rescan_treats_dangling_targets_as_missing()
{
    const auto image = parse_pe(image_bytes()); auto p = fixture(image);
    scan_references(p, image, {{}, "c-entry"});
    auto& field = *std::ranges::find(p.references, 0x100cu, [](const auto& r) { return r.source.value; });
    const auto id = field.id; field.target_id = "missing-old-target";
    const auto result = scan_references(p, image, {{}, "c-entry"});
    require(result.updated == 1 && at(p, 0x100c).id == id && at(p, 0x100c).target_id == "s-switch",
        "A retained dangling target ID prevented explicit rescan from binding a relocation");
}

// Create module leaves out the target of a relocation when it finds no symbol there. A name or a size added later binds it.
void a_rescan_binds_what_create_module_stored_without_a_target()
{
    const auto image = parse_pe(image_bytes());
    auto p = fixture(image);
    scan_references(p, image, {{}, "c-entry"});
    const auto expected = at(p, 0x100c);
    require(expected.target_id == "s-switch", "The fixture's field has another target");
    const std::string source = "create-source-0123456789abcdef";
    p.extra_tables[0].rows.push_back({source, "Create module", std::string(64, 'a'), "1"});
    p.extra_tables[0].rows.push_back({"other-source", "Imported", std::string(64, 'b'), "1"});
    const auto field = [](Project& project) -> ProjectReference& {
        return *std::ranges::find(project.references, 0x100cu, [](const auto& r) { return r.source.value; });
    };
    field(p).target_id.clear(); field(p).addend = 0;
    field(p).provenance = source + ":1";
    const auto rescan = [&](auto change) {
        auto draft = p;
        change(field(draft));
        const auto before = field(draft);
        const auto result = scan_references(draft, image, {{}, "c-entry"});
        return std::tuple{result.updated, field(draft), before};
    };
    const auto [updated, bound, stored] = rescan([](ProjectReference&) {});
    require(updated == 1 && bound.target_id == "s-switch" && bound.addend == expected.addend && bound.id == stored.id
                && bound.provenance == source + ":1",
            "A relocation from Create module stayed without a target");
    const auto kept = [&](auto change, const char* why) {
        const auto [count, now, before] = rescan(change);
        require(count == 0 && now.target_id == before.target_id && now.addend == before.addend && now.state == before.state
                    && now.observed_target == before.observed_target, why);
    };
    kept([](ProjectReference& r) { r.state = ReferenceState::Rejected; }, "A struck out relocation got a target");
    kept([](ProjectReference& r) { r.target_id = "s-entry"; }, "A chosen target was replaced");
    kept([](ProjectReference& r) { r.provenance = "other-source:1"; }, "A relocation from another source got a target");
    kept([](ProjectReference& r) { r.observed_target = Rva{0x1000}; }, "A relocation to another destination was rewritten");
}

void withdrawal_clears_generic_metadata()
{
    const auto image = parse_pe(image_bytes());
    for (const bool dangling : {false, true}) {
        auto p = fixture(image); scan_references(p, image, {{}, "c-entry"});
        const auto source = derived_id(image.sha256(), "source", "scan");
        p.references.push_back({"obsolete", "c-entry", Rva{0x1030}, RelocationKind::Dir32,
            dangling ? "missing" : "", 0, {}, ReferenceState::Accepted, source + ":1"});
        p.extra_tables.push_back({"evidence/review.csv", {"id", "kind", "entity", "source", "record", "detail"},
            {{"manual-review", "review", "obsolete", source, "1", "Synthetic note"}}});
        p.diagnostics.push_back({Severity::Warning, "review", "obsolete", "main", "Synthetic note"});
        require(scan_references(p, image, {{}, "c-entry"}).withdrawn == 1, "An obsolete targetless scanner field survived");
        require(p.extra_tables.back().rows[0][2].empty() && p.diagnostics.empty(), "Withdrawal left detached metadata");
        validate_structure(p);
    }
}

void unbound_filter_includes_dangling_target()
{
    const auto image = parse_pe(image_bytes()); auto p = fixture(image);
    p.references = {{"dangling", "c-entry", Rva{0x1001}, RelocationKind::Dir32, "missing", 0, {}, ReferenceState::Rejected}};
    p.contributions.push_back({"other-owner", "other", "text", Rva{0x1100}, 0x10, SectionKind::Code});
    p.references.push_back({"other-module", "other-owner", Rva{0x1100}, RelocationKind::Dir32, {}, 0, {}, ReferenceState::Rejected});
    p.references.push_back({"other-kind", "c-entry", Rva{0x1008}, RelocationKind::Rel32, {}, 0, {}, ReferenceState::Rejected});
    ReferenceFilter filter; filter.module_id = "main"; filter.kind = RelocationKind::Dir32; filter.unbound_only = true;
    require(decide_references(p, filter, ReferenceState::Accepted) == 1 && p.references[0].target_id == "missing"
        && p.references[1].state == ReferenceState::Rejected && p.references[2].state == ReferenceState::Rejected,
        "The narrow filter did not treat a dangling target as missing");
}

void a_data_scan_preserves_stored_targetless_fields()
{
    const auto image = parse_pe(image_bytes()); auto p = fixture(image);
    scan_references(p, image, {{}, "c-entry"});
    const auto source = derived_id(image.sha256(), "source", "scan");
    p.references.push_back({"stored-data", "c-data", Rva{0x3000}, RelocationKind::Dir32,
        {}, 0, Rva{0x1000}, ReferenceState::Accepted, source + ":1"});
    const auto count = p.references.size();
    const auto metadata = auxiliary(p);
    const auto result = scan_references(p, image, {{}, "c-data"});
    require(result.added == 0 && result.updated == 0 && result.withdrawn == 0
        && p.references.size() == count && auxiliary(p) == metadata && has(p, 0x3000),
        "Scanning data rewrote a stored relocation");
    scan_references(p, image, {"main"});
    require(has(p, 0x3000) && at(p, 0x3000).target_id.empty(), "A module scan rewrote a stored data relocation");
}

// The .data section has file bytes up to 0x3200 only. An allocation over 0x31f0-0x3210 is read word by word: the
// words with file bytes are found as before, and the words after 0x3200 are examined but never read.
void possible_pointers_in_a_partly_file_backed_range()
{
    auto bytes = image_bytes();
    put32(bytes, data_at(0x31f4), 0x00401000);
    put32(bytes, data_at(0x31f8), 0x00401010); // A relocation starts here, so it is no possible pointer.
    put32(bytes, data_at(0x31fc), 0x00402010);
    const auto image = parse_pe(bytes);
    require(!image.file_offset(Rva{0x31f0}, 0x20) && image.file_offset(Rva{0x31fc}, 4) && !image.file_offset(Rva{0x3200}, 4),
            "The fixture range is not partly file-backed");
    detail::RelocationSources sources;
    sources.add(Rva{0x31f8});
    sources.seal();
    const Contribution allocation{"c-edge", "main", "data", Rva{0x31f0}, 0x20, SectionKind::Data, 4};
    std::vector<std::pair<std::uint32_t, std::uint32_t>> found;
    std::size_t words = 0;
    detail::possible_pointers(image, sources, allocation, 0x31f0, 0x3210,
        [&](Rva source, Rva destination) { found.emplace_back(source.value, destination.value); }, &words);
    require(words == 8, "Every word of the range was not examined");
    require(found == std::vector<std::pair<std::uint32_t, std::uint32_t>>{{0x31f4, 0x1000}, {0x31fc, 0x2010}},
            "A partly file-backed range gave other possible pointers than word-by-word reads");
}

// The .data section of the fixture becomes a second section with code, longer than one analysis can read.
void a_scan_of_all_code_leaves_out_what_it_cannot_read_to_the_end()
{
    auto bytes = image_bytes();
    constexpr std::size_t optional = 0x80 + 24, record = optional + 224 + 2 * 40;
    const auto raw = static_cast<std::uint32_t>(bytes.size());
    bytes.resize(raw + 0x6000, std::byte{0x40}); // inc eax
    bytes.back() = std::byte{0xc3};
    put32(bytes, optional + 56, 0xb000);
    put32(bytes, record + 8, 0x6000);
    put32(bytes, record + 12, 0x5000);
    put32(bytes, record + 16, 0x6000);
    put32(bytes, record + 20, raw);
    put32(bytes, record + 36, 0x60000020);
    const auto image = parse_pe(bytes);
    auto project = fixture(image);
    project.image.image_size = 0xb000;
    std::erase_if(project.contributions, [](const auto& c) { return c.section_id == "data"; });
    std::erase_if(project.symbols, [](const auto& s) { return s.id == "s-data" || s.id == "s-bss"; });
    project.sections.back() = {"data", ".more", Rva{0x5000}, 0xb000};
    project.contributions.push_back({"c-long", "other", "data", Rva{0x5000}, 0x6000, SectionKind::Code, 4});
    project.symbols.push_back({"s-long", "_long", {}, "c-long", Rva{0x5000}, SymbolBinding::External, SymbolKind::Function});
    validate_structure(project);
    auto one = project;
    rejects([&] { (void)scan_references(one, image, {.module_id = "other"}); },
            "The analysis of allocation c-long of Other at RVA 0x5000..0xb000 reached a limit");
    const auto parts = scan_all_code(project, image);
    require(parts.size() == 2 && parts[0].summary.left_out.empty() && !parts[0].summary.added_in.empty(), "the other section was not scanned");
    require(parts[1].summary.left_out == std::vector<std::string>{"allocation c-long of Other at RVA 0x5000..0xb000 was not scanned: the analysis of its code reached a limit"},
            "the allocation is not listed");
    require(!project.references.empty(), "the relocations of the other section were not stored");
}

} // namespace

int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"proposes_every_operand_shape", proposes_every_operand_shape},
        {"proposes_transfers_between_functions_of_one_allocation", proposes_transfers_between_functions_of_one_allocation},
        {"restricts_itself_to_the_requested_scope", restricts_itself_to_the_requested_scope},
        {"rescanning_preserves_decisions", rescanning_preserves_decisions},
        {"binds_to_the_nearest_anchor", binds_to_the_nearest_anchor},
        {"binds_inside_a_sized_symbol_no_allocation_owns", binds_inside_a_sized_symbol_no_allocation_owns},
        {"a_fully_owned_model_binds_as_before", a_fully_owned_model_binds_as_before},
        {"a_long_symbol_under_many_short_ones_is_found_in_few_steps", a_long_symbol_under_many_short_ones_is_found_in_few_steps},
        {"sized_ownerless_symbols_bind_as_a_direct_search", sized_ownerless_symbols_bind_as_a_direct_search},
        {"a_size_past_every_address_holds_the_bytes_after_its_start", a_size_past_every_address_holds_the_bytes_after_its_start},
        {"decides_by_identity_and_filter", decides_by_identity_and_filter},
        {"listed_decisions_scale", listed_decisions_scale},
        {"rescan_treats_dangling_targets_as_missing", rescan_treats_dangling_targets_as_missing},
        {"a_rescan_binds_what_create_module_stored_without_a_target", a_rescan_binds_what_create_module_stored_without_a_target},
        {"withdrawal_clears_generic_metadata", withdrawal_clears_generic_metadata},
        {"unbound_filter_includes_dangling_target", unbound_filter_includes_dangling_target},
        {"a_data_scan_preserves_stored_targetless_fields", a_data_scan_preserves_stored_targetless_fields},
        {"scan_edits_survive_an_edit_group", scan_edits_survive_an_edit_group},
        {"foreign_and_ownerless_physical_fields_are_preserved", foreign_and_ownerless_physical_fields_are_preserved},
        {"same_source_foreign_records_do_not_mask_scoped_scanner_rows", same_source_foreign_records_do_not_mask_scoped_scanner_rows},
        {"inline_table_scopes_and_symbol_sizes", inline_table_scopes_and_symbol_sizes},
        {"possible_pointers_in_a_partly_file_backed_range", possible_pointers_in_a_partly_file_backed_range},
        {"a_scan_of_all_code_leaves_out_what_it_cannot_read_to_the_end", a_scan_of_all_code_leaves_out_what_it_cannot_read_to_the_end},
    });
}
