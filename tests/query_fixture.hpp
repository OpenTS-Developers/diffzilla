#pragma once
#include "diffzilla/query.hpp"

namespace diffzilla::testing {
inline Project query_fixture()
{
    Project p;
    p.id = "project"; p.name = "Native query fixture";
    p.image = {"image", "synthetic.exe", std::string(64, 'a'), 0x400000, 0x4000};
    p.modules = {{"module-b", "Same", "b.obj", "modules/b.toml"},
                 {"module-a", "Same", "a.obj", "modules/a.toml"},
                 {"module-empty", "Unused", "empty.obj", "modules/empty.toml"}};
    p.sections = {{"section-b", ".data", Rva{0x2000}, 0x4000},
                  {"section-a", ".text", Rva{0x1000}, 0x2000}};
    p.contributions = {
        {"source", "module-a", "section-b", Rva{0x2100}, 0x20, SectionKind::Data},
        {"array", "module-a", "section-b", Rva{0x2000}, 0x40, SectionKind::Data},
        {"next", "module-a", "section-b", Rva{0x2040}, 0x20, SectionKind::Data},
        {"other", "module-b", "section-a", Rva{0x1000}, 0x20, SectionKind::Code},
    };
    p.symbols = {
        {"s-next", "Same", {}, "next", Rva{0x2040}},
        {"s-array", "Same", "Readable array", "array", Rva{0x2000}, SymbolBinding::External,
            SymbolKind::Data, 0x40, "type-a"},
        {"s-other", "Other", {}, "other", Rva{0x1000}, SymbolBinding::Local, SymbolKind::Function},
        {"s-end", "ArrayEnd", {}, "array", Rva{0x2040}},
        {"s-unknown", "External", {}, {}, {}},
    };
    p.references = {
        {"r-next", "source", Rva{0x2104}, RelocationKind::Rel32, "s-next", 0, Rva{0x2030}},
        {"r-array", "source", Rva{0x2100}, RelocationKind::Dir32, "s-array", 0x40, Rva{0x2030},
            ReferenceState::Accepted, "source-record:7", "relocs/a.csv", 2},
        {"r-negative", "source", Rva{0x2108}, RelocationKind::Dir32, "anchor:next", -4},
        {"r-rejected", "source", Rva{0x210c}, RelocationKind::Dir32, "s-array", 0x40,
            Rva{0x2040}, ReferenceState::Rejected},
        {"r-unresolved", "source", Rva{0x2110}, RelocationKind::Dir32, "s-unknown", 0,
            Rva{0x2040}, ReferenceState::Unresolved},
        {"r-foreign", "other", Rva{0x1000}, RelocationKind::Dir32, "s-array", 0x40},
    };
    p.types = {{"type-b", "Same", {}, {}, "types/b.toml"},
               {"type-a", "Same", 0x40, 4, "types/a.toml"}};
    p.diagnostics = {{Severity::Warning, "test-warning", "s-array", "module-a", "A saved warning"},
                     {Severity::Error, "test-error", "s-other", "module-b", "A saved error"},
                     {Severity::Error, "test-error", "s-array", "module-a", "Another saved error"}};
    p.extra_tables = {
        {"sources.csv", {"id", "label", "sha256", "records"},
            {{"source-record", "Generated source", std::string(64, 'b'), "10"},
             {"source-other", "Other source", std::string(64, 'c'), "3"}}},
        {"aliases/a.csv", {"id", "symbol", "name", "source", "record"},
            {{"alias-b", "s-array", "ArrayAliasB", "source-record", "2"},
             {"alias-a", "s-array", "ArrayAliasA", "source-record", "1"}}},
        {"evidence/a.csv", {"id", "kind", "entity", "source", "record", "detail"},
            {{"evidence-b", "name", "s-array", "source-record", "2", "second"},
             {"evidence-a", "name", "s-array", "source-record", "1", "first"}}},
        {"ranges/a.csv", {"id", "module", "section", "start", "end", "locked", "source", "record"},
            {{"range-b", "module-a", "section-b", "0x2000", "0x2040", "false", "source-record", "2"},
             {"range-a", "module-b", "section-a", "0x1000", "0x1020", "true", "source-record", "1"}}},
    };
    return p;
}
}
