#pragma once
#include "../src/diff_replicated_lifecycle.hpp"
#include "../src/project_read_access.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/seed.hpp"
#include "json.hpp"
#include "switch_storage_lifecycle_fixture.hpp"
#include "synthetic_pe.hpp"
#include "test_case.hpp"
#include <algorithm>
#include <stdexcept>
namespace diffzilla::testing::replicated_fixture
{
namespace d = diffzilla::diff;
using Json = nlohmann::json;
inline void need(bool yes, std::string_view message)
{
    ::diffzilla::test::count_check();
    if (!yes || ::diffzilla::test::detail_forced_failure())
        throw std::runtime_error(std::string(message));
}
inline ProjectReadView view(Project p)
{
    validate_structure(p);
    return ProjectReadView::retain(detail::ProjectReadAccess::revision(std::make_shared<const Project>(std::move(p))));
}
struct Fixture {
    std::vector<std::byte> bytes;
    std::shared_ptr<PeImage> image;
    Project p;
    static std::size_t at(unsigned rva) { return rva >= 0x2000 ? rva - 0x2000 + 0x400 : rva - 0x1000 + 0x200; }
    void word(unsigned rva, std::uint32_t value) { testing::put32(bytes, at(rva), value); }
    void body(unsigned rva, std::initializer_list<unsigned char> code)
    {
        auto pos = at(rva);
        for (auto b : code)
            bytes.at(pos++) = std::byte{b};
    }
    void call(unsigned from, unsigned to)
    {
        bytes[at(from)] = std::byte{0xe8};
        word(from + 1, static_cast<std::uint32_t>(to - (from + 5)));
    }
    auto& evidence() { return p.extra_tables[1].rows; }
    void role(std::string id, std::string copy, std::string kind, std::string entity, std::string parent,
              std::string unit)
    {
        evidence().push_back({std::move(id), "replicated-role-v1", std::move(entity), "source", "1",
                              Json{{"version", 1},
                                   {"copy", std::move(copy)},
                                   {"role", kind},
                                   {"entity_kind", kind == "initializer-slot" ? "reference" : "symbol"},
                                   {"unit_kind", "module"},
                                   {"unit", std::move(unit)},
                                   {"parent", std::move(parent)}}
                                  .dump()});
    }
    void refresh()
    {
        image = std::make_shared<PeImage>(parse_pe(bytes));
        p.image.sha256 = image->sha256();
        p.image.image_size = image->image_size();
    }
    void helper(unsigned start, unsigned data, unsigned destructor, unsigned storage)
    {
        body(start, {0xb9, 0, 0, 0, 0, 0x68, 0, 0, 0, 0, 0x68, 0, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0x83, 0xc4, 0x08, 0xc3});
        word(start + 1, 0x400000 + data);
        word(start + 6, 0x400000 + destructor);
        word(start + 11, 0x400000 + storage);
        call(start + 15, 0x1100);
    }
    Fixture()
    {
        testing::SyntheticPe shape;
        shape.imports = false;
        shape.declare_table = false;
        bytes = shape.build();
        testing::put_section(bytes, 2, ".bss", 0x3000, 0x200, 0, 0, 0xc0000080);
        body(0x1000, {0xc3});
        call(0x1020, 0x1040);
        body(0x1025, {0xc3});
        helper(0x1040, 0x3000, 0x1060, 0x2110);
        body(0x1060, {0xc3});
        call(0x1080, 0x10a0);
        body(0x1085, {0xc3});
        helper(0x10a0, 0x3020, 0x10c0, 0x2114);
        body(0x10c0, {0xc3});
        body(0x10e0, {0xc3, 0x90, 0x90, 0x90, 0x90, 0x90});
        body(0x1100, {0xc3});
        word(0x2100, 0x401020);
        word(0x2104, 0x401080);
        word(0x2110, 0x401060);
        word(0x2114, 0x4010c0);
        image = std::make_shared<PeImage>(parse_pe(bytes));
        p = create_project(*image, "Synthetic lifecycle", "original.exe");
        const auto section = [&](unsigned rva) {
            const auto i = std::ranges::find_if(p.sections, [&](const auto& s) { return s.start.value == rva; });
            need(i != p.sections.end(), "Missing section");
            return i->id;
        };
        p.schema_version = 3;
        p.required_features["replicated-definitions"] = 1;
        p.modules = {{"left", "Left", "left.obj", "modules/left.toml"},
                     {"right", "Right", "right.obj", "modules/right.toml"},
                     {"common", "Common", "common.obj", "modules/common.toml"}};
        p.contributions = {{"entry-code", "common", section(0x1000), Rva{0x1000}, 1, SectionKind::Code, 1},
                           {"code-a", "left", section(0x1000), Rva{0x1020}, 0x41, SectionKind::Code, 1},
                           {"code-b", "right", section(0x1000), Rva{0x1080}, 0x41, SectionKind::Code, 1},
                           {"outside-code", "common", section(0x1000), Rva{0x10e0}, 6, SectionKind::Code, 1},
                           {"register-code", "common", section(0x1000), Rva{0x1100}, 1, SectionKind::Code, 1},
                           {"slot-owner-a", "left", section(0x2000), Rva{0x2100}, 4, SectionKind::ReadOnlyData, 4},
                           {"slot-owner-b", "right", section(0x2000), Rva{0x2104}, 4, SectionKind::ReadOnlyData, 4},
                           {"storage-owner-a", "left", section(0x2000), Rva{0x2110}, 4, SectionKind::ReadOnlyData, 4},
                           {"storage-owner-b", "right", section(0x2000), Rva{0x2114}, 4, SectionKind::ReadOnlyData, 4},
                           {"data-a", "left", section(0x3000), Rva{0x3000}, 8, SectionKind::Bss, 4},
                           {"data-b", "right", section(0x3000), Rva{0x3020}, 8, SectionKind::Bss, 4}};
        p.symbols = {
            {"entry", "_Entry", {}, "entry-code", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, 1},
            {"init-a", "_$E4", {}, "code-a", Rva{0x1020}, SymbolBinding::Local, SymbolKind::Function, 6},
            {"helper-a", "_$E1", {}, "code-a", Rva{0x1040}, SymbolBinding::Local, SymbolKind::Function, 24},
            {"dtor-a", "_$E2", {}, "code-a", Rva{0x1060}, SymbolBinding::Local, SymbolKind::Function, 1},
            {"init-b", "_$E9", {}, "code-b", Rva{0x1080}, SymbolBinding::Local, SymbolKind::Function, 6},
            {"helper-b", "_$E4", {}, "code-b", Rva{0x10a0}, SymbolBinding::Local, SymbolKind::Function, 24},
            {"dtor-b", "_$E7", {}, "code-b", Rva{0x10c0}, SymbolBinding::Local, SymbolKind::Function, 1},
            {"outside", "_Outside", {}, "outside-code", Rva{0x10e0}, SymbolBinding::Local, SymbolKind::Function, 6},
            {"register",
             "_Register",
             {},
             "register-code",
             Rva{0x1100},
             SymbolBinding::External,
             SymbolKind::Function,
             1},
            {"storage-a", "_metadata$1", {}, "storage-owner-a", Rva{0x2110}, SymbolBinding::Local, SymbolKind::Data, 4},
            {"storage-b", "_metadata$2", {}, "storage-owner-b", Rva{0x2114}, SymbolBinding::Local, SymbolKind::Data, 4},
            {"a", "_payload$S186", {}, "data-a", Rva{0x3000}, SymbolBinding::Local, SymbolKind::Data, 8},
            {"b", "_payload", {}, "data-b", Rva{0x3020}, SymbolBinding::Local, SymbolKind::Data, 8}};
        const auto fields = [&](std::string side, std::string owner, unsigned init, unsigned helper, unsigned data,
                                unsigned destructor, unsigned storage, unsigned slot) {
            p.references.push_back(
                {"call-" + side, owner, Rva{init + 1}, RelocationKind::Rel32, "helper-" + side, 0, Rva{helper}});
            p.references.push_back({"this-" + side, owner, Rva{helper + 1}, RelocationKind::Dir32, side, 0, Rva{data}});
            p.references.push_back({"dtor-use-" + side, owner, Rva{helper + 6}, RelocationKind::Dir32, "dtor-" + side,
                                    0, Rva{destructor}});
            p.references.push_back({"storage-use-" + side, owner, Rva{helper + 11}, RelocationKind::Dir32,
                                    "storage-" + side, 0, Rva{storage}});
            p.references.push_back(
                {"register-" + side, owner, Rva{helper + 16}, RelocationKind::Rel32, "register", 0, Rva{0x1100}});
            p.references.push_back(
                {"slot-" + side, "slot-owner-" + side, Rva{slot}, RelocationKind::Dir32, "init-" + side, 0, Rva{init}});
            p.references.push_back({"storage-ref-" + side, "storage-owner-" + side, Rva{storage}, RelocationKind::Dir32,
                                    "dtor-" + side, 0, Rva{destructor}});
        };
        fields("a", "code-a", 0x1020, 0x1040, 0x3000, 0x1060, 0x2110, 0x2100);
        fields("b", "code-b", 0x1080, 0x10a0, 0x3020, 0x10c0, 0x2114, 0x2104);
        p.extra_tables = {
            {"sources.csv",
             metadata_schema(MetadataKind::Source).header,
             {{"source", "Synthetic lifecycle declarations", sha256("lifecycle declarations"), "1"}}},
            {"evidence/lifecycle.csv",
             metadata_schema(MetadataKind::Evidence).header,
             {{"group", "replicated-definition-v1", "a", "source", "1",
               R"({"version":1,"linkage":"?Payload@@3UClass@@A","home":"copy-a","policy":"single","verification_digest":""})"},
              {"copy-a", "replicated-copy-v1", "a", "source", "1",
               R"({"version":1,"group":"group","unit_kind":"module","unit":"left"})"},
              {"copy-b", "replicated-copy-v1", "b", "source", "1",
               R"({"version":1,"group":"group","unit_kind":"module","unit":"right"})"}}}};
        for (auto side : {"a", "b"}) {
            const std::string s = side, unit = s == "a" ? "left" : "right";
            role("role-init-" + s, "copy-" + s, "initializer", "init-" + s, "", unit);
            role("role-helper-" + s, "copy-" + s, "initializer-helper", "helper-" + s, "role-init-" + s, unit);
            role("role-dtor-" + s, "copy-" + s, "destructor", "dtor-" + s, "", unit);
            role("role-storage-" + s, "copy-" + s, "initializer-storage", "storage-" + s, "role-helper-" + s, unit);
            role("role-slot-" + s, "copy-" + s, "initializer-slot", "slot-" + s, "role-init-" + s, unit);
        }
    }
    d::ReplicatedLifecycleReview review(d::ReplicatedLifecycleReviewLimits limits = {},
                                        const NativeTaskControl* control = nullptr)
    {
        const auto model = view(p);
        const auto data = d::review_replicated_data(model, image, "group");
        return d::review_replicated_lifecycle(model, image, data, limits, control);
    }
    void weak()
    {
        p.required_features["weak-externals"] = 1;
        auto at = std::ranges::find(p.symbols, "dtor-b", &ProjectSymbol::id);
        need(at != p.symbols.end(), "Missing destructor");
        at->binding = SymbolBinding::External;
        evidence().push_back(
            {"weak", "weak-external-v1", "dtor-b", "source", "1",
             R"({"version":1,"unit_kind":"module","unit":"right","name":"_WeakDtor","fallback_kind":"symbol","search":2})"});
        evidence().push_back({"projection", "weak-reference-v1", "dtor-use-b", "source", "1",
                              R"({"version":1,"declaration":"weak","context":"canonical","source":"","addend":0})"});
    }
    void native_storage()
    {
        const auto source = testing::lifecycle_switch_bytes();
        std::copy(source.begin() + 0x200, source.begin() + 0x22c, bytes.begin() + at(0x1100));
        word(0x110c, 0x401124);
        word(0x1124, 0x401110);
        word(0x1128, 0x401116);
        refresh();
        auto owner = std::ranges::find(p.contributions, "register-code", &Contribution::id);
        need(owner != p.contributions.end(), "Missing register owner");
        owner->size = 44;
        auto symbol = std::ranges::find(p.symbols, "register", &ProjectSymbol::id);
        need(symbol != p.symbols.end(), "Missing register symbol");
        symbol->size = 34;
        p.symbols.push_back(
            {"table", "opaque-switch", {}, "register-code", Rva{0x1124}, SymbolBinding::Local, SymbolKind::Data, 8});
        p.references.push_back(
            {"dispatch", "register-code", Rva{0x110c}, RelocationKind::Dir32, "table", 0, Rva{0x1124}});
        p.references.push_back(
            {"table-entry0", "register-code", Rva{0x1124}, RelocationKind::Dir32, "register", 16, Rva{0x1110}});
        p.references.push_back(
            {"table-entry1", "register-code", Rva{0x1128}, RelocationKind::Dir32, "register", 22, Rva{0x1116}});
        role("native-helper", "copy-b", "initializer-helper", "register", "role-helper-b", "common");
        role("native-table", "copy-b", "initializer-storage", "table", "native-helper", "common");
        p.schema_version = 3;
        p.required_features["function-owned-switch-storage"] = 2;
        evidence().push_back({"native-layout", "function-owned-switch-storage-v2", "register", "source", "1", ""});
        prove_native_storage();
    }
    // Prepares the switch proof again for the current image and metadata.
    void prove_native_storage()
    {
        auto& rows = evidence();
        const auto row = std::ranges::find(rows, std::string("native-layout"), [](const auto& r) { return r[0]; });
        need(row != rows.end(), "Missing native storage proof");
        auto saved = std::move(*row);
        const auto at = rows.erase(row) - rows.begin();
        const Json detail{{"version", 2}, {"image_sha256", image->sha256()}, {"owner_rva", "0x1100"}, {"owner_size", "34"},
                          {"executable_size", "34"}, {"storage_end", "0x112c"},
                          {"code", Json::array({Json{{"rva", "0x1100"}, {"size", "34"}}})},
                          {"tables", Json::array({Json{{"symbol", "table"}, {"rva", "0x1124"}, {"size", "8"},
                                                       {"dispatches", {"dispatch"}}, {"selectors", Json::array()}}})},
                          {"aliases", Json::array()}, {"dependency_digest", ""}};
        saved[5] = prepare_function_switch_storage_v2(p, *image, "register", detail.dump());
        evidence().insert(evidence().begin() + at, std::move(saved));
    }
};

} // namespace diffzilla::testing::replicated_fixture
