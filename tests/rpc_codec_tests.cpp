#include "../src/rpc_codec.hpp"

#include <algorithm>
#include <chrono>
#include <iostream>
#include <limits>
#include "test_case.hpp"

namespace {
using namespace diffzilla;
using namespace diffzilla::rpc;
constexpr std::uint64_t rva_end = std::uint64_t{1} << 32;

using ::diffzilla::test::require;
template<class Function> void rejects(Function function)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try { function(); }
    catch (const CodecError& error) {
        require(error.category() == CodecErrorCategory::InvalidRequest, "Incorrect codec error category");
        return;
    }
    throw std::runtime_error("Expected codec rejection");
}

Project fixture()
{
    Project p;
    p.id = "project"; p.name = "Codec fixture";
    p.image = {"image", "synthetic.exe", std::string(64, 'a'), 0x400000, 0x4000};
    p.sections = {{"section", ".data", Rva{0x1000}, 0x3000}};
    p.modules = {{"module", "main", "main.obj", "modules/main.toml"},
                 {"other-module", "other", "other.obj", "modules/other.toml"}};
    p.contributions = {{"left", "module", "section", Rva{0x1000}, 0x20, SectionKind::Data, 4},
                       {"right", "module", "section", Rva{0x1020}, 0x20, SectionKind::Data, 4}};
    p.symbols = {{"symbol-left", "_left", {}, "left", Rva{0x1000}, SymbolBinding::External, SymbolKind::Data, 0x20, "type"},
                 {"symbol-right", "_right", {}, "right", Rva{0x1020}}};
    p.references = {{"reference", "left", Rva{0x1004}, RelocationKind::Dir32, "symbol-right", 0, Rva{0x1020}}};
    p.types = {{"type", "Array", 0x20, 4, "types/shared.toml"}};
    p.diagnostics = {{Severity::Warning, "saved-note", "left", "module", "A stored diagnostic"}};
    p.extra_tables = {
        {"sources.csv", {"id", "label", "sha256", "records"}, {{"source", "Fixture source", std::string(64, 'b'), "10"}}},
        {"aliases/a.csv", {"id", "symbol", "name", "source", "record"}, {{"alias", "symbol-left", "OldAlias", "source", "1"}}},
        {"evidence/a.csv", {"id", "kind", "entity", "source", "record", "detail"},
            {{"evidence", "name", "symbol-left", "source", "2", "Old evidence"}}},
        {"ranges/a.csv", {"id", "module", "section", "start", "end", "locked", "source", "record"},
            {{"range", "module", "section", "0x1000", "0x1020", "false", "source", "3"}}}
    };
    return p;
}

void operation_roundtrips()
{
    const auto image = fixture().image;
    std::vector<Operation> operations;
    SymbolOperation symbol; symbol.id = "symbol";
    symbol.patch.name = "_name"; symbol.patch.display_name = "Readable"; symbol.patch.contribution_id = "owner";
    symbol.patch.rva = Rva{0x1234}; symbol.patch.binding = SymbolBinding::Local; symbol.patch.kind = SymbolKind::Function;
    symbol.patch.size = std::numeric_limits<std::uint64_t>::max(); symbol.patch.type_id = "type";
    symbol.patch.catalog_id = "catalog"; symbol.patch.provenance = "source:1";
    operations.emplace_back(symbol);
    symbol.patch = {}; symbol.patch.rva = ClearField{}; symbol.patch.size = ClearField{};
    symbol.patch.display_name = ""; symbol.patch.contribution_id = ""; symbol.patch.type_id = "";
    operations.emplace_back(symbol);
    operations.emplace_back(SymbolOperation{"symbol"});
    symbol = {}; symbol.mode = EditMode::Add; symbol.patch.name = "_derived";
    symbol.patch.binding = SymbolBinding::External; symbol.patch.kind = SymbolKind::Data;
    operations.emplace_back(symbol);
    operations.emplace_back(SymbolOperation{"symbol", EditMode::Remove});
    // grow must survive the round trip, since journal entries are decoded again when the project opens.
    SymbolOperation grown; grown.id = "grown"; grown.patch.size = std::uint64_t{0x20}; grown.patch.grow = true;
    const auto grown_json = encode_operation(grown);
    require(grown_json.at("grow") == true && std::get<SymbolOperation>(decode_operation(grown_json, image).data()).patch.grow,
            "Codec lost grow");
    operations.emplace_back(grown);
    SymbolOperation absolute; absolute.id = "absolute";
    absolute.patch.absolute_value = std::uint32_t{0};
    const auto zero = decode_operation(encode_operation(absolute), image);
    require(std::get<std::uint32_t>(std::get<SymbolOperation>(zero.data()).patch.absolute_value) == 0,
            "Codec lost a fixed zero");
    operations.emplace_back(absolute);
    absolute.patch.absolute_value = std::uint32_t{0xffffffffu}; operations.emplace_back(absolute);
    absolute.patch.absolute_value = ClearField{}; operations.emplace_back(absolute);
    SymbolOperation defined; defined.id = "absolute"; defined.patch.absolute_module_id = "module";
    const auto defined_json = encode_operation(defined);
    require(defined_json.at("module") == "module"
            && std::get<SymbolOperation>(decode_operation(defined_json, image).data()).patch.absolute_module_id == "module",
            "Codec lost the defining module of an absolute symbol");
    operations.emplace_back(defined);
    defined.patch.absolute_module_id = ""; operations.emplace_back(defined);
    RelocationOperation fixed; fixed.id = "fixed";
    fixed.patch.observed_absolute_value = std::uint32_t{0};
    const auto observed = decode_operation(encode_operation(fixed), image);
    require(std::get<std::uint32_t>(std::get<RelocationOperation>(observed.data()).patch.observed_absolute_value) == 0,
            "Codec lost an observed fixed zero");
    operations.emplace_back(fixed);
    fixed.patch.observed_absolute_value = ClearField{}; operations.emplace_back(fixed);
    // The alias of a relocation: an ID sets it, and "" or null clears it. A clear is always written as "".
    RelocationOperation aliased; aliased.id = "reference";
    require(!encode_operation(aliased).contains("alias"), "Codec wrote an alias that the operation does not change");
    const auto alias_after = [&](const Json& json) {
        return std::get<RelocationOperation>(decode_operation(json, image).data()).patch.alias_id;
    };
    require(!alias_after(encode_operation(aliased)), "Codec read an alias that the operation does not give");
    aliased.patch.alias_id = "alias-record";
    auto aliased_json = encode_operation(aliased);
    require(aliased_json.at("alias") == "alias-record" && alias_after(aliased_json) == "alias-record", "Codec lost the alias of a relocation");
    operations.emplace_back(aliased);
    for (const auto& clear : {Json(nullptr), Json("")}) {
        aliased_json["alias"] = clear;
        require(alias_after(aliased_json) == "" && encode_operation(decode_operation(aliased_json, image)).at("alias") == "",
                "Codec did not clear the alias of a relocation");
    }
    aliased_json["alias"] = 1;
    rejects([&] { (void)decode_operation(aliased_json, image); });
    aliased.patch.alias_id = ""; operations.emplace_back(aliased);
    ProjectReference plain{"reference"};
    require(!encode(plain).contains("alias"), "Codec wrote an empty alias");
    plain.alias_id = "alias-record";
    require(encode(plain).at("alias") == "alias-record", "Codec did not write the alias of a relocation");
    ContributionOperation contribution; contribution.id = "owner";
    contribution.patch.module_id = "module"; contribution.patch.section_id = "section";
    contribution.patch.rva = Rva{0xffffffffu}; contribution.patch.size = std::numeric_limits<std::uint64_t>::max();
    contribution.patch.kind = SectionKind::Bss; contribution.patch.alignment = ClearField{};
    contribution.patch.comdat = false; contribution.patch.provenance = ""; contribution.deliberate = true;
    operations.emplace_back(contribution);
    contribution = {}; contribution.mode = EditMode::Add;
    contribution.patch.module_id = "module"; contribution.patch.section_id = "section";
    contribution.patch.rva = Rva{0}; contribution.patch.size = 8; contribution.patch.kind = SectionKind::Data;
    contribution.patch.alignment = std::uint32_t{4}; contribution.patch.comdat = true;
    operations.emplace_back(contribution);
    operations.emplace_back(ContributionOperation{"owner", EditMode::Remove});
    // The COMMON state of an allocation is in the JSON only when an edit sets it, or when a record has it.
    ContributionOperation shared; shared.id = "owner";
    require(!encode_operation(shared).contains("common"), "Codec wrote a COMMON state that the operation does not change");
    for (const bool value : {true, false}) {
        shared.patch.common = value;
        const auto shared_json = encode_operation(shared);
        require(shared_json.at("common") == value
                && std::get<ContributionOperation>(decode_operation(shared_json, image).data()).patch.common == value,
                "Codec lost the COMMON state of an allocation");
        operations.emplace_back(shared);
    }
    Contribution allocation; allocation.id = "owner"; allocation.kind = SectionKind::Bss;
    require(!encode(allocation).contains("common"), "Codec wrote the COMMON state of an ordinary allocation");
    allocation.common = true;
    require(encode(allocation).at("common") == true, "Codec did not write the COMMON state of an allocation");
    SectionOperation section; section.id = "section";
    section.patch.name = ".data"; section.patch.start = Rva{0xffffffffu}; section.patch.end = std::numeric_limits<std::uint64_t>::max();
    operations.emplace_back(section);
    section.mode = EditMode::Add; operations.emplace_back(section);
    operations.emplace_back(SectionOperation{"section", EditMode::Remove});
    ModuleOperation module; module.id = "module"; module.patch.name = "Main"; module.patch.object_path = "objects/main.obj";
    operations.emplace_back(module); module.mode = EditMode::Add; operations.emplace_back(module);
    operations.emplace_back(ModuleOperation{"module", EditMode::Remove});
    TypeOperation type; type.id = "type"; type.patch.name = "Opaque";
    type.patch.size = std::numeric_limits<std::uint64_t>::max(); type.patch.alignment = std::uint32_t{4};
    type.patch.bundle = "types/shared.toml"; operations.emplace_back(type);
    type.patch = {}; type.patch.size = ClearField{}; type.patch.alignment = ClearField{}; type.patch.bundle = "";
    operations.emplace_back(type); type.mode = EditMode::Add; operations.emplace_back(type);
    operations.emplace_back(TypeOperation{"type", EditMode::Remove});
    RelocationOperation reference; reference.id = "reference";
    reference.patch.contribution_id = "owner"; reference.patch.source = Rva{0x1004};
    reference.patch.kind = RelocationKind::Rel32; reference.patch.target_id = "anchor:owner";
    reference.patch.addend = std::numeric_limits<std::int32_t>::min(); reference.patch.observed_target = Rva{0xffffffffu};
    reference.patch.state = ReferenceState::Accepted; reference.patch.provenance = "source:2";
    operations.emplace_back(reference); reference.mode = EditMode::Add; operations.emplace_back(reference);
    reference.mode = EditMode::Update; reference.patch = {}; reference.patch.observed_target = ClearField{};
    reference.patch.target_id = ""; operations.emplace_back(reference);
    operations.emplace_back(RelocationOperation{"reference", EditMode::Remove});
    operations.emplace_back(RebindOperation{"reference", "anchor:owner"});
    DecideOperation decide; decide.filter.ids = {"reference", "other-reference"}; decide.state = ReferenceState::Rejected;
    operations.emplace_back(decide);
    decide.filter = {}; decide.filter.unbound_only = true; decide.filter.module_id = "module"; decide.filter.contribution_id = "owner";
    decide.filter.target_id = "target"; decide.filter.kind = RelocationKind::Dir32;
    decide.filter.begin = Rva{0}; decide.filter.end = std::uint64_t{1} << 32;
    operations.emplace_back(decide);
    operations.emplace_back(SplitOperation{{"owner", Rva{0x1010}, "tail", "section"}, true});
    operations.emplace_back(SectionSplitOperation{{"section", Rva{0x2000}, "tail-section", ".tail"}, true});
    operations.emplace_back(MergeOperation{"head", "tail"});
    operations.emplace_back(ResizeOperation{"owner", Rva{0xffffffffu}, std::numeric_limits<std::uint64_t>::max(), true});
    operations.emplace_back(RemoveDiagnosticOperation{"old-note", ""});
    for (const auto kind : {MetadataKind::Source, MetadataKind::Alias, MetadataKind::Evidence, MetadataKind::Range}) {
        MetadataOperation metadata; metadata.kind = kind; metadata.id = "metadata";
        const auto& schema = metadata_schema(kind);
        for (const auto& field : schema.header) if (field != "id") metadata.fields[field] = "native-cell";
        operations.emplace_back(metadata); metadata.mode = EditMode::Add; operations.emplace_back(metadata);
        metadata.mode = EditMode::Remove; metadata.fields.clear(); operations.emplace_back(metadata);
    }
    for (const auto& operation : operations) {
        const auto encoded = encode_operation(operation);
        require(encoded.at("address_space") == "rva", "Canonical operation lacks explicit RVA coordinates");
        const auto decoded = decode_operation(Json::parse(encoded.dump()), image);
        require(decoded.data().index() == operation.data().index() && encode_operation(decoded) == encoded,
                "Typed operation did not roundtrip losslessly");
    }
    const auto encoded = encode_operations(operations);
    require(encode_operations(decode_operation_batch(encoded, image)) == encoded, "Operation batch roundtrip changed");
    const auto clear = decode_operation({{"op", "symbol"}, {"id", "s"}, {"address", nullptr}, {"size", nullptr}}, image);
    const auto& patch = std::get<SymbolOperation>(clear.data()).patch;
    require(std::holds_alternative<ClearField>(patch.rva) && std::holds_alternative<ClearField>(patch.size)
        && !patch.name && !patch.display_name, "Absent and null patch fields were conflated");
    const auto unchanged = encode_operation(SymbolOperation{"s"});
    require(!unchanged.contains("address") && !unchanged.contains("size"), "Absent patch fields became clears");
    const Json context = {{"project", "project"}, {"base_digest", "digest"}, {"draft", "draft"}, {"generation", "0x1"}};
    const auto canonical = canonical_operation_payload(operations, "Group", context);
    require(canonical == canonical_operation_payload(decode_operation_batch(encoded, image), "Group", context),
            "Canonical payload depends on JSON insertion order or numeric spelling");
    auto different = context; different["generation"] = "0x2";
    require(canonical != canonical_operation_payload(operations, "Group", different), "Canonical payload omitted base context");
    rejects([&] { canonical_operation_payload(operations, "", context); });
    rejects([&] { canonical_operation_payload(operations, "Group", Json::array()); });
}

void coordinates_and_numbers()
{
    const auto image = fixture().image;
    auto operation = decode_operation({{"op", "symbol"}, {"id", "s"}, {"address", "0x401234"}}, image);
    require(std::get<Rva>(std::get<SymbolOperation>(operation.data()).patch.rva) == Rva{0x1234}, "Default VA input did not subtract image base");
    require(encode_operation(operation).at("address") == "0x1234", "Canonical RVA was not a hex string");
    operation = decode_operation({{"op", "symbol"}, {"id", "s"}, {"address", "0xffffffff"}, {"address_space", "rva"}}, image);
    require(std::get<Rva>(std::get<SymbolOperation>(operation.data()).patch.rva) == Rva{0xffffffffu}, "Maximum RVA was narrowed");
    operation = decode_operation({{"op", "symbol"}, {"id", "s"}, {"address", hex_quantity(std::uint64_t{image.image_base} + 0xffffffffu)}}, image);
    require(encode_operation(operation).at("address") == "0xffffffff", "Wide VA did not convert to maximum RVA");
    rejects([&] { decode_operation({{"op", "symbol"}, {"id", "s"}, {"address", "0x3fffff"}}, image); });
    rejects([&] { decode_operation({{"op", "symbol"}, {"id", "s"}, {"address", "0x100000000"}, {"address_space", "rva"}}, image); });
    rejects([&] { decode_operation({{"op", "symbol"}, {"id", "s"}, {"address", hex_quantity(std::uint64_t{image.image_base} + rva_end)}}, image); });
    const auto maximum = std::numeric_limits<std::uint64_t>::max();
    operation = decode_operation({{"op", "section"}, {"id", "section"}, {"end", "0xffffffffffffffff"}, {"address_space", "rva"}}, image);
    require(std::get<SectionOperation>(operation.data()).patch.end == maximum, "Wide end did not retain uint64 maximum");
    operation = decode_operation({{"op", "section"}, {"id", "section"}, {"end", "0xffffffffffffffff"}}, image);
    require(std::get<SectionOperation>(operation.data()).patch.end == maximum - image.image_base, "Wide VA end was narrowed before subtraction");
    operation = decode_operation({{"op", "section"}, {"id", "section"}, {"end", "0x100000000"}, {"address_space", "rva"}}, image);
    require(std::get<SectionOperation>(operation.data()).patch.end == rva_end, "One-past exclusive end was rejected");
    operation = decode_operation({{"op", "symbol"}, {"id", "s"}, {"size", "18446744073709551615"}}, image);
    require(encode_operation(operation).at("size") == "0xffffffffffffffff", "Decimal u64 size did not canonicalize");
    for (const Json value : {Json(true), Json(-1), Json(1.0), Json(maximum), Json("0x10000000000000000")})
        rejects([&] { decode_operation({{"op", "symbol"}, {"id", "s"}, {"size", value}}, image); });
    for (const Json value : {Json("-2147483648"), Json("-0x80000000"), Json(-2147483648ll), Json("2147483647")}) {
        const auto encoded = encode_operation(decode_operation({{"op", "relocation"}, {"id", "r"}, {"addend", value}}, image));
        require(encoded.at("addend").is_string(), "Signed addend lost its exact string representation");
    }
    for (const Json value : {Json("-2147483649"), Json("2147483648"), Json(2147483648ull), Json(1.0), Json(false)})
        rejects([&] { decode_operation({{"op", "relocation"}, {"id", "r"}, {"addend", value}}, image); });
    operation = decode_operation({{"op", "symbol"}, {"id", "s"}, {"address", "0x1234"}}, image, AddressSpace::Rva);
    require(encode_operation(operation).at("address") == "0x1234", "Explicit decoder default was ignored");
    require(decode_address("0x401234", image) == Rva{0x1234}
        && decode_address({{"address", "0x1234"}, {"address_space", "rva"}}, image) == Rva{0x1234},
        "Public address helper changed scalar or envelope coordinates");
    require(decode_address_space("rva") == AddressSpace::Rva
        && decode_address_space(Json::object(), AddressSpace::Rva) == AddressSpace::Rva,
        "Public address-space helper changed its default");
    require(decode_quantity("0xffffffffffffffff") == maximum, "Public quantity helper narrowed u64");
    rejects([&] { decode_quantity("0x100", 255); });
    rejects([&] { decode_quantity(1.0); });
    rejects([&] { decode_address({{"address", "0x1000"}, {"rva", "0x1000"}}, image); });
    rejects([&] { decode_address_space({{"address_space", "rva"}, {"root", "D:/arbitrary"}}); });
}

void invalid_requests()
{
    const auto image = fixture().image;
    const std::vector<Json> invalid{
        nullptr, Json::array(), "symbol", 1,
        {{"op", "symbol"}, {"id", "s"}, {"unknown", 1}},
        {{"op", "symbol"}, {"id", "s"}, {"name", nullptr}},
        {{"op", "symbol"}, {"id", "s"}, {"address", "0x401000"}, {"va", "0x401000"}},
        {{"op", "symbol"}, {"id", "s"}, {"rva", "0x1000"}, {"address_space", "rva"}},
        {{"op", "symbol"}, {"id", "s"}, {"address_space", "file"}},
        {{"op", "symbol"}, {"id", "s"}, {"binding", "global"}},
        {{"op", "symbol"}, {"id", "s"}, {"clear", Json::array({"size"})}},
        {{"op", "symbol"}, {"id", "s"}, {"add", 1}},
        {{"op", "symbol"}, {"id", "s"}, {"add", false}},
        {{"op", "symbol"}, {"id", "s"}, {"add", true}, {"remove", true}},
        {{"op", "symbol"}, {"id", "s"}, {"remove", true}, {"size", nullptr}},
        {{"op", "symbol"}, {"id", "s"}, {"size", 8}, {"grow", false}},
        {{"op", "symbol"}, {"id", "s"}, {"size", 8}, {"grow", 1}},
        {{"op", "symbol"}, {"id", "s"}, {"name", "_n"}, {"grow", true}},
        {{"op", "symbol"}, {"id", "s"}, {"size", nullptr}, {"grow", true}},
        {{"op", "symbol"}, {"id", "s"}, {"size", 8}, {"address", "0x401000"}, {"grow", true}},
        {{"op", "symbol"}, {"id", "s"}, {"size", 8}, {"lead", 1}, {"grow", true}},
        {{"op", "symbol"}, {"id", "s"}, {"size", 8}, {"contribution", "c"}, {"grow", true}},
        {{"op", "symbol"}, {"add", true}, {"name", "_n"}, {"binding", "external"}, {"kind", "data"}, {"size", 8}, {"grow", true}},
        {{"op", "symbol"}, {"id", "s"}, {"remove", true}, {"grow", true}},
        {{"op", "symbol"}, {"add", true}, {"name", "New"}},
        {{"op", "module"}, {"add", true}, {"name", "New"}, {"object_path", "new.obj"}},
        {{"op", "type"}, {"add", true}},
        {{"op", "relocation"}, {"id", "r"}, {"add", true}},
        {{"op", "contribution"}, {"id", "c"}, {"address", nullptr}},
        {{"op", "contribution"}, {"id", "c"}, {"comdat", 0}},
        {{"op", "contribution"}, {"id", "c"}, {"alignment", "0x100000000"}},
        {{"op", "type"}, {"id", "t"}, {"kind", "struct"}},
        {{"op", "type"}, {"id", "t"}, {"members", Json::array()}},
        {{"op", "relocation"}, {"id", "r"}, {"state", "pending"}},
        {{"op", "relocation"}, {"id", "r"}, {"state", "unresolved"}},
        {{"op", "decide"}, {"id", "r"}, {"state", "unresolved"}},
        {{"op", "decide"}, {"module", "m"}, {"state", "rejected"}},
        {{"op", "decide"}, {"state", "accepted"}},
        {{"op", "decide"}, {"state", "accepted"}, {"id", ""}},
        {{"op", "decide"}, {"state", "accepted"}, {"id", "r"}, {"module", "m"}},
        {{"op", "decide"}, {"state", "accepted"}, {"start", "0x401000"}},
        {{"op", "decide"}, {"state", "accepted"}, {"id", "reference"}, {"end", "0x0"}, {"address_space", "rva"}},
        {{"op", "decide"}, {"state", "accepted"}, {"module", "module"}, {"end", "0x0"}, {"address_space", "rva"}},
        {{"op", "decide"}, {"state", "accepted"}, {"start", "0x0"}, {"end", "0x0"}, {"address_space", "rva"}},
        {{"op", "resize"}, {"id", "c"}},
        {{"op", "diagnostic"}, {"code", "code"}, {"entity", "e"}},
        {{"op", "metadata"}, {"family", "sources"}, {"id", "s"}, {"path", "sources.csv"}},
        {{"op", "metadata"}, {"family", "unknown"}, {"id", "s"}},
        {{"op", "metadata"}, {"family", "sources"}, {"id", "s"}, {"fields", {{"id", "new"}}}},
        {{"op", "metadata"}, {"family", "sources"}, {"id", "s"}, {"fields", {{"root", "D:/arbitrary"}}}},
        {{"op", "metadata"}, {"family", "sources"}, {"id", "s"}, {"fields", {{"records", 10}}}},
        {{"op", "metadata"}, {"family", "aliases"}, {"id", "a"}, {"fields", {{"name", nullptr}}}},
        {{"op", "metadata"}, {"family", "evidence"}, {"id", "e"}, {"remove", true}, {"fields", {{"detail", "x"}}}},
        {{"op", "sql"}, {"statement", "update symbols set name='x'"}},
        {{"op", "symbol"}, {"id", "s"}, {"root", "D:/arbitrary"}},
        {{"op", "symbol"}, {"id", "s"}, {"shell", "echo ignored"}}
    };
    for (const auto& value : invalid) rejects([&] { decode_operation(value, image); });
    for (const auto& path : {"../outside.obj", "C:/outside.obj", "/outside.obj", "objects\\outside.obj"})
        rejects([&] { decode_operation({{"op", "module"}, {"id", "m"}, {"object_path", path}}, image); });
    rejects([&] { decode_operation({{"op", "type"}, {"id", "t"}, {"bundle", "modules/wrong.toml"}}, image); });
    for (const auto& bad : {std::string("bad\0name", 8), std::string("bad\nname"), std::string("\xc0\xaf"),
                           std::string("\xed\xa0\x80"), std::string("\xef\xbb\xbf"), std::string(text_field_limit + 1, 'a')})
        rejects([&] { decode_operation({{"op", "symbol"}, {"id", "s"}, {"name", bad}}, image); });
    const auto unicode = std::string("Name-\xc3\xa9-\xf0\x9f\x98\x80");
    const auto valid = decode_operation({{"op", "symbol"}, {"id", "s"}, {"display_name", unicode}}, image);
    require(encode_operation(valid).at("display_name") == unicode, "Valid UTF-8 text changed");
    rejects([&] { decode_operation_batch(Json::object(), image); });
    rejects([&] { decode_operation_batch(Json::array(), image); });
    Json batch = Json::array();
    for (std::size_t i = 0; i <= operation_batch_limit; ++i) batch.push_back({{"op", "symbol"}, {"id", "s"}});
    rejects([&] { decode_operation_batch(batch, image); });
    batch.erase(batch.end() - 1);
    require(decode_operation_batch(batch, image).size() == operation_batch_limit, "Maximum bounded batch was refused");
    Json ids = Json::array();
    for (std::size_t i = 0; i <= reference_id_limit; ++i) ids.push_back("r" + std::to_string(i));
    rejects([&] { decode_operation({{"op", "decide"}, {"state", "accepted"}, {"id", ids}}, image); });
    for (const Json limit : {Json(0), Json(-1), Json(257), Json(true), Json(1.0), Json(nullptr)})
        rejects([&] { decode_page_request({{"limit", limit}}); });
    rejects([&] { decode_page_request({{"path", "D:/arbitrary"}}); });
}

void queries_and_owned_outputs()
{
    auto project = fixture();
    const auto& image = project.image;
    ProjectQueries queries(project);
    const auto module = decode_module_query({{"name", "main"}, {"address", {{"begin", "0x401000"}, {"end", "0x401020"}}}}, image);
    require(queries.modules(module).total == 1, "Module query DTO changed scopes or coordinates");
    const auto section = decode_section_query({{"id", "section"}, {"order", "name"}}, image);
    require(queries.sections(section).total == 1, "Section query DTO changed");
    const auto contribution = decode_contribution_query({{"module", "module"}, {"section", "section"}, {"kind", "data"}}, image);
    require(queries.contributions(contribution).total == 2, "Contribution scope decoder changed");
    const auto symbol = decode_symbol_query({{"module", "module"}, {"contribution", "left"}, {"type", "type"},
        {"name", "left"}, {"binding", "external"}, {"kind", "data"}, {"order", "name"},
        {"address", {{"begin", "0x401000"}, {"end", "0x401020"}}}}, image);
    auto page = queries.symbols(symbol, decode_page_request({{"offset", "0x0"}, {"limit", 256}}));
    auto encoded = encode(page);
    require(encoded.at("total") == "0x1" && encoded.at("offset") == "0x0"
        && encoded.at("next_offset").is_null() && encoded.at("entries").at(0).at("rva") == "0x1000",
        "Owned catalog output lost exact quantities");
    page.entries.at(0).name = "Changed after output";
    require(encoded.at("entries").at(0).at("name") == "_left", "JSON output borrowed a native string");
    const auto type = decode_type_query({{"id", "type"}, {"bundle", "types/shared.toml"}});
    const auto opaque = encode(queries.types(type));
    require(opaque.at("entries").at(0).at("kind") == "opaque" && !opaque.at("entries").at(0).contains("members"),
            "Opaque metadata gained inferred type structure");
    const auto reference = decode_reference_query({{"module", "module"}, {"state", "accepted"},
        {"relation", {{"mode", "target-identity"}, {"id", "symbol-right"}}}}, image);
    const auto refs = encode(queries.references(reference));
    require(refs.at("total") == "0x1" && refs.at("entries").at(0).at("reference").at("target") == "symbol-right"
        && refs.at("entries").at(0).at("reference").at("addend") == "0", "Reference query/fact output changed");
    const auto diagnostic = decode_diagnostic_query({{"module", "module"}, {"severity", "warning"}});
    require(encode(queries.diagnostics(diagnostic)).at("total") == "0x1", "Diagnostic query DTO changed");
    const auto metadata = decode_metadata_query({{"family", "ranges"}, {"module", "module"}, {"section", "section"},
        {"address", {{"begin", "0x401000"}, {"end", "0x401020"}}}}, image);
    const auto row = encode(queries.metadata(metadata)).at("entries").at(0);
    require(row.at("family") == "ranges" && row.at("fields").at("start") == "0x1000"
        && row.at("path") == "ranges/a.csv" && row.at("row") == "0x0", "Metadata cells or placement changed");
    auto large_project = fixture();
    large_project.extra_tables.at(2).rows.at(0).at(5) = std::string(text_field_limit + 1, 'x');
    ProjectQueries large_queries(large_project);
    MetadataQuery evidence; evidence.kind = MetadataKind::Evidence;
    const auto large_output = encode(large_queries.metadata(evidence));
    require(large_output.at("entries").at(0).at("fields").at("detail").get_ref<const std::string&>().size()
        == text_field_limit + 1, "Owned metadata output inherited the request text limit");
    rejects([&] { decode_type_query({{"module", "module"}}); });
    rejects([&] { decode_type_query({{"order", "address"}}); });
    rejects([&] { decode_contribution_query({{"order", "name"}}, image); });
    rejects([&] { decode_symbol_query({{"state", "accepted"}}, image); });
    rejects([&] { decode_symbol_query({{"address", {{"known", false}, {"begin", "0x401000"}}}}, image); });
    rejects([&] { decode_symbol_query({{"address", {{"begin", "0x401010"}, {"end", "0x401000"}}}}, image); });
    rejects([&] { decode_symbol_query({{"address", {{"known", 1}}}}, image); });
    rejects([&] { decode_symbol_query({{"address_space", "rva"}, {"address", {{"begin", "0x1000"}, {"address_space", "va"}}}}, image); });
    rejects([&] { decode_reference_query({{"relation", {{"mode", "target-identity"}, {"id", "s"}, {"begin", "0x401000"}}}}, image); });
    rejects([&] { decode_metadata_query({{"family", "sources"}, {"module", "module"}}, image); });
    rejects([&] { decode_metadata_query({{"family", "sources"}, {"source", "source"}}, image); });
    rejects([&] { decode_metadata_query({{"family", "aliases"}, {"address_space", "rva"}}, image); });
    const Json definition = {{"kind", "data"}, {"binding", "external"}, {"start", "0x401100"}, {"end", "0x401110"},
        {"module", "module"}, {"section", "section"}, {"name", "NewData"}, {"storage", "data"}, {"size", "0x8"}, {"deliberate", false}};
    const auto defined = decode_definition(definition, image);
    require(defined.start == Rva{0x1100} && defined.end == 0x1110 && defined.size == 8 && !defined.deliberate,
            "Definition decoder lost coordinates or optional size");
    require(encode(decode_definition(encode(defined), image)) == encode(defined), "Definition descriptor did not roundtrip");
    auto null_size = definition; null_size["size"] = nullptr;
    require(!decode_definition(null_size, image).size, "Nullable definition size did not clear");
    Listing listing(project);
    require(encode(inspect_project_symbol(project, listing, "symbol-left")).at("owner").at("contribution").at("id") == "left",
            "Symbol inspection encoder lost its owned owner facts");
    require(encode(inspect_project_contribution(project, listing, "left")).at("facts").at("end") == "0x1020",
            "Contribution inspection encoder changed the exclusive end");
    ReferenceInspection inspection = inspect_project_reference(project, listing, "reference");
    inspection.original_field = 0x401020; inspection.image_target = Rva{0x1020}; inspection.source_offset = -4;
    const auto details = encode(inspection);
    require(details.at("original_field") == "0x401020" && details.at("image_target") == "0x1020"
        && details.at("source_offset") == "-4" && details.at("facts").at("reference").at("observed_target") == "0x1020",
        "Reference observations or signed source offset lost precision");
    ModuleSummary summary; summary.id = "m"; summary.allocated_bytes = std::numeric_limits<std::uint64_t>::max();
    require(encode(summary).at("allocated_bytes") == "0xffffffffffffffff", "Module u64 bytes lost precision");
    LogicalSection wide{"wide", ".wide", Rva{0xffffffffu}, std::numeric_limits<std::uint64_t>::max()};
    require(encode(wide).at("end") == "0xffffffffffffffff", "Record encoder narrowed a wide end");
}

class TemporaryDirectory {
public:
    TemporaryDirectory()
    {
        const auto seed = std::chrono::steady_clock::now().time_since_epoch().count();
        for (unsigned attempt = 0; attempt < 100; ++attempt) {
            const auto candidate = std::filesystem::temp_directory_path()
                / ("diffzilla-codec-" + std::to_string(seed) + "-" + std::to_string(attempt));
            if (std::filesystem::create_directory(candidate)) { path = candidate; return; }
        }
        throw std::runtime_error("Cannot create codec fixture directory");
    }
    ~TemporaryDirectory()
    {
        std::error_code ignored;
        std::filesystem::remove_all(path, ignored);
    }
    std::filesystem::path path;
};

std::map<std::string, std::string> files(const ProjectSnapshot& base, const Project& draft)
{
    auto result = base.project().files.materialize();
    const auto changes = prepare_project_changes(base, draft, "Compare codec bytes");
    for (const auto& change : changes.files()) {
        if (change.after) result[change.path] = *change.after;
        else result.erase(change.path);
    }
    return result;
}

void native_edit_parity()
{
    TemporaryDirectory directory;
    const auto root = directory.path / "base";
    save_project_new(fixture(), root);
    const auto base = load_project_snapshot(root);
    ProjectEditor direct(base), decoded(base);
    std::vector<Operation> operations;
    SymbolOperation symbol; symbol.id = "symbol-left"; symbol.patch.name = "_renamed"; symbol.patch.size = ClearField{};
    operations.emplace_back(symbol);
    ContributionOperation contribution; contribution.id = "left"; contribution.patch.alignment = ClearField{};
    operations.emplace_back(contribution);
    TypeOperation type; type.id = "type"; type.patch.size = ClearField{}; type.patch.alignment = ClearField{};
    operations.emplace_back(type);
    RelocationOperation relocation; relocation.id = "reference"; relocation.patch.observed_target = ClearField{};
    relocation.patch.addend = -4; operations.emplace_back(relocation);
    ModuleOperation module; module.id = "module"; module.patch.name = "Renamed module"; operations.emplace_back(module);
    operations.emplace_back(MetadataOperation{MetadataKind::Alias, "alias", EditMode::Update, {{"name", "RenamedAlias"}}});
    operations.emplace_back(MetadataOperation{MetadataKind::Evidence, "evidence", EditMode::Update, {{"detail", "New evidence"}}});
    symbol = {}; symbol.mode = EditMode::Add; symbol.patch.name = "_new"; symbol.patch.contribution_id = "left";
    symbol.patch.rva = Rva{0x1010}; symbol.patch.binding = SymbolBinding::External; symbol.patch.kind = SymbolKind::Data;
    operations.emplace_back(symbol);
    contribution = {}; contribution.mode = EditMode::Add; contribution.patch.module_id = "module";
    contribution.patch.section_id = "section"; contribution.patch.rva = Rva{0x1100}; contribution.patch.size = 0x10;
    contribution.patch.kind = SectionKind::Data; operations.emplace_back(contribution);
    const auto original_result = apply_operations(direct, operations, "Codec parity", base.project().digest);
    const auto roundtrip = decode_operation_batch(Json::parse(encode_operations(operations).dump()), base.project().image);
    const auto decoded_result = apply_operations(decoded, roundtrip, "Codec parity", base.project().digest);
    require(files(base, direct.draft()) == files(base, decoded.draft()), "Decoded operations changed persisted bytes");
    require(encode(original_result) == encode(decoded_result), "Actual created IDs or effects changed through JSON");
    require(!original_result.effects.at(7).created_ids.empty() && !original_result.effects.at(8).created_ids.empty(),
            "Derived symbol/allocation IDs were not returned");
    const auto before = files(base, decoded.draft());
    const auto unchanged = decode_operation_batch(Json::array({{{"op", "symbol"}, {"id", "symbol-left"}}}), base.project().image);
    const auto no_change = apply_operations(decoded, unchanged, "No change");
    require(!no_change.changed && files(base, decoded.draft()) == before, "Absent fields changed a native record");
    require(encode(no_change).at("changed") == false, "No-change result encoder changed status");
    ProjectEditor bad(base);
    const auto ambiguous = decode_operation({{"op", "contribution"}, {"add", true}, {"id", "bad"},
        {"module", "main"}, {"section", "section"}, {"address", "0x401100"}, {"size", "0x10"}, {"kind", "data"}}, base.project().image);
    bool refused = false;
    try { (void)apply_operations(bad, std::vector<Operation>{ambiguous}, "Ambiguous module"); }
    catch (const ValidationError&) { refused = true; }
    require(refused && !bad.is_dirty() && bad.draft().contributions.size() == base.project().contributions.size(),
            "A write resolved a module display name instead of its exact ID");
}

void listing_output()
{
    ListingRow row;
    row.start = Rva{0x1000}; row.end = 0x1004; row.kind = ListingRowKind::Bytes;
    row.backing = ListingBacking::FileBytes; row.file_offset = 0x200;
    row.bytes = {std::byte{0}, std::byte{1}, std::byte{0xfe}, std::byte{0xff}}; row.text = "Bytes";
    row.labels = {{"symbol", "_name", Rva{0x1000}}}; row.owner_ids = {"owner"}; row.reference_ids = {"reference"};
    row.instruction_targets = {{0x401020, Rva{0x1020}, 1, std::uint8_t{2}, 4, true}};
    row.label_count = 1; row.owner_count = 1; row.reference_count = 1; row.relocation_field = true; row.tentative = true;
    const auto encoded = encode(row);
    require(encoded.at("bytes") == "0x0001feff" && encoded.at("file_offset") == "0x200"
        && encoded.at("kind") == "bytes" && encoded.at("backing") == "file-bytes", "Listing byte/backing output changed");
    require(encoded.at("instruction_targets").at(0).at("va") == "0x401020"
        && encoded.at("instruction_targets").at(0).at("rva") == "0x1020", "Listing instruction target coordinates changed");
    ListingPage page; page.requested = Rva{0x1000}; page.generation = 1; page.rows = {row};
    page.continuation = ListingCursor{42, 99}; page.decoded_bytes = 4;
    const auto result = encode(page, "cursor-id");
    require(result.at("continuation") == "cursor-id" && result.at("has_continuation") == true
        && !result.contains("token") && result.dump().find("0x63") == std::string::npos,
        "Listing output leaked a native continuation token");
    require(encode(page).at("continuation").is_null(), "Missing registry ID became a raw cursor");
    page.continuation.reset();
    rejects([&] { encode(page, "cursor-id"); });
    ListingSweep sweep{Rva{0xffffffffu}, rva_end, 1, SweepEnd::Budget};
    require(encode(sweep).at("end") == "0x100000000" && encode(sweep).at("reason") == "budget", "Listing sweep wide end changed");
    CatalogPage<ProjectSymbol> too_large; too_large.entries.resize(catalog_page_limit + 1);
    rejects([&] { encode(too_large); });
    ListingQueryPage<ProjectSymbol> query_page; query_page.generation = 7;
    const auto query_result = encode(query_page);
    require(query_result.at("generation") == "0x7" && query_result.at("entries").is_array(), "Listing query page encoder changed");
}

void function_inputs()
{
    const auto defaults = DiscoveryLimits{};
    const auto ceilings = encode(defaults);
    require(decode_discovery_limits(Json::object()) == defaults && decode_discovery_limits(ceilings) == defaults,
            "Discovery defaults or exact limit spellings changed");
    Json minimum = Json::object();
    for (auto item = ceilings.begin(); item != ceilings.end(); ++item) {
        minimum[item.key()] = "0x1";
        const auto ceiling = decode_quantity(item.value());
        for (const Json bad : {Json(0), Json(-1), Json(1.0), Json(true), Json(nullptr), Json(ceiling + 1), Json("-1")})
            rejects([&] { decode_discovery_limits({{item.key(), bad}}); });
    }
    const auto reduced = encode(decode_discovery_limits(minimum));
    for (const auto& [key, value] : reduced.items()) {
        (void)key;
        require(value == "0x1", "Reduced discovery ceiling did not survive decoding");
    }
    rejects([&] { decode_discovery_limits({{"bytes", 1}, {"proposal", Json::object()}}); });
    rejects([&] { decode_discovery_limits(Json::array()); });
    for (const auto collection : {FunctionCollection::Executable, FunctionCollection::Alignment,
         FunctionCollection::Tables, FunctionCollection::TableDestinations, FunctionCollection::Edges,
         FunctionCollection::Exits, FunctionCollection::Detached, FunctionCollection::Reused,
         FunctionCollection::Frontier, FunctionCollection::Diagnostics})
        require(decode_function_collection(encode(collection)) == collection, "Evidence collection codec changed");
    rejects([&] { decode_function_collection("cfg"); });
    rejects([&] { encode(static_cast<FunctionCollection>(255)); });

    const auto image = fixture().image;
    const Json input = {{"name", "_switch"}, {"module", "module"}, {"section", "section"}, {"binding", "external"}};
    auto review = decode_function_review(input, image);
    require(review.name == "_switch" && review.module_id == "module" && review.section_id == "section"
        && review.binding == SymbolBinding::External && !review.end && !review.size
        && !review.review_uncertainty && review.detached_roots.empty(), "Absent review fields invented ownership or symbol size");
    auto edited = input;
    edited["end"] = "0x401100"; edited["size"] = "0xffffffffffffffff";
    edited["review_uncertainty"] = true; edited["detached_roots"] = Json::array({"0x401200", "0x401300"});
    review = decode_function_review(edited, image);
    require(review.end == std::uint64_t{0x1100} && review.size == std::numeric_limits<std::uint64_t>::max()
        && review.review_uncertainty && review.detached_roots == std::vector<Rva>({Rva{0x1200}, Rva{0x1300}}),
        "Reviewed VA choices lost extent, optional size or detached roots");
    edited["address_space"] = "rva"; edited["end"] = "0x100000000"; edited["size"] = nullptr;
    edited["detached_roots"] = Json::array({"0xffffffff"});
    review = decode_function_review(edited, image);
    require(review.end == rva_end && !review.size && review.detached_roots == std::vector<Rva>({Rva{0xffffffffu}}),
            "Reviewed RVA exclusive endpoint or null size was narrowed");
    edited["address_space"] = "va"; edited["end"] = hex_quantity(std::uint64_t{image.image_base} + rva_end);
    edited["detached_roots"] = Json::array();
    require(decode_function_review(edited, image).end == rva_end, "Wide reviewed VA exclusive endpoint was narrowed before conversion");
    for (const auto& key : {"start", "kind", "storage", "proposal", "limits", "evidence", "deliberate", "cfg"}) {
        auto bad = input; bad[key] = Json::object();
        rejects([&] { decode_function_review(bad, image); });
    }
    for (const auto& key : {"name", "module", "section", "binding"}) {
        auto bad = input; bad.erase(key);
        rejects([&] { decode_function_review(bad, image); });
    }
    for (const Json end : {Json("0x3fffff"), Json("0x100400001"), Json(true), Json(1.0), Json(nullptr)}) {
        auto bad = input; bad["end"] = end;
        rejects([&] { decode_function_review(bad, image); });
    }
    for (const Json roots : {Json("0x401000"), Json::array({"0x401000", "4198400"}),
                            Json::array({"0x100400000"}), Json::array({nullptr})}) {
        auto bad = input; bad["detached_roots"] = roots;
        rejects([&] { decode_function_review(bad, image); });
    }
    auto excessive = input; excessive["detached_roots"] = Json::array();
    for (std::size_t i = 0; i != 9; ++i) excessive["detached_roots"].push_back(hex_quantity(image.image_base + 0x1000 + i));
    rejects([&] { decode_function_review(excessive, image); });
    auto bad = input; bad["review_uncertainty"] = 1;
    rejects([&] { decode_function_review(bad, image); });
}

void function_owned_outputs()
{
    FunctionProposalInfo info;
    info.handle = {"proposal"}; info.source = FunctionSource::Draft; info.project_id = "project";
    info.source_handle = "draft"; info.source_generation = std::numeric_limits<std::uint64_t>::max();
    info.base_digest = std::string(64, 'a'); info.input_digest = std::string(64, 'b'); info.image_sha256 = std::string(64, 'c');
    info.entry = Rva{0x1000}; info.primary = {Rva{0x1000}, rva_end}; info.complete = true; info.membership_ambiguous = true;
    info.analyzed_bytes = 42; info.blocks = 2; info.tables = 1; info.table_destinations = 4096;
    auto encoded = encode(info);
    require(encoded.at("proposal") == "proposal" && encoded.at("source") == "draft"
        && encoded.at("source_generation") == "0xffffffffffffffff" && encoded.at("entry_rva") == "0x1000"
        && encoded.at("primary").at("end_rva") == "0x100000000"
        && encoded.at("counts").at("table_destinations") == "0x1000"
        && encoded.at("complete") == true && encoded.at("membership_ambiguous") == true,
        "Compact proposal identity, scalar flags or exact counts changed");
    require(!encoded.contains("edges") && !encoded.contains("diagnostics") && !encoded.contains("destinations"),
            "Compact proposal embedded unpaged evidence");
    info.input_digest = "later";
    require(encoded.at("input_digest") == std::string(64, 'b'), "Proposal JSON borrowed source identity");
    info.source = static_cast<FunctionSource>(255);
    rejects([&] { encode(info); });

    FunctionEvidencePage page;
    page.total = 4096; page.offset = 256; page.next_offset = 512;
    page.entries = {FunctionTableRow{2, {Rva{0x1020}, 0x1030}, Rva{0x1007}, 4096, true},
                    FunctionTableDestinationRow{2, 256, Rva{0x1010}},
                    DiscoveryEdge{Rva{0x1007}, Rva{0x1010}, DiscoveryEdgeKind::Table},
                    DiscoveryExit{Rva{0x1010}, std::nullopt, DiscoveryExitKind::Return},
                    FunctionRootRow{Rva{0x1100}}, FunctionDiagnosticRow{"Explicit review needed"}};
    encoded = encode(page);
    require(encoded.at("total") == "0x1000" && encoded.at("offset") == "0x100" && encoded.at("next_offset") == "0x200",
            "Function evidence paging lost exact quantities");
    const auto& rows = encoded.at("entries");
    require(rows.at(0).at("destination_count") == "0x1000" && !rows.at(0).contains("destinations")
        && rows.at(1).at("destination_index") == "0x100" && rows.at(1).at("table_index") == "0x2"
        && rows.at(1).at("target_rva") == "0x1010", "Table evidence bypassed nested paging or lost row identity");
    require(rows.at(2).at("kind") == "table" && rows.at(3).at("kind") == "return" && rows.at(3).at("target_rva").is_null()
        && rows.at(4).at("target_rva") == "0x1100", "Edge/exit/root evidence encoded incorrect enums or coordinates");
    std::get<FunctionDiagnosticRow>(page.entries.back()).message = "Changed";
    require(rows.at(5).at("message") == "Explicit review needed", "Evidence page borrowed diagnostics");
    page.entries.resize(catalog_page_limit + 1);
    rejects([&] { encode(page); });
    rejects([&] { encode(FunctionEvidenceRow{FunctionDiagnosticRow{std::string(text_field_limit + 1, 'x')}}); });
    rejects([&] { encode(FunctionEvidenceRow{DiscoveryExit{Rva{0}, std::nullopt, static_cast<DiscoveryExitKind>(255)}}); });
    CatalogPage<FunctionProposalInfo> summaries;
    summaries.entries.push_back(FunctionProposalInfo{});
    require(encode(summaries).at("entries").size() == 1, "Proposal summary page did not use owned catalog encoding");
}

void ownerless_catalog_filter()
{
    const ProjectImage image{"original", "original.exe", {}, 0x400000, 0x2000};
    auto query = decode_symbol_query({{"kind", "function"}, {"unassigned", true}}, image);
    require(query.unassigned == true, "Ownerless catalog filter lost its value");
    rejects([&] { decode_symbol_query({{"unassigned", 1}}, image); });
}

void switch_preview_owned_output()
{
    SwitchStoragePreview value; value.project_id = "project"; value.owner_id = "owner"; value.source_handle = "draft";
    value.generation = 9007199254740992ull; value.ready = true; value.base_digest = std::string(64, 'a');
    value.input_digest = std::string(64, 'b'); value.image_sha256 = std::string(64, 'c');
    value.detail = "{\"dependency_digest\":\"canonical\"}"; value.dependency_digest = "canonical";
    const auto output = encode(value);
    require(output["generation"] == "0x20000000000000" && output["ready"] == true
        && output["source_handle"] == "draft" && output["refusals"].empty(), "Preview lost exact source identity");
    require(output["byte_basis"] == "raw-image" && output["post_link_patch_set_sha256"].is_null(),
            "Raw preview basis missing");
    value.compiler_basis = true;
    value.compiler_patch_set_sha256 = std::string(64, 'e');
    const auto compiler = encode(value);
    require(compiler["byte_basis"] == "compiler-preimage-v1" &&
                compiler["post_link_patch_set_sha256"] == std::string(64, 'e'),
            "Compiler preview basis missing");
    value.compiler_patch_set_sha256.clear();
    require(compiler["post_link_patch_set_sha256"] == std::string(64, 'e'), "Preview borrowed its byte identity");
    value.detail = "changed"; value.dependency_digest = "changed";
    require(output["dependency_digest"] == "canonical" && output["detail"].get<std::string>() != value.detail,
        "Preview codec borrowed mutable canonical strings");
    value.ready = false; value.refusals = {"Unsupported layout"};
    require(encode(value)["refusals"][0] == "Unsupported layout", "Preview refusal omitted its bounded reason");
}

void switch_reproof_inputs_and_owned_output()
{
    const Json root{{"owner_id", "owner"}, {"evidence_id", "evidence"}, {"detail", "{}"}};
    const auto selections = decode_switch_storage_reproof_roots(Json::array({root}));
    require(selections.size() == 1 && selections[0].owner_id == "owner" && selections[0].evidence_id == "evidence"
        && selections[0].detail == "{}", "Reproof roots lost explicit identity/detail");
    require(decode_switch_storage_reproof_roots(Json(std::vector<Json>(64, root))).size() == 64,
        "Reproof root limit rejected its boundary");
    for (const auto& invalid : {Json::object(), Json::array(), Json(std::vector<Json>(65, root)), Json::array({nullptr}),
            Json::array({{{"owner_id", "owner"}, {"detail", "{}"}}}),
            Json::array({{{"owner_id", "owner"}, {"evidence_id", "e"}, {"detail", "{}"}, {"unknown", true}}})})
        rejects([&] { decode_switch_storage_reproof_roots(invalid); });
    for (const auto* field : {"owner_id", "evidence_id", "detail"}) {
        for (const auto& invalid : {Json(nullptr), Json(1), Json(""), Json(std::string(4097, 'a')), Json("bad\ntext")}) {
            auto changed = root; changed[field] = invalid;
            rejects([&] { decode_switch_storage_reproof_roots(Json::array({changed})); });
        }
    }
    auto annotated = root;
    annotated["byte_basis"] = "compiler-preimage-v1";
    rejects([&] { decode_switch_storage_reproof_roots(Json::array({annotated})); });
    auto boundary = root; boundary["detail"] = std::string(4096, 'a');
    require(decode_switch_storage_reproof_roots(Json::array({boundary}))[0].detail.size() == 4096,
        "Reproof detail byte limit rejected its boundary");

    SwitchStorageReproofPreview value;
    value.ready = true; value.project_id = "project"; value.source_handle = "draft";
    value.generation = std::numeric_limits<std::uint64_t>::max(); value.base_digest = std::string(64, 'a');
    value.input_digest = std::string(64, 'b'); value.image_sha256 = std::string(64, 'c');
    value.candidate_digest = std::string(64, 'd');
    value.prerequisite_effects = {{{"split-tail"}, 0}, {{"new-contribution", "new-symbol"}, 2}};
    value.updates = {{"owner-a", "evidence-a", "canonical-a"}, {"owner-b", "evidence-b", "canonical-b"}};
    value.affected_evidence_ids = {"evidence-a", "evidence-b"};
    value.updates[0].compiler_basis = true;
    value.updates[0].compiler_patch_set_sha256 = std::string(64, 'e');
    const auto output = encode(value);
    require(output.size() == 12 && output["ready"] == true && output["project_id"] == "project"
        && output["source_handle"] == "draft" && output["generation"] == "0xffffffffffffffff"
        && output["base_digest"] == value.base_digest && output["input_digest"] == value.input_digest
        && output["image_sha256"] == value.image_sha256 && output["candidate_digest"] == value.candidate_digest
        && output["refusals"].empty(), "Reproof output lost exact captured/candidate identity");
    require(
        output["prerequisite_effects"] ==
                Json::array({{{"created_ids", {"split-tail"}}, {"decided_references", "0x0"}},
                             {{"created_ids", {"new-contribution", "new-symbol"}}, {"decided_references", "0x2"}}}) &&
            output["updates"] == Json::array({{{"owner_id", "owner-a"},
                                               {"evidence_id", "evidence-a"},
                                               {"detail", "canonical-a"},
                                               {"byte_basis", "compiler-preimage-v1"},
                                               {"post_link_patch_set_sha256", std::string(64, 'e')}},
                                              {{"owner_id", "owner-b"},
                                               {"evidence_id", "evidence-b"},
                                               {"detail", "canonical-b"},
                                               {"byte_basis", "raw-image"},
                                               {"post_link_patch_set_sha256", nullptr}}}) &&
            output["affected_evidence_ids"] == Json::array({"evidence-a", "evidence-b"}),
        "Reproof codec changed ordered operation effects, generated IDs or canonical updates");
    require(encode(value.updates[0]).size() == 3, "Reproof request encoding included response annotations");
    value.updates[0].compiler_patch_set_sha256.clear();
    value.updates[0].detail = "changed"; value.prerequisite_effects[0].created_ids[0] = "changed";
    value.affected_evidence_ids.clear(); value.candidate_digest.clear();
    require(output["updates"][0]["post_link_patch_set_sha256"] == std::string(64, 'e') &&
                output["updates"][0]["detail"] == "canonical-a" &&
                output["prerequisite_effects"][0]["created_ids"][0] == "split-tail" &&
                output["affected_evidence_ids"].size() == 2 && !output["candidate_digest"].get<std::string>().empty(),
            "Reproof codec borrowed mutable result storage");
    value.ready = false; value.updates.clear(); value.prerequisite_effects.clear(); value.refusals = {"Missing affected root"};
    const auto refusal = encode(value);
    require(refusal["refusals"][0] == "Missing affected root" && refusal["updates"].empty()
        && refusal["prerequisite_effects"].empty() && refusal["candidate_digest"] == "", "Reproof refusal wire fields changed");
}

} // namespace

int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"operation_roundtrips", operation_roundtrips},
        {"coordinates_and_numbers", coordinates_and_numbers},
        {"invalid_requests", invalid_requests},
        {"queries_and_owned_outputs", queries_and_owned_outputs},
        {"native_edit_parity", native_edit_parity},
        {"listing_output", listing_output},
        {"function_inputs", function_inputs},
        {"function_owned_outputs", function_owned_outputs},
        {"ownerless_catalog_filter", ownerless_catalog_filter},
        {"switch_preview_owned_output", switch_preview_owned_output},
        {"switch_reproof_inputs_and_owned_output", switch_reproof_inputs_and_owned_output},
    });
}
