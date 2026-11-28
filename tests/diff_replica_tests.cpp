#include "diff_replica_fixture.hpp"
#include "diff_replicas.hpp"
#include "diff_replicas_json.hpp"
#include <algorithm>
#include <chrono>
#include <iostream>
#include "test_case.hpp"
namespace
{
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using ::diffzilla::test::require;
d::ReplicaDiscovery variant(const fs::path& path, const Project& project, const PeImage& image, const d::Object& object)
{
    save_project_new(project, path);
    const auto model = load_project_read_view(path);
    Listing listing(model, &image);
    d::ReplicaIndex index(model, image, &listing);
    const auto input = d::project_symbol_input(model, image, listing, "entry");
    const auto out = index.inspect(input, &object);
    require(model.work_stats().legacy_materializations == 0, "Replica lookup flattened the retained model");
    return out;
}
void tests(const fs::path& directory)
{
    testing::DiffReplicaFixture fixture(directory / "base");
    auto model = load_project_read_view(fixture.root);
    Listing listing(model, &fixture.image);
    auto input = d::project_symbol_input(model, fixture.image, listing, "entry");
    const auto object = d::load_coff(fixture.object_path);
    d::ReplicaIndex index(model, fixture.image, &listing);
    const auto before = input;
    const auto found = index.inspect(input, &object);
    require(found.complete() && found.candidates.size() == 1, "Known equal local copies were not discovered");
    const auto& candidate = found.candidates[0];
    require(candidate.name == testing::DiffReplicaFixture::linkage && candidate.members.size() == 2 &&
                candidate.members[0].symbol == "copy-a" && candidate.members[1].symbol == "copy-b" &&
                candidate.external_symbol && candidate.triggers.size() == 1 &&
                candidate.triggers[0].reference == "load" && candidate.triggers[0].offset == 2,
            "Replica evidence lost exact names, canonical members or external-use context");
    const auto json = d::replica_discovery_json(found);
    require(json["version"] == 1 && json["reviewed"] == false && json["changes_scores"] == false &&
                json["changes_mapping"] == false && json["changes_export"] == false,
            "Discovery acquired mutation or scoring authority");
    const auto cached = index.inspect(input, &object);
    require(d::replica_discovery_json(cached) == json, "Cached discovery changed sealed evidence");
    auto unused_bytes = read_binary(fixture.object_path);
    unused_bytes[52] = std::byte{0};
    unused_bytes[53] = std::byte{0};
    const auto unused = d::parse_coff(unused_bytes);
    require(!index.inspect(input, &unused).candidates[0].external_symbol &&
                !d::bind_replica_declarations(index.inspect(input), unused).candidates[0].external_symbol,
            "Unused external declaration became evidence of an external reference");
    const auto word = [](const auto& bytes, std::size_t offset) {
        std::uint32_t value = 0;
        for (unsigned n = 0; n < 4; ++n)
            value |= std::to_integer<std::uint32_t>(bytes[offset + n]) << (n * 8);
        return value;
    };
    const auto original = read_binary(fixture.object_path);
    const auto table = word(original, 8), raw_count = word(original, 12);
    const auto raw_index = object.symbols()[*candidate.external_symbol].raw_index;
    for (bool weak : {false, true}) {
        auto conflict = original;
        std::vector<std::byte> record(original.begin() + table + raw_index * 18,
                                      original.begin() + table + (raw_index + 1) * 18);
        record[12] = weak ? std::byte{0} : std::byte{0xff};
        record[13] = record[12];
        record[16] = weak ? std::byte{105} : std::byte{2};
        record[17] = weak ? std::byte{1} : std::byte{0};
        if (weak) {
            record.resize(36);
            testing::put32(record, 18, raw_index);
            testing::put32(record, 22, 2);
        }
        conflict.insert(conflict.begin() + table + raw_count * 18, record.begin(), record.end());
        testing::put32(conflict, 12, raw_count + (weak ? 2 : 1));
        const auto ambiguous = d::parse_coff(conflict);
        require(!index.inspect(input, &ambiguous).candidates[0].external_symbol &&
                    !d::bind_replica_declarations(index.inspect(input), ambiguous).candidates[0].external_symbol,
                "Conflicting absolute/weak symbol became an ordinary external-use hint");
    }
    auto crowded = found;
    crowded.candidates.resize(40, candidate);
    const auto bounded_text = d::replica_descriptions(crowded);
    require(bounded_text.size() == 65 && bounded_text.back().find("limited to 32") != std::string::npos,
            "Replica explanations exceeded their display bound");
    require(d::replica_descriptions(found)[0].find("copy-a in module a at RVA 0x2100") != std::string::npos,
            "Replica explanation omitted concrete member identity and location");
    require(d::replica_descriptions(found, d::MaskSpan{UINT64_MAX, 10}).empty(),
            "Wrapped display range selected unrelated source fields");
    const auto source = d::project_symbol_input(model, fixture.image, listing, "copy-b");
    require(index.inspect(source, &object).candidates.size() == 1, "Selected local data lacks discovery");
    require(d::replica_descriptions(found, d::MaskSpan{2, 4}).size() == 2 &&
                d::replica_descriptions(found, d::MaskSpan{6, 1}).empty(),
            "Replica row explanation escaped its source field");
    auto rejected = input;
    rejected.references[0].state = d::ReferenceState::Rejected;
    require(index.inspect(rejected, &object).candidates.empty(), "Rejected numeric field became a replica suggestion");
    auto changed = fixture.project;
    changed.references.front().state = diffzilla::ReferenceState::Rejected;
    const auto rejected_root = directory / "rejected";
    save_project_new(changed, rejected_root);
    const auto rejected_model = load_project_read_view(rejected_root);
    Listing rejected_listing(rejected_model, &fixture.image);
    d::ReplicaIndex rejected_index(rejected_model, fixture.image, &rejected_listing);
    require(rejected_index.inspect(input, &object).candidates.empty(),
            "Stale accepted input reopened a canonical rejection");
    changed = fixture.project;
    changed.symbols[1].name = "?OTHER@@3MB";
    require(variant(directory / "different-name", changed, fixture.image, object).candidates.empty(),
            "Equal bytes overrode different raw names");
    auto bytes = testing::DiffReplicaFixture::image_bytes();
    testing::put32(bytes, testing::SyntheticPe::at(0x2100), 0x40000000);
    const auto different = parse_pe(bytes);
    changed = fixture.project;
    changed.image.sha256 = different.sha256();
    require(variant(directory / "different-bytes", changed, different, object).candidates.empty(),
            "Different initial data was called a replica");
    changed = fixture.project;
    for (auto& s : changed.symbols)
        if (s.kind == SymbolKind::Data) {
            s.size.reset();
            s.type_id.clear();
        }
    const auto unknown = variant(directory / "unknown-size", changed, fixture.image, object);
    require(!unknown.complete() && unknown.candidates.empty() && unknown.skipped_members == 2,
            "Unknown extents were inferred for replica equality");
    changed = fixture.project;
    changed.contributions[1].module_id = "b";
    require(variant(directory / "same-module", changed, fixture.image, object).candidates.empty(),
            "Same-unit objects were grouped as cross-unit copies");
    changed = fixture.project;
    for (auto& s : changed.symbols)
        if (s.kind == SymbolKind::Data)
            s.binding = SymbolBinding::External;
    require(variant(directory / "external-data", changed, fixture.image, object).candidates.empty(),
            "Ordinary external definitions became local replicas");
    changed = fixture.project;
    for (auto& s : changed.symbols)
        if (s.kind == SymbolKind::Data)
            s.name = "__real@3f800000";
    require(variant(directory / "wrong-real", changed, fixture.image, object).candidates.empty(),
            "Wrong value name admitted unrelated literal bytes");
    changed = fixture.project;
    for (auto& s : changed.symbols)
        if (s.kind == SymbolKind::Data)
            s.name = "__real@3fa00000";
    require(variant(directory / "correct-real", changed, fixture.image, object).candidates.size() == 1,
            "Actual value-named scalar copies were lost");
    const auto native = index.inspect(input);
    require(!native.candidates[0].external_symbol &&
                d::replica_discovery_json(d::bind_replica_declarations(native, object)) == json,
            "Separate declaration binding changed native membership");
    for (const auto name : {"$SG1", "$T1", "??_7Base@@6B@"}) {
        changed = fixture.project;
        for (auto& symbol : changed.symbols)
            if (symbol.kind == SymbolKind::Data)
                symbol.name = name;
        require(variant(directory / ("generated-" + std::to_string(name[0]) + std::to_string(name[1]) +
                                     std::to_string(name[2])),
                        changed, fixture.image, object)
                    .candidates.empty(),
                "Ambiguous generated names became cross-unit source identities");
    }
    d::ReplicaLimits limits;
    limits.work = 0;
    d::ReplicaIndex bounded(model, fixture.image, &listing, limits);
    require(bounded.inspect(input, &object).status == d::ReplicaSearchStatus::WorkLimit,
            "Discovery work limit was ignored");
    auto expanded = fixture.project;
    for (unsigned n = 0; n < 5000; ++n) {
        ProjectSymbol symbol;
        symbol.id = "unrelated-" + std::to_string(n);
        symbol.name = "_unrelated" + std::to_string(n);
        symbol.kind = SymbolKind::Data;
        symbol.binding = SymbolBinding::External;
        expanded.symbols.push_back(std::move(symbol));
    }
    const auto compatibility_root = directory / "contiguous";
    save_project_new(expanded, compatibility_root);
    const auto compatibility = ProjectReadView::retain(ProjectRevision(load_project_snapshot(compatibility_root)));
    require(!compatibility.symbols().has_id_index(), "Compatibility control unexpectedly acquired an ID index");
    require(compatibility.fixed_name_index() != nullptr, "A retained view has no project ID index");
    // The rows keep no ID index of their own, but the project's index finds them: one step per lookup, not a scan.
    limits.work = 1000;
    d::ReplicaIndex bounded_scan(compatibility, fixture.image, nullptr, limits);
    d::SymbolInput absent;
    absent.native_symbol = "not-a-canonical-symbol";
    require(bounded_scan.inspect(absent).status != d::ReplicaSearchStatus::WorkLimit,
            "A lookup in 5000 unindexed rows read them all");
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl cancel;
    cancel.stop_token = stop.get_token();
    bool cancelled = false;
    try {
        (void)index.inspect(input, &object, &cancel);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    require(cancelled, "Replica discovery ignored cancellation");
    NativeTaskControl release;
    std::size_t calls = 0;
    release.progress = [&](const NativeTaskProgress&) {
        ++calls;
        model = ProjectReadView{};
        input.references.clear();
    };
    const auto sealed = index.inspect(input, &object, &release);
    require(calls == 1 && sealed.candidates[0].id == candidate.id && input.references.empty(),
            "Callback mutation changed returned replica evidence");
    listing.reset(load_project_read_view(fixture.root), &fixture.image);
    require(index.inspect(before, &object).status == d::ReplicaSearchStatus::InvalidContext,
            "Reset listing reused an old discovery context");
}
} // namespace
int main(int argc, char** argv)
{
    try {
        if (argc == 3 && std::string_view(argv[1]) == "--emit-fixture") {
            const auto root = fs::absolute(argv[2]);
            require(fs::create_directory(root), "Fixture output must be new");
            testing::DiffReplicaFixture fixture(root);
            return 0;
        }
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return ::diffzilla::test::run(argc, argv, {
        {"tests", [] { ::diffzilla::test::TempDir root; tests(root.path()); }},
    });
}
