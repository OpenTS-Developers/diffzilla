#include "diff_fixture.hpp"
#include "diff_archive_fixture.hpp"
#include "../src/diff_rebuilt_input.hpp"
#include "diffzilla/diff.hpp"
#include "diffzilla/diff_generated.hpp"
#include "diffzilla/diff_data_view.hpp"
#include "../src/revision_editor.hpp"
#include "../src/diff_project.hpp"
#include "allocation_counter.hpp"

#include <chrono>
#include <iostream>

#ifdef _DEBUG
#error Run diff allocation injection only in Release.
#endif

namespace {
using namespace diffzilla;
using namespace diffzilla::benchmark;
void require(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}
template<class F, class Check> void failures(F operation, Check unchanged)
{
    // A first run builds what a view keeps for later runs, such as its name index, so it isn't counted.
    operation();
    begin_allocations(); operation(); const auto count = end_allocations().calls;
    require(count > 0, "Fault fixture performed no allocations");
    for (std::uint64_t n = 0; n < count; ++n) {
        bool failed = false;
        fail_allocation_after(n);
        try { operation(); }
        catch (const std::bad_alloc&) { failed = true; }
        catch (const ValidationError&) { failed = true; }
        const bool triggered = end_allocation_failure();
        require(triggered, "Fault position did not run");
        require(failed, "Allocation refusal returned a successful result");
        unchanged();
    }
    operation(); unchanged();
}
void generated_hint_refusals()
{
    for(unsigned mode=0;mode<3;++mode) {
        diff::SymbolInput original;original.name=mode==2?"ordinary":"??_R3Base@@8";
        original.size=4;original.storage=diff::Storage::Data;original.bytes.resize(4);
        original.annotations={std::string(80,'p')};
        if(mode)original.annotations.push_back("[Generated symbol hint] obsolete profile observation");
        auto expected=original;diff::annotate_generated_symbol(expected,"msvc6");
        auto probe=original;begin_allocations();diff::annotate_generated_symbol(probe,"msvc6");
        const auto count=end_allocations().calls;require(count>0,"No generated-hint allocation positions");
        for(std::uint64_t n=0;n<count;++n) {
            auto current=original;bool failed=false;fail_allocation_after(n);
            try{diff::annotate_generated_symbol(current,"msvc6");}catch(const std::bad_alloc&){failed=true;}
            const bool triggered=end_allocation_failure();
            require(triggered && failed && current.annotations==original.annotations && current.name==original.name &&
                        current.size==original.size && current.bytes==original.bytes,"Refused generated hint adopted partial input");
        }
        auto recovered=original;diff::annotate_generated_symbol(recovered,"msvc6");
        require(recovered.annotations==expected.annotations,"Generated hint changed after refusal/retry");
        std::cout<<"generated hint failure positions ("<<mode<<"): "<<count<<'\n';
    }
}
void tests(const std::filesystem::path& root)
{
    generated_hint_refusals();
    testing::DiffFixture fixture(root);
    const auto snapshot = load_project_snapshot(fixture.root);
    const auto config = parse_diff_configuration({{"diff.toml", "schema_version=1\nrebuilt_root='../objects'\n"},
        {"diff/pairs.csv", "id,unit,target,base_symbol\npair,unit,entry,Entry\n"}});
    const auto files = config.files();
    failures([&] { const auto parsed = parse_diff_configuration(files); require(parsed == config, "Parser changed configuration"); },
        [&] { require(files == config.files(), "Parser mutated its input"); });
    const auto model=ProjectReadView::retain(ProjectRevision(snapshot));
    diff::SymbolInput anchors;diff::Reference field;field.type=6;field.target_name="__diffzilla_anchor_code";anchors.references={field};
    const auto mapping_digest=model.digest();
    failures([&]{
        auto resolved=anchors;diff::resolve_reference_addresses(resolved,model);
        require(resolved.references.front().native_target=="anchor:code"&&resolved.references.front().target_address==0x401000,
            "Anchor address lookup changed after allocation refusal");
    },[&]{
        require(model.digest()==mapping_digest&&model.work_stats().legacy_materializations==0
            &&!anchors.references.front().target_address&&anchors.references.front().native_target.empty(),
            "Anchor address lookup mutated its retained input");
    });
    const auto object = diff::load_coff(fixture.object_path);
    const auto raw = [&] { std::ifstream stream(fixture.object_path, std::ios::binary);
        std::vector<char> chars((std::istreambuf_iterator<char>(stream)), {});
        std::vector<std::byte> bytes; for (char c : chars) bytes.push_back(std::byte(static_cast<unsigned char>(c))); return bytes; }();
    failures([&] { const auto parsed = diff::parse_coff(raw); require(parsed.sha256() == object.sha256(), "Parser hash changed"); }, [] {});
    const auto archive_bytes=testing::diff_archive_fixture(raw);const auto archive=diff::parse_archive(archive_bytes);
    failures([&]{const auto captured=diff::parse_archive(archive_bytes);require(captured.sha256()==archive.sha256()&&captured.members().size()==7,"Archive changed after allocation refusal");},
        [&]{require(archive.object(3).sha256()==object.sha256(),"Archive allocation refusal changed captured input");});
    failures([&]{require(archive.object(3).sha256()==object.sha256(),"Archive member capture changed after allocation refusal");},
        [&]{require(archive.members()[3].sha256==object.sha256(),"Archive member allocation refusal changed parent identity");});
    failures([&]{const auto page=archive.catalog("duplicate",0,1);
        require(page.total==2&&page.members.size()==1&&page.members.front()==3&&page.archive_sha256==archive.sha256(),
            "Archive catalog changed after refusal");},
        [&]{require(archive.members().size()==7,"Catalog refusal changed captured archive");});
    const auto member_selector="id:"+archive.members()[3].identity;
    failures([&]{require(archive.select(member_selector)==3,"Archive selector changed after refusal");},
        [&]{require(archive.members()[3].identity==member_selector.substr(3),"Selection refusal changed archive identity");});
    const auto archive_file=root/"rebuilt.lib";
    {std::ofstream out(archive_file,std::ios::binary);out.exceptions(std::ios::badbit|std::ios::failbit);
        out.write(reinterpret_cast<const char*>(archive_bytes.data()),static_cast<std::streamsize>(archive_bytes.size()));}
    failures([&]{const auto captured=diff::capture_rebuilt_input(archive_file,member_selector);
        require(captured.object.sha256()==object.sha256()&&captured.archive->sha256()==archive.sha256()&&captured.member==3,
            "Rebuilt archive capture changed after refusal");},
        [&]{require(archive.members()[3].sha256==object.sha256(),"Rebuilt capture refusal changed original input");});
    const auto input = diff::read_symbol(object, 1);
    failures([&] { require(diff::compare(input, input).strict_percent == 100, "Comparison changed after refusal"); },
        [&] { require(input.bytes.size() == 6, "Comparison mutated input"); });
    auto padded=input;padded.storage_ranges={{2,2,diff::StorageRangeKind::Padding}};
    const auto evidence=diff::analyze_padding(padded,padded);
    failures([&]{require(diff::analyze_padding(padded,padded)==evidence,"Padding evidence changed after refusal");},
        [&]{require(padded.size==6 && padded.storage_ranges.size()==1,"Padding refusal mutated captured geometry");});
    diff::SymbolInput tail;tail.storage=diff::Storage::ReadOnlyData;tail.size=16;tail.bytes.resize(16,std::byte{0});tail.extent_source=diff::ExtentSource::Inferred;
    auto logical_tail=tail;logical_tail.size=13;logical_tail.bytes.resize(13);logical_tail.extent_source=diff::ExtentSource::CoffDataAllocation;
    failures([&]{const auto compared=diff::compare(tail,logical_tail);require(compared.strict_percent==81.25 &&
        compared.policy && diff::strict_score(compared)==100 && !compared.policy->extent_confirmed,
        "Policy allocation refusal changed complete logical measures");},
        [&]{require(tail.size==16 && tail.bytes.size()==16 && logical_tail.size==13,"Policy refusal mutated captured input");});
    diff::SymbolInput displayed;displayed.storage=diff::Storage::Data;displayed.extent_source=diff::ExtentSource::Mapping;
    displayed.bytes.assign(18,std::byte{0});displayed.size=displayed.bytes.size();
    diff::Reference display_field;display_field.offset=7;display_field.type=6;display_field.target_name="display-target";displayed.references={display_field};
    const auto display_result=diff::compare(displayed,displayed);
    for(auto mode:{diff::DataViewMode::Hex,diff::DataViewMode::Words,diff::DataViewMode::Strings}){
        diff::DataViewOptions options;options.mode=mode;
        const auto expected=diff::render_data_view(displayed,displayed,display_result,options);
        failures([&]{const auto value=diff::render_data_view(displayed,displayed,display_result,options);
            require(value.rows.size()==expected.rows.size()&&value.row_count==expected.row_count,"Data view changed after refusal");},
            [&]{require(displayed.bytes.size()==18&&displayed.references[0].target_name=="display-target"&&display_result.data_fields[0].equal,"Data view allocation refusal changed captured input");});
    }
    auto mixed = input;
    mixed.bytes.insert(mixed.bytes.end(), 3, std::byte{0x0f}); mixed.size = mixed.bytes.size();
    mixed.extent_source = diff::ExtentSource::Mapping;
    mixed.storage_ranges = {{6, 3, diff::StorageRangeKind::Data}};
    failures([&] {
        const auto result = diff::compare(mixed, mixed);
        require(result.complete && result.strict_percent == 100 && result.rows.size() == 5,
            "Declared-storage comparison changed after refusal");
    }, [&] {
        require(mixed.bytes.size() == 9 && mixed.storage_ranges.size() == 1 && mixed.storage_ranges.front().offset == 6,
            "Declared-storage comparison mutated its input");
    });

    for(const bool declared:{false,true}) for(const bool filler:{false,true}) {
        std::vector<std::byte> plain_bytes{std::byte{0xb8},std::byte{1},std::byte{0},std::byte{0},std::byte{0},std::byte{0xc3}};
        if(filler) { plain_bytes.push_back(std::byte{0x90});plain_bytes.push_back(std::byte{0x90}); }
        Section plain_code{"code",".text",Rva{0x1000},1,SectionKind::Code,InitializedData{plain_bytes}};
        const auto declared_size=declared?std::optional<std::uint64_t>{6}:std::optional<std::uint64_t>{};
        auto artifact=emit_coff(ExportPlan({plain_code},{{"plain","plain",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},declared_size}},{}));
        std::uint32_t symbols=0;for(unsigned n=0;n<4;++n)symbols|=std::uint32_t(std::to_integer<unsigned char>(artifact.bytes[8+n]))<<(8*n);
        artifact.bytes[20+36+1]|=std::byte{0x10};artifact.bytes[symbols+18+14]=std::byte{1};
        const auto plain=diff::parse_coff(artifact.bytes);const auto index=*diff::find_definition(plain,"plain");
        const auto before=plain.sha256();
        failures([&] {
            const auto derived=diff::read_rebuilt_symbol(plain,index);
            const auto source=declared?diff::ExtentSource::FunctionAuxiliary:diff::ExtentSource::CoffControlFlow;
            const auto expected=declared?std::vector<std::byte>(plain_bytes.begin(),plain_bytes.begin()+6):plain_bytes;
            const auto evidence=filler&&!declared?std::vector<diff::FillerRange>{{6,2}}:std::vector<diff::FillerRange>{};
            require(derived.extent_source==source && derived.storage_ranges.empty()
                && derived.bytes==expected && derived.unreachable_filler==evidence && derived.diagnostics.empty(),
                "COMDAT extent or filler evidence changed after allocation refusal");
        },[&] {
            require(plain.sha256()==before && diff::read_symbol(plain,index).extent_source
                ==(declared?diff::ExtentSource::FunctionAuxiliary:diff::ExtentSource::Inferred),
                "COMDAT extent analysis mutated its captured object");
        });
    }

    // Independent rebuilt layout has a separate allocation path from raw COFF reads.
    std::vector<std::byte> switch_bytes{std::byte{0xff}, std::byte{0x24}, std::byte{0x85},
        std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0xc3}, std::byte{0x90}};
    switch_bytes.resize(17);
    Section switch_code{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{switch_bytes}};
    auto switch_artifact = emit_coff(ExportPlan({switch_code},
        {{"function", "switch", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 8},
         {"case", "$Lcase", SymbolBinding::Local, SymbolKind::Data, DefinedSymbol{"code", 7}, {}},
         {"table", "$Ltable", SymbolBinding::Local, SymbolKind::Data, DefinedSymbol{"code", 9}, {}}},
        {{"dispatch", "code", 3, RelocationKind::Dir32, "table", 0},
         {"slot0", "code", 9, RelocationKind::Dir32, "case", 0},
         {"slot1", "code", 13, RelocationKind::Dir32, "case", 0}}));
    std::uint32_t switch_symbols = 0;
    for (unsigned n = 0; n < 4; ++n)
        switch_symbols |= std::uint32_t(std::to_integer<unsigned char>(switch_artifact.bytes[8+n])) << (8*n);
    for (const auto& symbol : switch_artifact.symbols) if (symbol.id == "case" || symbol.id == "table")
        switch_artifact.bytes[switch_symbols + symbol.index*18 + 16] = std::byte{6};
    const auto switch_object = diff::parse_coff(switch_artifact.bytes);
    const auto switch_index = *diff::find_definition(switch_object, "switch");
    const auto switch_hash = switch_object.sha256();
    failures([&] {
        const auto indexed=diff::parse_coff(switch_artifact.bytes);
        require(indexed.sha256()==switch_hash && indexed.incoming_addresses(0).size()==2,
            "Incoming-address index changed after allocation refusal");
    },[&] { require(switch_object.sha256()==switch_hash && switch_object.incoming_addresses(0).size()==2,
        "Index construction mutated an existing object"); });
    failures([&] {
        const auto rebuilt = diff::read_rebuilt_symbol(switch_object, switch_index);
        require(rebuilt.size == 17 && rebuilt.storage_ranges.size() == 2 && rebuilt.diagnostics.empty()
            && rebuilt.extent_source == diff::ExtentSource::CoffControlFlow
            && rebuilt.references.front().target_name == "switch" && rebuilt.references.front().addend == 9,
            "Independent rebuilt layout changed after allocation refusal");
    }, [&] {
        const auto raw_switch = diff::read_symbol(switch_object, switch_index);
        require(switch_object.sha256() == switch_hash && raw_switch.size == 8 && raw_switch.storage_ranges.empty()
            && raw_switch.references.front().target_name == "$Ltable",
            "Independent rebuilt layout mutated the captured object");
    });

    std::uint64_t count = 0;
    {
        detail::RevisionEditor editor(snapshot);
        begin_allocations(); editor.update_diff_configuration("Diff settings", config); count = end_allocations().calls;
    }
    for (std::uint64_t n = 0; n < count; ++n) {
        detail::RevisionEditor editor(snapshot);
        bool failed = false;
        fail_allocation_after(n);
        try { editor.update_diff_configuration("Diff settings", config); }
        catch (const std::bad_alloc&) { failed = true; }
        const bool triggered = end_allocation_failure();
        require(triggered && failed, "Settings edit fault was not propagated");
        require(editor.draft().diff_configuration().empty() && !editor.can_undo() && !editor.is_dirty(),
            "Failed settings edit adopted partial history");
        require(editor.update_diff_configuration("Retry", config) && editor.undo() && editor.draft().diff_configuration().empty(),
            "Settings edit/replay failed after allocation refusal");
        require(editor.work().materializations == 0, "Settings retry flattened the mapping");
    }
    std::cout << "settings edit failure positions: " << count << '\n';
}
}
int main()
{
    try {
        const auto root = std::filesystem::temp_directory_path() / ("diffzilla-diff-failures-" +
            std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        require(std::filesystem::create_directory(root), "Cannot create failure fixture directory");
        struct Cleanup { std::filesystem::path path; ~Cleanup() { std::error_code ignored; std::filesystem::remove_all(path, ignored); } } cleanup{root};
        tests(root); std::cout << "diff_failure_tests: passed\n"; return 0;
    } catch (const std::exception& error) {
        end_allocation_failure(); end_allocations(); std::cerr << error.what() << '\n'; return 1;
    }
}
