#include "diff_archive_fixture.hpp"
#include "../src/diff_rebuilt_input.hpp"
#include "diffzilla/coff.hpp"
#include <array>
#include <chrono>
#include <fstream>
#include <iostream>
#include <random>
#include <set>
#include "test_case.hpp"

namespace {
using namespace diffzilla;
namespace d = diffzilla::diff;
using ::diffzilla::test::require;
template <class F> void refuses(F f) {
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        f();
    } catch (const ValidationError &) {
        return;
    }
    throw std::runtime_error("Malformed archive was accepted");
}
std::vector<std::byte> object_bytes() {
    return emit_coff(
               ExportPlan(
                   {{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{{std::byte{0xc3}}}}},
                   {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 1}},
                   {}))
        .bytes;
}
void tests() {
    const auto raw = object_bytes();
    auto input = testing::diff_archive_fixture(raw);
    const auto original = input;
    const auto coff = d::parse_coff(raw);
    auto archive = d::parse_archive(input);
    const auto hash = archive.sha256();
    const auto members = archive.members();
    require(members.size() == 7 && members[0].kind == d::ArchiveMemberKind::LinkerIndex &&
                members[1].kind == d::ArchiveMemberKind::LinkerIndex &&
                members[2].kind == d::ArchiveMemberKind::LongNames &&
                members[6].kind == d::ArchiveMemberKind::Unsupported,
            "Archive record kinds changed");
    require(members[3].kind == d::ArchiveMemberKind::CoffObject &&
                members[3].name == "very-long-duplicate-member.obj" && members[4].name == members[3].name &&
                members[3].identity != members[4].identity && members[3].sha256 == members[4].sha256,
            "Duplicate archive names were merged");
    require(members[3].identity == hash + ":" + std::to_string(members[3].header_offset) &&
                members[3].sha256 == coff.sha256(),
            "Member provenance is not captured content and offset");
    require(archive.object(3).sha256() == coff.sha256() && archive.object(4).symbols().size() == coff.symbols().size(),
            "Captured object does not parse independently");
    require(archive.select("id:"+members[3].identity)==3&&archive.select("id:"+members[4].identity)==4,
        "Captured member identity selected another duplicate");
    refuses([&]{(void)archive.select(members[3].name);});
    refuses([&]{(void)archive.select("id:"+std::string(64,'0')+":8");});
    for(const auto name:{"","id:","name:","missing.obj"})refuses([&]{(void)archive.select(name);});
    const auto page=archive.catalog();
    require(page.total==2&&page.members==std::vector<std::size_t>{3,4}&&page.archive_sha256==hash,
        "Archive candidate catalog lost source identity or included metadata");
    require(archive.catalog("duplicate",1,1).members==std::vector<std::size_t>{4}
        &&archive.catalog({},0,256,true).total==7&&archive.catalog("Duplicate").total==0
        &&archive.catalog({},SIZE_MAX).members.empty(),"Catalog filter/pagination semantics changed");
    refuses([&]{(void)archive.catalog({},0,0);});refuses([&]{(void)archive.catalog({},0,257);});
    refuses([&]{(void)archive.catalog(std::string(4097,'a'));});
    refuses([&]{(void)archive.catalog(std::string("a\0b",3));});
    std::mt19937 catalog_random(0x4356);
    for(unsigned n=0;n<200;++n){
        const auto& name=members[catalog_random()%members.size()].name;
        const auto start=catalog_random()%(name.size()+1);const auto query=name.substr(start,catalog_random()%5);
        const auto offset=catalog_random()%10;const auto limit=1+catalog_random()%3;const bool all=catalog_random()%2;
        std::vector<std::size_t> expected;
        for(std::size_t i=0;i<members.size();++i)if((all||members[i].kind==d::ArchiveMemberKind::CoffObject)
            &&members[i].name.find(query)!=std::string::npos)expected.push_back(i);
        const auto actual=archive.catalog(query,offset,limit,all);
        std::vector<std::size_t> slice;for(std::size_t i=offset;i<expected.size()&&slice.size()<limit;++i)slice.push_back(expected[i]);
        require(actual.total==expected.size()&&actual.members==slice,"Catalog disagrees with independent substring/page oracle");
    }
    const auto &imported = *members[5].import;
    require(members[5].kind == d::ArchiveMemberKind::ShortImport && imported.symbol == "_Function@8" &&
                imported.dll == "fixture.dll" && imported.import_name == "Function" && imported.ordinal_or_hint == 42 &&
                imported.machine == 0x14c && !imported.by_ordinal(),
            "Short import name policy was lost");
    refuses([&] { (void)archive.object(5); });
    refuses([&] { (void)archive.bytes(7); });
    std::fill(input.begin(), input.end(), std::byte{0});
    input.clear();
    require(archive.object(3).sha256() == coff.sha256(), "Archive borrowed caller memory");
    const auto copied = std::move(archive);
    require(copied.sha256() == hash && archive.sha256() == hash, "Archive rvalue invalidated retained capability");
    const auto gnu = d::parse_archive(testing::diff_archive_fixture(raw, true));
    require(gnu.members()[3].name == members[3].name, "GNU long name was not resolved");
    input = original;
    NativeTaskControl progress;
    progress.progress = [&](const NativeTaskProgress &) { std::fill(input.begin(), input.end(), std::byte{0}); };
    require(d::parse_archive(input, {}, &progress).sha256() == hash &&
                std::ranges::all_of(input, [](std::byte b) { return b == std::byte{0}; }),
            "Capture callback changed sealed archive bytes");
    // A member parser also retains its parent before delivering progress.
    const std::vector<std::byte> empty(original.begin(), original.begin() + 8);
    const auto empty_archive = d::parse_archive(empty);
    auto callback_archive = d::parse_archive(original);
    progress.progress = [&](const NativeTaskProgress &) { callback_archive = empty_archive; };
    require(callback_archive.object(3, {}, &progress).sha256() == coff.sha256() && callback_archive.members().empty(),
            "Object callback invalidated its parent capture");
    auto catalog_archive=d::parse_archive(original);std::string catalog_query="duplicate";
    progress.progress=[&](const NativeTaskProgress&){catalog_archive=empty_archive;catalog_query.clear();};
    const auto sealed_page=catalog_archive.catalog(catalog_query,0,256,false,&progress);
    require(sealed_page.total==2&&sealed_page.archive_sha256==hash&&catalog_archive.members().empty()&&catalog_query.empty(),
        "Catalog callback invalidated its archive or query");
    std::stop_source catalog_stop;NativeTaskControl catalog_control;catalog_control.stop_token=catalog_stop.get_token();
    catalog_control.progress=[&](const NativeTaskProgress&){catalog_stop.request_stop();};bool catalog_cancelled=false;
    try{(void)archive.catalog({},0,256,false,&catalog_control);}catch(const TaskCancelled&){catalog_cancelled=true;}
    require(catalog_cancelled,"Member catalog ignored cancellation");
    auto duplicate_bytes = empty;
    auto changed_object = raw;
    changed_object[coff.sections()[0].raw_offset] = std::byte{0x90};
    testing::archive_append(duplicate_bytes, "same.obj/", raw);
    testing::archive_append(duplicate_bytes, "same.obj/", changed_object);
    const auto different = d::parse_archive(duplicate_bytes);
    require(different.members()[0].name == different.members()[1].name &&
                different.object(0).sha256() != different.object(1).sha256(),
            "Duplicate names selected the first member's bytes");
    auto path_name = empty;
    testing::archive_append(path_name, "../ghost.obj/", raw);
    const auto path_archive = d::parse_archive(path_name);
    require(path_archive.members()[0].name == "../ghost.obj" && path_archive.object(0).sha256() == coff.sha256(),
            "Member name was treated as a filesystem path");
    require(path_archive.select("../ghost.obj")==0&&path_archive.select("name:../ghost.obj")==0,
        "Exact inert member name was not selectable");
    refuses([&]{(void)path_archive.select("../Ghost.obj");});
    auto replaceable=path_archive;std::string replaceable_name="../ghost.obj";
    progress.progress=[&](const NativeTaskProgress&){replaceable=empty_archive;replaceable_name.clear();};
    require(replaceable.select(replaceable_name,&progress)==0&&replaceable.members().empty()&&replaceable_name.empty(),
        "Selection callback invalidated its parent or selector capture");
    std::stop_source selection_stop;selection_stop.request_stop();
    NativeTaskControl selected_control;selected_control.stop_token=selection_stop.get_token();bool selection_cancelled=false;
    try{(void)path_archive.select("../ghost.obj",&selected_control);}catch(const TaskCancelled&){selection_cancelled=true;}
    require(selection_cancelled,"Cancelled archive selection returned success");
    refuses([&]{(void)path_archive.select(std::string(1024*1024+6,'x'));});
    auto reserved_name=empty;testing::archive_append(reserved_name,"id:object/",raw);
    const auto reserved_archive=d::parse_archive(reserved_name);
    require(reserved_archive.select("name:id:object")==0,"Explicit name prefix cannot escape an id-like member name");
    refuses([&]{(void)reserved_archive.select("id:object");});
    std::stop_source mid_selection;NativeTaskControl mid_control;mid_control.stop_token=mid_selection.get_token();
    mid_control.progress=[&](const NativeTaskProgress&){mid_selection.request_stop();};
    bool mid_cancelled=false;
    try{(void)path_archive.select("../ghost.obj",&mid_control);}catch(const TaskCancelled&){mid_cancelled=true;}
    require(mid_cancelled,"Selection ignored cancellation from its progress callback");
    auto neutral_object = raw;
    testing::archive_put(neutral_object, 0, 0, 2);
    auto neutral = empty;
    testing::archive_append(neutral, "neutral.obj/", neutral_object);
    const auto neutral_archive = d::parse_archive(neutral);
    require(neutral_archive.members()[0].kind == d::ArchiveMemberKind::Unsupported,
            "Machine-zero object was guessed to be i386");
    refuses([&] { (void)neutral_archive.object(0); });
    auto optional_object = raw;
    testing::archive_put(optional_object, 16, 224, 2);
    auto optional = empty;
    testing::archive_append(optional, "optional.obj/", optional_object);
    const auto optional_archive = d::parse_archive(optional);
    require(optional_archive.members()[0].kind == d::ArchiveMemberKind::Unsupported,
            "Optional-header member was claimed to be an ordinary object");
    refuses([&] { (void)optional_archive.object(0); });

    for (unsigned kind = 0; kind < 4; ++kind) {
        auto bytes = empty;
        const auto import = testing::archive_import(static_cast<std::uint8_t>(kind));
        testing::archive_append(bytes, "name/", import);
        const auto parsed = d::parse_archive(bytes);
        const auto &record = *parsed.members()[0].import;
        const std::string expected = kind == 0 ? "" : kind == 1 ? "_Function@8" : kind == 2 ? "Function@8" : "Function";
        require(record.import_name == expected && record.by_ordinal() == (kind == 0),
                "Import name/ordinal policy changed");
    }
    auto corrupted = original;
    const auto replace_header_name = [&](std::vector<std::byte> &bytes, std::size_t index, std::string_view name) {
        const auto at = static_cast<std::size_t>(members[index].header_offset);
        std::fill_n(bytes.begin() + at, 16, std::byte{' '});
        for (std::size_t n = 0; n < name.size(); ++n)
            bytes[at + n] = std::byte(static_cast<unsigned char>(name[n]));
    };
    replace_header_name(corrupted, 3, "/1");
    refuses([&] { (void)d::parse_archive(corrupted); }); // suffix, not an entry
    corrupted = original;
    replace_header_name(corrupted, 4, "//");
    refuses([&] { (void)d::parse_archive(corrupted); });
    corrupted = original;
    replace_header_name(corrupted, 3, "/9999999999999");
    refuses([&] { (void)d::parse_archive(corrupted); });
    corrupted = original;
    replace_header_name(corrupted, 3, "#1/3");
    refuses([&] { (void)d::parse_archive(corrupted); });
    corrupted = original;
    corrupted[static_cast<std::size_t>(members[0].header_offset) + 48] = std::byte{'-'};
    refuses([&] { (void)d::parse_archive(corrupted); });
    corrupted = original;
    corrupted[static_cast<std::size_t>(members[2].data_offset + members[2].size - 1)] = std::byte{'X'};
    refuses([&] { (void)d::parse_archive(corrupted); });
    corrupted = original;
    corrupted.back() = std::byte{0};
    refuses([&] { (void)d::parse_archive(corrupted); });
    corrupted = original;
    corrupted[static_cast<std::size_t>(members[5].data_offset) + 18] = std::byte{0xff};
    refuses([&] { (void)d::parse_archive(corrupted); });
    corrupted = original;
    corrupted[static_cast<std::size_t>(members[5].data_offset) + 12] = std::byte{0};
    refuses([&] { (void)d::parse_archive(corrupted); });
    corrupted = original;
    corrupted[static_cast<std::size_t>(members[5].data_offset + members[5].size - 1)] = std::byte{1};
    refuses([&] { (void)d::parse_archive(corrupted); });
    corrupted = original;
    testing::archive_put(corrupted, static_cast<std::size_t>(members[5].data_offset) + 4, 2, 2);
    require(d::parse_archive(corrupted).members()[5].kind == d::ArchiveMemberKind::Unsupported,
            "Versioned anonymous object was guessed to be an import");
    // An empty i386 bigobj member is an object; another anonymous class is not.
    std::vector<std::byte> big(56);
    testing::archive_put(big, 2, 0xffff, 2);
    testing::archive_put(big, 4, 2, 2);
    testing::archive_put(big, 6, 0x14c, 2);
    for (std::size_t n = 0; n < 16; ++n)
        big[12 + n] = std::byte{std::array<unsigned char, 16>{0xc7, 0xa1, 0xba, 0xd1, 0xee, 0xba, 0xa9, 0x4b,
                                                              0xaf, 0x20, 0xfa, 0xf6, 0x6a, 0xa4, 0xdc, 0xb8}[n]};
    const auto big_archive = d::parse_archive(testing::diff_archive_fixture(big));
    require(big_archive.members()[3].kind == d::ArchiveMemberKind::CoffObject
                && big_archive.object(3).bigobj(),
            "bigobj member was not read as an object");
    big[20] = std::byte{0};
    require(d::parse_archive(testing::diff_archive_fixture(big)).members()[3].kind == d::ArchiveMemberKind::Unsupported,
            "Another anonymous object class was read as a bigobj");
    const std::string thin = "!<thin>\n";
    refuses([&] { (void)d::parse_archive(std::as_bytes(std::span(thin.data(), thin.size()))); });
    d::ArchiveLimits limits;
    limits.members = 6;
    refuses([&] { (void)d::parse_archive(original, limits); });
    limits = {};
    limits.input_bytes = original.size() - 1;
    refuses([&] { (void)d::parse_archive(original, limits); });
    limits = {};
    limits.retained_bytes = original.size();
    refuses([&] { (void)d::parse_archive(original, limits); });
    limits = {};
    limits.name_bytes = 16;
    refuses([&] { (void)d::parse_archive(original, limits); });
    // Truncation can only succeed at an existing complete member boundary.
    std::set<std::size_t> boundaries{8};
    for (const auto &member : members) {
        auto end = member.data_offset + member.size;
        boundaries.insert(static_cast<std::size_t>(end + (end & 1)));
    }
    for (std::size_t n = 0; n < original.size(); ++n) {
        try {
            (void)d::parse_archive(std::span(original).first(n));
            require(boundaries.contains(n), "Partial archive member was accepted");
        } catch (const ValidationError &) {
        }
    }
    std::mt19937 random(61527);
    for (unsigned n = 0; n < 500; ++n) {
        auto bytes = original;
        bytes[random() % bytes.size()] = std::byte(random() & 255);
        try {
            (void)d::parse_archive(bytes);
        } catch (const ValidationError &) {
        }
    }
    std::stop_source source;
    source.request_stop();
    NativeTaskControl cancel;
    cancel.stop_token = source.get_token();
    bool cancelled = false;
    try {
        (void)d::parse_archive(original, {}, &cancel);
    } catch (const TaskCancelled &) {
        cancelled = true;
    }
    require(cancelled, "Pre-cancellation was ignored");
    source = std::stop_source{};
    cancel.stop_token = source.get_token();
    cancel.progress = [&](const NativeTaskProgress &p) {
        if (p.phase == "archive-member")
            source.request_stop();
    };
    cancelled = false;
    try {
        (void)d::parse_archive(original, {}, &cancel);
    } catch (const TaskCancelled &) {
        cancelled = true;
    }
    require(cancelled, "Member cancellation was ignored");
    const auto directory =
        std::filesystem::temp_directory_path() /
        ("diffzilla-archive-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    require(std::filesystem::create_directory(directory), "Cannot create archive fixture directory");
    struct Cleanup {
        std::filesystem::path p;
        ~Cleanup() {
            std::error_code ignored;
            std::filesystem::remove_all(p, ignored);
        }
    } cleanup{directory};
    const auto file = directory / "fixture.lib";
    std::ofstream output(file, std::ios::binary);
    output.write(reinterpret_cast<const char *>(original.data()), static_cast<std::streamsize>(original.size()));
    output.close();
    require(bool(output), "Cannot write archive fixture");
    require(d::load_archive(file).sha256() == hash, "File capture changed archive identity");
    const auto rebuilt=d::capture_rebuilt_input(file,"id:"+members[3].identity);
    require(rebuilt.object.sha256()==coff.sha256()&&rebuilt.archive&&rebuilt.member==3
        &&rebuilt.archive->retained_bytes()+rebuilt.object.retained_bytes()<=512*1024*1024,
        "Rebuilt capture lost its member provenance or aggregate budget");
    auto mutable_file=file;std::string mutable_selector="id:"+members[3].identity;
    NativeTaskControl capture_progress;
    capture_progress.progress=[&](const NativeTaskProgress&){mutable_file.clear();mutable_selector.clear();};
    const auto sealed=d::capture_rebuilt_input(mutable_file,mutable_selector,&capture_progress);
    require(sealed.object.sha256()==coff.sha256()&&sealed.archive->sha256()==hash
        &&mutable_file.empty()&&mutable_selector.empty(),"Rebuilt factory borrowed callback-owned path or selector");
    const auto object_file=directory/"ordinary.obj";
    std::ofstream object_output(object_file,std::ios::binary);
    object_output.write(reinterpret_cast<const char*>(raw.data()),static_cast<std::streamsize>(raw.size()));object_output.close();
    require(bool(object_output),"Cannot write ordinary object fixture");
    d::RebuiltInputLimits tiny;tiny.retained_bytes=0;
    refuses([&]{(void)d::capture_rebuilt_input(file,"id:"+members[3].identity,nullptr,tiny);});
    tiny={};tiny.object.input_bytes=1;
    refuses([&]{(void)d::capture_rebuilt_input(file,"id:"+members[3].identity,nullptr,tiny);});
    refuses([&]{(void)d::capture_rebuilt_input(object_file,{},nullptr,tiny);});
    tiny={};tiny.archive.members=1;
    refuses([&]{(void)d::capture_rebuilt_input(file,"id:"+members[3].identity,nullptr,tiny);});
    tiny={};tiny.retained_bytes=rebuilt.archive->retained_bytes()+rebuilt.object.retained_bytes()-1;
    refuses([&]{(void)d::capture_rebuilt_input(file,"id:"+members[3].identity,nullptr,tiny);});
    const auto ordinary=d::capture_rebuilt_input(object_file);
    require(!ordinary.archive&&!ordinary.member&&ordinary.object.sha256()==coff.sha256(),
        "Ordinary rebuilt capture invented an archive parent");
    // Put different valid bytes at the lexical and link-resolved locations.
    // These generated COFF objects and archives are read only, never executed.
    std::filesystem::create_directories(directory / "actual/deep");
    const auto alias = directory / "input-link";
    std::error_code link_error;
    std::filesystem::create_directory_symlink(directory / "actual/deep", alias, link_error);
    struct RemoveLink {
        std::filesystem::path path;
        ~RemoveLink() { std::error_code ignored; std::filesystem::remove(path, ignored); }
    } remove_link{alias};
    if (link_error) {
        std::cout << "SKIP: input link traversal unavailable: " << link_error.message() << '\n';
    } else {
        auto alternate_raw = raw;
        alternate_raw[coff.sections()[0].raw_offset] = std::byte{0x90};
        const auto alternate_archive_raw = testing::diff_archive_fixture(alternate_raw);
        const auto alternate_object = d::parse_coff(alternate_raw);
        const auto alternate_archive = d::parse_archive(alternate_archive_raw);
        const auto write = [](const auto& path, const auto& bytes) {
            std::ofstream output(path, std::ios::binary);
            output.exceptions(std::ios::badbit | std::ios::failbit);
            output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
            output.close();
        };
        write(directory / "actual/ordinary.obj", alternate_raw);
        write(directory / "actual/fixture.lib", alternate_archive_raw);
        require(d::load_coff(alias / "../ordinary.obj").sha256() == alternate_object.sha256(),
                "COFF loader read the lexical decoy across a directory link");
        require(d::load_archive(alias / "../fixture.lib").sha256() == alternate_archive.sha256(),
                "Archive loader read the lexical decoy across a directory link");
        const auto linked = d::capture_rebuilt_input(alias / "../fixture.lib",
            "id:" + alternate_archive.members()[3].identity);
        require(linked.object.sha256() == alternate_object.sha256() &&
                    linked.archive->sha256() == alternate_archive.sha256(),
                "Rebuilt member capture changed ordered path semantics");
        std::cout << "PASS: COFF/archive/member directory-link parent traversal\n";
    }

}
} // namespace
int main(int argc, char** argv)
{
    if (!::diffzilla::test::runner_arguments(argc, argv)) {
        try {
            const bool inspect = argc > 1 && std::string_view(argv[1]) == "--inspect-corpus";
            for (int i = inspect ? 2 : 1; i < argc; ++i) {
                const auto archive = diffzilla::diff::load_archive(argv[i]);
                std::size_t payloads = 0, objects = 0, imports = 0, unsupported = 0, refused = 0;
                for (std::size_t n = 0; n < archive.members().size(); ++n) {
                    const auto &member = archive.members()[n];
                    if (member.kind == d::ArchiveMemberKind::LinkerIndex || member.kind == d::ArchiveMemberKind::LongNames)
                        continue;
                    ++payloads;
                    if (member.kind == d::ArchiveMemberKind::CoffObject) {
                        try {
                            require(archive.object(n).sha256() == member.sha256,
                                    "Corpus member hash differs from parsed object");
                            ++objects;
                        } catch (const ValidationError &error) {
                            if (!inspect)
                                throw;
                            ++refused;
                            std::cerr << argv[i] << " member at " << member.header_offset << ": " << error.what() << '\n';
                        }
                    } else if (member.kind == d::ArchiveMemberKind::ShortImport)
                        ++imports;
                    else
                        ++unsupported;
                }
                std::cout << argv[i] << ": " << archive.members().size() << " members; " << payloads << " payloads; "
                          << objects << " objects; " << imports << " imports; " << unsupported << " unsupported; "
                          << refused << " refused; " << archive.sha256() << '\n';
            }
            // Corpus archives on the command line: the cases ran first, as before.
            tests();
            return 0;
        } catch (const std::exception& error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }
    return ::diffzilla::test::run(argc, argv, {
        {"tests", tests},
    });
}
